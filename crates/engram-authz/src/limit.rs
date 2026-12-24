//! Rate limits on authenticated work (security milestone §5.2): one bucket
//! per way a client can exhaust the server, each refused — never waited on.
//!
//! | limit | per | what it bounds that nothing else does |
//! |---|---|---|
//! | statements per second | principal and realm | `max_connections` bounds concurrency, not rate |
//! | rows per second | principal and realm | the row budget bounds ONE statement; a thousand compliant ones are not bounded |
//! | concurrent statements | principal and realm | the connection cap is process-wide; nothing stopped one principal taking every worker |
//! | each of the three | realm, every principal in it together | identities are cheap to a tenant that mints them, and each brought its own allowance (remediation plan M37) |
//!
//! A statement is admitted only when its principal's buckets AND its realm's
//! have room, and it is charged to both: the realm's are the tenant's share,
//! the principal's one identity's share of that.
//!
//! The system realm ([`crate::SYSTEM_REALM`]) is no tenant: the server's own
//! administrators act there, bound to no tenant's graph, and they are the
//! operator's, declared by the operator — not identities a tenant mints. So
//! it has no realm-wide limits and no share of the connections, and each of
//! its principals is held to its own limits alone: one allowance shared
//! there let the operator's automation spend it and have its security
//! administrator refused (remediation plan G4-fair-share, F132).
//!
//! The rows bucket is **charged once, when the statement ends**, from the
//! count the engine already has — never per row — so it can go into debt: the
//! statement that overdrew it finishes, and the principal's next statement is
//! refused until the bucket has refilled.
//!
//! **Refuse, don't block.** Blocking would park an engine worker — every
//! session pinned to it stalls — and turn the limit into a slowloris
//! amplifier. A refusal carries the time after which a retry can succeed, and
//! drivers retry a transient error on their own thread.
//!
//! **Pure and bounded.** Time is an argument, a clock running backwards
//! refills nothing, and the map of tracked principals is capped: a limiter
//! whose own state grows without bound is a memory-exhaustion surface aimed at
//! the thing meant to stop one. At the cap the least recently seen principal
//! of its shard with nothing running and nothing owed starts afresh. A
//! principal with a statement running is never the one evicted — evicting it
//! would reset its concurrency, which is exactly what a flood of other
//! identities would be for — and nor is one whose rows are in debt: its debt
//! would be forgiven, and logging off while other identities churned the cap
//! was a way to have it forgiven. So the map exceeds its cap by at most the
//! statements running at once, which the connection cap bounds, and the
//! principals in debt, each of which overdrew its rows and its realm's.
//!
//! **No lock shared by a realm's statements** (the plan's "atomics sharded
//! by realm hash"). A principal's tally is under its shard's lock, which two
//! principals rarely share. A realm's is a few atomics — a count of its
//! running statements and two token buckets each held in one word — found in
//! a table without a lock, so every statement of a realm is admitted and
//! finished without queueing behind the others, and no realm's statements
//! touch another's. A statement holds its place in its realm's tally by the
//! realm's slot, with no count of references to the tally that every one of
//! the realm's statements would write; and a principal's tally is found by
//! its issuer and subject borrowed, keyed by its session's standing, so a
//! statement's admission copies no string. A realm's tally is never
//! forgotten while it has a slot: the realms are the server's, which its
//! configuration bounds, and the table has room for ten thousand and more;
//! past its slots they are kept in a bounded map, as principals are.
//!
//! **A statement always ends.** A [`Ticket`] dropped without being finished —
//! a statement that unwound — still frees its principal's concurrency and its
//! realm's, so a panic cannot leak a slot and pin its principal's tally for
//! the life of the process.
//!
//! **Refusals are on the record, aggregated.** The first refusal of a
//! principal in each interval is reported for the audit trail, with how many
//! refusals the interval before it held, so a flood is recorded without the
//! recording becoming the flood.
//!
//! **A denied statement is a statement.** The session asks for admission
//! before it authorizes, so a statement its principal may not run still
//! costs it a statement (remediation plan M28). A denial is a record on the
//! audit trail; charged nothing, a principal could write denials as fast as
//! its connection carries them, and past its rate it is refused here, as
//! rate limited, before its rights are weighed at all. A request refused
//! before its statement is admitted — one asking to impersonate another
//! user, on a statement, a transaction or a routing request — is charged
//! as it is refused, before its denial is recorded.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use engram_key::Realm;
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, crash_point, sometimes};

use crate::throttle::{Bounded, TokenBucket};

/// How many tenants' realms the server serves, as it serves them
/// (remediation plan H11, M37, M41). A realm's shares — of the engine
/// workers, of the connections, and its realm-wide limits here — divide the
/// server only while there are two or more: with one, they would cap the
/// whole server across every identity of its only tenant, which is no share
/// of anything.
///
/// Live, never read once from a file: a namespace declared by statement for
/// a new realm raises it at once, so the tenant onboarded that way is held
/// to its share, and its neighbours to theirs, from its first session. The
/// server sets it wherever it extends what it serves; whatever holds a share
/// reads it each time it admits.
#[derive(Debug, Default)]
pub struct RealmsServed(AtomicUsize);

impl RealmsServed {
    /// A count of `realms`, to be shared.
    pub fn new(realms: usize) -> Arc<RealmsServed> {
        Arc::new(RealmsServed(AtomicUsize::new(realms)))
    }

    /// The realms served now.
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    /// The server serves `realms` from now on.
    pub fn set(&self, realms: usize) {
        self.0.store(realms, Ordering::Release);
    }

    /// Whether the realm shares apply: more than one realm is served.
    pub fn divided(&self) -> bool {
        self.get() > 1
    }
}

/// The limits. `0` turns one off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitConfig {
    /// Statements a principal may start per second in one realm.
    pub statements_per_sec: u64,
    /// How many it may start at once, from rest.
    pub statement_burst: u64,
    /// Rows a principal may be returned per second in one realm.
    pub rows_per_sec: u64,
    /// How many rows its bucket holds.
    pub rows_burst: u64,
    /// Statements a principal may have running at once in one realm.
    pub concurrent_statements: u32,
    /// Principals tracked at once; past it, the least recently seen one with
    /// nothing running and no rows owed is forgotten.
    pub tracked: usize,
    /// How often a principal's refusals reach the audit trail, at most.
    pub audit_every_ms: u64,
    /// Statements every principal of one realm may start per second,
    /// together.
    pub realm_statements_per_sec: u64,
    /// How many they may start at once, from rest.
    pub realm_statement_burst: u64,
    /// Rows every principal of one realm may be returned per second,
    /// together.
    pub realm_rows_per_sec: u64,
    /// How many rows the realm's bucket holds.
    pub realm_rows_burst: u64,
    /// Statements every principal of one realm may have running at once,
    /// together.
    pub realm_concurrent_statements: u32,
}

impl LimitConfig {
    /// Whether any realm-wide limit is on.
    fn realm_limited(&self) -> bool {
        self.realm_statements_per_sec > 0 || self.realm_rows_per_sec > 0 || self.realm_concurrent_statements > 0
    }

    /// Whether every limit is off, the principal's and the realm's: a
    /// limiter would refuse nothing.
    pub fn is_off(&self) -> bool {
        self.statements_per_sec == 0 && self.rows_per_sec == 0 && self.concurrent_statements == 0 && !self.realm_limited()
    }

    /// The same limits with the realm-wide ones off.
    pub fn without_realm_limits(self) -> LimitConfig {
        LimitConfig {
            realm_statements_per_sec: 0,
            realm_statement_burst: 0,
            realm_rows_per_sec: 0,
            realm_rows_burst: 0,
            realm_concurrent_statements: 0,
            ..self
        }
    }
}

impl Default for LimitConfig {
    fn default() -> Self {
        LimitConfig {
            statements_per_sec: 1_000,
            statement_burst: 2_000,
            rows_per_sec: 10_000_000,
            rows_burst: 50_000_000,
            concurrent_statements: 32,
            tracked: 10_000,
            audit_every_ms: 60_000,
            // Four identities' worth: a realm whose work is spread over a
            // few service identities is not held back, and one that mints a
            // thousand gets no more than four would.
            realm_statements_per_sec: 4_000,
            realm_statement_burst: 8_000,
            realm_rows_per_sec: 40_000_000,
            realm_rows_burst: 200_000_000,
            realm_concurrent_statements: 128,
        }
    }
}

/// Why a statement was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limited {
    /// Its principal started statements faster than its rate.
    Statements,
    /// Its principal was returned rows faster than its rate, and is in debt.
    Rows,
    /// Its principal has as many statements running as it may.
    Concurrency,
    /// Its realm's principals together started statements faster than the
    /// realm's rate.
    RealmStatements,
    /// Its realm's principals together were returned rows faster than the
    /// realm's rate, and the realm is in debt.
    RealmRows,
    /// Its realm's principals together have as many statements running as
    /// the realm may.
    RealmConcurrency,
}

impl Limited {
    /// The bucket's name, for the refusal and the audit record.
    pub fn bucket(self) -> &'static str {
        match self {
            Limited::Statements => "statements",
            Limited::Rows => "rows",
            Limited::Concurrency => "concurrent statements",
            Limited::RealmStatements => "realm statements",
            Limited::RealmRows => "realm rows",
            Limited::RealmConcurrency => "realm concurrent statements",
        }
    }

    /// Whether the limit reached is the realm's, every principal in it
    /// together, rather than the principal's own.
    pub fn is_realm(self) -> bool {
        matches!(self, Limited::RealmStatements | Limited::RealmRows | Limited::RealmConcurrency)
    }
}

/// A refusal: which limit, when a retry can succeed, and whether this one is
/// the interval's first — then `audit` carries what the trail should record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Which limit.
    pub why: Limited,
    /// Milliseconds after which a retry can succeed.
    pub retry_after_ms: u64,
    /// `Some(refusals)` for the first refusal of an interval: how many the
    /// principal had since the last record, this one included.
    pub audit: Option<u64>,
}

/// A statement admitted; hand it back to [`Limiter::finish`] when it ends, to
/// charge its rows. Dropped instead, it frees its principal's concurrency and
/// its realm's, and charges nothing.
#[must_use = "an admitted statement's rows are charged only when it is finished"]
pub struct Ticket {
    /// Its principal, as its tally is found: a share of its session's own
    /// standing, or of the key its tally keeps — never a copy of its strings
    /// (ledger L-1244).
    who: Who,
    realm: Realm,
    /// The principal's shard.
    shard: Arc<Shard>,
    /// It is counted among its principal's running statements: until it is
    /// finished, or dropped.
    running: bool,
    /// The statement's place in its realm's tally, when a realm-wide limit
    /// counts it: given back, by the realm's slot, as the statement ends.
    place: Option<RealmPlace>,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (issuer, subject) = self.who.parts();
        f.debug_struct("Ticket")
            .field("key", &(issuer, subject, self.realm))
            .finish_non_exhaustive()
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.running {
            counted!("limit.statements ended without being finished");
            let (issuer, subject) = self.who.parts();
            let mut tallies = self.shard.tallies.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = tallies.get_mut_by(&(issuer, subject, self.realm) as &dyn KeyParts) {
                t.running = t.running.saturating_sub(1);
            }
        }
        if let Some(place) = self.place.take() {
            self.shard.realms.give_back(place);
        }
    }
}

/// One shard of the principals' tallies, with the realms' table, so that a
/// ticket that drops gives its realm's place back by the realm's slot. A
/// ticket's share of the shard is counted beside the shard's lock, on the
/// line every admission of the shard writes anyway.
struct Shard {
    tallies: Mutex<Bounded<Key, Tally>>,
    realms: Arc<RealmTable<RealmTally>>,
}

/// A principal acting in a realm, as the limiter keys its tallies: found by
/// its issuer, subject and realm, borrowed ([`KeyParts`]), so that admitting
/// a statement of a principal already tallied copies no string (ledger
/// L-1244).
#[derive(Clone)]
struct Key {
    who: Who,
    realm: Realm,
}

/// A principal's issuer and subject, as a key holds them: a session's
/// standing, shared, or — for a caller that names the principal by its
/// strings — one copy, kept with its tally and shared by its tickets.
#[derive(Clone)]
enum Who {
    Standing(Arc<crate::Standing>),
    Named(Arc<(String, String)>),
}

impl Who {
    fn parts(&self) -> (&str, &str) {
        match self {
            Who::Standing(s) => s.who(),
            Who::Named(n) => (&n.0, &n.1),
        }
    }
}

/// What a [`Key`] is found by: its issuer, subject and realm, however they
/// are held. Keys are ordered by these alone.
trait KeyParts {
    fn parts(&self) -> (&str, &str, Realm);
}

impl KeyParts for Key {
    fn parts(&self) -> (&str, &str, Realm) {
        let (issuer, subject) = self.who.parts();
        (issuer, subject, self.realm)
    }
}

impl KeyParts for (&str, &str, Realm) {
    fn parts(&self) -> (&str, &str, Realm) {
        *self
    }
}

impl PartialEq for dyn KeyParts + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn KeyParts + '_ {}

impl PartialOrd for dyn KeyParts + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn KeyParts + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.parts().cmp(&other.parts())
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for Key {}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.parts().cmp(&other.parts())
    }
}

impl<'a> Borrow<dyn KeyParts + 'a> for Key {
    fn borrow(&self) -> &(dyn KeyParts + 'a) {
        self
    }
}

#[derive(Debug)]
struct Tally {
    statements: TokenBucket,
    rows: TokenBucket,
    running: u32,
    refused: u64,
    last_audit_ms: Option<u64>,
}

impl Tally {
    fn new(statement_burst: u64, statements_per_sec: u64, rows_burst: u64, rows_per_sec: u64, now_ms: u64) -> Tally {
        Tally {
            statements: TokenBucket::new(statement_burst.max(1), statements_per_sec, now_ms),
            rows: TokenBucket::new(rows_burst.max(1), rows_per_sec, now_ms),
            running: 0,
            refused: 0,
            last_audit_ms: None,
        }
    }

    /// Whether forgetting it would forgive something: a statement it has
    /// running, or rows it owes at `now_ms`.
    fn holds(&self, now_ms: u64) -> bool {
        self.running > 0 || self.rows.in_debt_at(now_ms)
    }
}

/// One realm's tallies, every principal in it together (remediation plan
/// M37), in atomics: a realm's statements never queue on a lock to be
/// admitted or finished, and no realm's admissions touch another's. Aligned
/// to a cache line of its own, so two realms busy at once do not share one.
#[derive(Debug, Default)]
#[repr(align(64))]
struct RealmTally {
    latest: Latest,
    statements: SharedBucket,
    rows: SharedBucket,
    /// Statements running — counted only while the realm's concurrency is
    /// limited.
    running: AtomicU32,
}

/// The latest time an admission or a finish has brought a realm's tally, in
/// milliseconds: the clock its buckets read. Never earlier than a time
/// already seen, so a clock that runs backwards refills nothing — and so a
/// thread whose time is a moment behind another's does not find a bucket
/// the other has just charged short of full by the moment between, which a
/// bucket read at the thread's own time would.
#[derive(Debug, Default)]
struct Latest(AtomicU64);

impl Latest {
    /// Bring `now_ms`, before a bucket is read or charged at it.
    fn advance(&self, now_ms: u64) {
        if now_ms > self.0.load(Ordering::Relaxed) {
            self.0.fetch_max(now_ms, Ordering::Relaxed);
        }
    }

    /// The latest time brought, in nanoseconds. Read AFTER the bucket's word
    /// is loaded: whoever last charged the bucket advanced this first, so the
    /// time it charged at is seen too.
    fn ns(&self) -> u64 {
        self.0.load(Ordering::Relaxed).saturating_mul(NS_PER_MS)
    }
}

/// A statement's place in its realm's tally: where the tally is — by its
/// slot in the table, with no share of it whose count every admission of the
/// realm writes (ledger L-388) — and whether the statement is counted among
/// the realm's running ones. Given back by the table as the statement ends,
/// however it ends ([`RealmTable::give_back`]); while its admission is still
/// being decided, by [`Placing`].
struct RealmPlace {
    at: RealmAt<RealmTally>,
    /// It is counted among the realm's running statements.
    running: bool,
}

/// A statement's place in its realm while its admission is decided: given
/// back if the admission ends — refused, or unwound — before a ticket holds
/// it.
struct Placing<'a> {
    table: &'a RealmTable<RealmTally>,
    place: RealmPlace,
}

impl Placing<'_> {
    /// The realm's tally.
    fn tally(&self) -> &RealmTally {
        self.table.at(&self.place.at)
    }

    /// The place, for the ticket of the statement admitted: this one gives
    /// back nothing from now on.
    fn keep(mut self) -> RealmPlace {
        let running = std::mem::replace(&mut self.place.running, false);
        RealmPlace {
            at: self.place.at.clone(),
            running,
        }
    }
}

impl Drop for Placing<'_> {
    fn drop(&mut self) {
        if self.place.running {
            self.place.running = false;
            self.table.at(&self.place.at).running.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl RealmTable<RealmTally> {
    /// A statement's place given back: the realm runs one fewer.
    fn give_back(&self, place: RealmPlace) {
        if place.running {
            self.at(&place.at).running.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

const NS_PER_MS: u64 = 1_000_000;

const NS_PER_SEC: u128 = 1_000_000_000;

/// A token bucket many threads charge at once, held in one atomic word: the
/// time, in nanoseconds of its realm's clock ([`Latest`]), at which it is
/// full again. Taking `n` tokens moves that time `n` tokens' refill later;
/// until it has passed, the bucket holds its capacity less what refills in
/// the time left, and once it is more than a whole bucket's refill away the
/// bucket is in debt. One compare-and-swap a charge and no lock. Its
/// capacity and rate are the caller's, the same at every call: the
/// limiter's configuration.
#[derive(Debug, Default)]
struct SharedBucket {
    full_at_ns: AtomicU64,
}

impl SharedBucket {
    /// How long `n` tokens take to refill at `per_sec`, rounded up: rounding
    /// never mints a token.
    fn refill_ns(n: u64, per_sec: u64) -> u64 {
        let ns = (u128::from(n) * NS_PER_SEC).div_ceil(u128::from(per_sec.max(1)));
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    /// Of a bucket full at `full_at`, how much refill short of full it is at
    /// `now`, in token-nanoseconds — refill time multiplied by the rate, so
    /// it compares with a count of tokens times [`NS_PER_SEC`] exactly.
    fn short(full_at: u64, now: u64, per_sec: u64) -> u128 {
        u128::from(full_at.saturating_sub(now)) * u128::from(per_sec)
    }

    /// Token-nanoseconds as whole milliseconds at `per_sec`, rounded up.
    fn ms(excess: u128, per_sec: u64) -> u64 {
        u64::try_from(excess.div_ceil(u128::from(per_sec) * u128::from(NS_PER_MS))).unwrap_or(u64::MAX)
    }

    /// Take `n` tokens of a bucket of `capacity` refilled at `per_sec`, at
    /// the time `clock` reads, or say how long until they are there.
    fn try_take(&self, n: u64, capacity: u64, per_sec: u64, clock: &Latest) -> Result<(), u64> {
        if per_sec == 0 || n > capacity {
            return Err(u64::MAX);
        }
        // `n` tokens are there while the bucket is at most `capacity − n`
        // tokens short of full.
        let room = u128::from(capacity - n) * NS_PER_SEC;
        let mut cur = self.full_at_ns.load(Ordering::Acquire);
        loop {
            let now = clock.ns();
            let short = Self::short(cur, now, per_sec);
            if short > room {
                return Err(Self::ms(short - room, per_sec));
            }
            let next = cur.max(now).saturating_add(Self::refill_ns(n, per_sec));
            match self.full_at_ns.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(seen) => cur = seen,
            }
        }
    }

    /// Charge `n` tokens after the fact — rows a statement returned — going
    /// into debt if they are not there.
    fn debit(&self, n: u64, per_sec: u64, clock: &Latest) {
        let cost = Self::refill_ns(n, per_sec);
        let _ = self
            .full_at_ns
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.max(clock.ns()).saturating_add(cost)));
    }

    /// How long until a bucket of `capacity` in debt is out of it, at the
    /// time `clock` reads; `None` when it is not in debt.
    fn debt_ms(&self, capacity: u64, per_sec: u64, clock: &Latest) -> Option<u64> {
        if per_sec == 0 {
            return None;
        }
        let full_at = self.full_at_ns.load(Ordering::Acquire);
        let short = Self::short(full_at, clock.ns(), per_sec);
        let whole = u128::from(capacity) * NS_PER_SEC;
        (short > whole).then(|| Self::ms(short - whole, per_sec))
    }
}

/// Something counted per realm, found without a lock: an open-addressed
/// table whose slots are each claimed once for one realm, by
/// compare-and-swap, and never given back — a server's realms are its
/// configuration's, long-lived, and a realm's tally is never forgotten while
/// it is served. A realm's tally lives in its slot, and whatever counts in it
/// holds its place there by the slot's index ([`RealmAt::Slot`]): no share
/// of the tally whose count of references every one of the realm's
/// admissions would write, on a line of its own beside the tally's (ledger
/// L-388).
///
/// Sized for ten thousand realms and more — the owner's rule for a
/// per-tenant structure (owner decisions of 2026-10-17, item 48) — and made
/// a chunk of slots at a time, as realms arrive, so a server of few realms
/// makes few. A realm whose every slot within reach is another's is kept in a
/// bounded map under a lock instead, so a server of more realms than the
/// table holds is still exact, only slower past them.
struct RealmTable<T> {
    /// The slots, [`REALM_CHUNK`] to a chunk, each chunk made when a realm
    /// first claims a slot in it.
    chunks: Box<[OnceLock<Box<RealmChunk<T>>>]>,
    /// Realms past the table: at most its cap, unless more than that are in
    /// use at once.
    overflow: Mutex<Bounded<Realm, Arc<T>>>,
}

/// [`REALM_CHUNK`] slots of a [`RealmTable`]: the realm each is claimed for,
/// plus one (`0` — free), and each one's tally.
struct RealmChunk<T> {
    realms: Box<[AtomicU64]>,
    tallies: Box<[T]>,
}

/// Where a realm's tally is: a slot of the table, by its index — what a
/// statement's place is held by — or, past the table, a share of the tally
/// its overflow map keeps, which keeps it from being forgotten.
enum RealmAt<T> {
    Slot(usize),
    Overflow(Arc<T>),
}

impl<T> Clone for RealmAt<T> {
    fn clone(&self) -> Self {
        match self {
            RealmAt::Slot(index) => RealmAt::Slot(*index),
            RealmAt::Overflow(tally) => RealmAt::Overflow(Arc::clone(tally)),
        }
    }
}

/// Slots in a [`RealmTable`]: a power of two, about three for each of ten
/// thousand realms, so a realm's lookup rarely tries past its own slot.
const REALM_SLOTS: usize = 32_768;

/// Slots made at once: a chunk of a [`RealmTable`].
const REALM_CHUNK: usize = 256;

/// How many slots a realm's lookup tries, from its own, before the overflow
/// map.
const REALM_PROBES: usize = 16;

impl<T: Default> RealmTable<T> {
    /// A table, whose overflow map holds at most `overflow` realms it may
    /// forget.
    fn new(overflow: usize) -> Self {
        RealmTable {
            chunks: (0..REALM_SLOTS / REALM_CHUNK).map(|_| OnceLock::new()).collect(),
            overflow: Mutex::new(Bounded::new(overflow)),
        }
    }

    /// Where `realm`'s lookup starts: Fibonacci hashing, so realms numbered
    /// one after another spread over the table.
    fn home(realm: Realm) -> usize {
        (u64::from(realm.0).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - REALM_SLOTS.trailing_zeros())) as usize
    }

    /// The chunk slot `index` is in, made if it is not yet.
    fn chunk(&self, index: usize) -> &RealmChunk<T> {
        self.chunks[index / REALM_CHUNK].get_or_init(|| {
            Box::new(RealmChunk {
                realms: (0..REALM_CHUNK).map(|_| AtomicU64::new(0)).collect(),
                tallies: (0..REALM_CHUNK).map(|_| T::default()).collect(),
            })
        })
    }

    /// Where `realm`'s tally is, made if it has none. Of the overflow map's,
    /// one is forgotten at its cap only when `keep` says nothing depends on
    /// it.
    fn get(&self, realm: Realm, keep: impl Fn(&Arc<T>) -> bool) -> RealmAt<T> {
        let tag = u64::from(realm.0) + 1;
        let home = Self::home(realm);
        for i in 0..REALM_PROBES {
            let index = (home + i) % REALM_SLOTS;
            let slot = &self.chunk(index).realms[index % REALM_CHUNK];
            let mut held = slot.load(Ordering::Acquire);
            if held == 0 {
                // Claimed here, or by whoever claimed it first — for this
                // realm or another.
                held = match slot.compare_exchange(0, tag, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => tag,
                    Err(other) => other,
                };
            }
            if held == tag {
                return RealmAt::Slot(index);
            }
        }
        let mut overflow = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
        RealmAt::Overflow(Arc::clone(overflow.touch_unless(&realm, || Arc::new(T::default()), keep)))
    }

    /// Where `realm`'s tally is, if it has one, without making one. A realm
    /// is never past a free slot of its own lookup — slots are claimed in the
    /// order it tries them, and none is given back — and a chunk not made
    /// yet is every slot of it free.
    fn find(&self, realm: Realm) -> Option<RealmAt<T>> {
        let tag = u64::from(realm.0) + 1;
        let home = Self::home(realm);
        for i in 0..REALM_PROBES {
            let index = (home + i) % REALM_SLOTS;
            let chunk = self.chunks[index / REALM_CHUNK].get()?;
            match chunk.realms[index % REALM_CHUNK].load(Ordering::Acquire) {
                0 => return None,
                held if held == tag => return Some(RealmAt::Slot(index)),
                _ => {}
            }
        }
        let overflow = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
        overflow.get(&realm).cloned().map(RealmAt::Overflow)
    }

    /// The tally `at` names.
    fn at<'a>(&'a self, at: &'a RealmAt<T>) -> &'a T {
        match at {
            RealmAt::Slot(index) => &self.chunk(*index).tallies[index % REALM_CHUNK],
            RealmAt::Overflow(tally) => tally,
        }
    }

    /// Realms with a tally now: the slots claimed, and the overflow map's.
    /// A read of every slot made and one lock, for a report, never a
    /// statement.
    fn len(&self) -> usize {
        self.claimed() + self.overflow.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The slots claimed, each for one realm: a read of every slot made.
    fn claimed(&self) -> usize {
        self.chunks
            .iter()
            .filter_map(OnceLock::get)
            .map(|c| c.realms.iter().filter(|r| r.load(Ordering::Acquire) != 0).count())
            .sum()
    }
}

/// The limits, for every principal the server serves and every realm they
/// act in. The principals' tallies are sharded, so two principals rarely
/// meet on one lock, and each shard's map is bounded; the realms' are
/// atomics, found without a lock.
pub struct Limiter {
    cfg: LimitConfig,
    shards: Box<[Arc<Shard>]>,
    realms: Arc<RealmTable<RealmTally>>,
    /// The realms served, when the realm-wide limits apply only while there
    /// are two or more; `None` — they always apply.
    served: Option<Arc<RealmsServed>>,
}

/// Shards of the connections the principals hold, and the most of their
/// tallies: a power of two. However evenly a hash spreads them, sixteen
/// principals on sixteen shards share one in 7.5 pairs on average, and on
/// sixty-four in about two (ledger L-1639).
const SHARDS: usize = 64;

/// How many shards a limiter tracking `tracked` principals keeps their
/// tallies in: [`SHARDS`], or fewer, as many as leave each shard room for
/// two principals of the cap, which each shard keeps its share of. On every
/// one of [`SHARDS`] a small cap's shares would round up to one, past the cap
/// it was set to, and two principals meeting on a shard would forget each
/// other in turn.
fn tally_shards(tracked: usize) -> usize {
    let room = (tracked / 2).max(1);
    (1usize << room.ilog2()).min(SHARDS)
}

/// FNV-1a over `bytes`, as a shard: spreading, not secrecy. Its low bits
/// depend only on the low bits of every byte, and a change in its last bytes
/// never reaches its high ones, so it is finished by a Fibonacci multiply,
/// which carries every bit of it into the high bits the shard is read from:
/// read off the low four bits, principals whose subjects differed only in
/// their high nibbles met on one shard's lock and its share of `tracked`
/// (ledger L-1065).
fn fnv_shard(bytes: impl Iterator<Item = u8>, shards: usize) -> usize {
    high_bits(fnv(bytes).wrapping_mul(0x9E37_79B9_7F4A_7C15), shards)
}

/// FNV-1a over `bytes`, unfinished.
fn fnv(bytes: impl Iterator<Item = u8>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// A finished hash's high bits, as many as `shards` takes: its top word
/// times the count.
fn high_bits(finished: u64, shards: usize) -> usize {
    ((u128::from(finished) * shards as u128) >> 64) as usize
}

/// The shard, of `shards`, the tally of `(issuer, subject)` acting in
/// `realm` is in: FNV-1a finished by murmur3's `fmix64`, which carries every
/// bit of it into every other. The realm's four bytes come after the subject,
/// and for the low realms a server's first tenants have, three of them are
/// zero: steps that only multiply, after which the Fibonacci finish of
/// [`fnv_shard`] spread subjects that count up unevenly. Sixteen consecutive
/// ids of an identity provider in one of realms 1 to 32 shared a shard in 3.8
/// pairs on average, 5.55 in realm 1 and 8.02 in realm 6, where random names
/// share in 1.88 (ledger L-1761). The full mix spreads every family of names
/// as random ones, in every realm; where the subject ends what is hashed, as
/// in [`principal_shard`], the Fibonacci finish spreads them as well or
/// better, and is kept.
fn shard_of(issuer: &str, subject: &str, realm: Realm, shards: usize) -> usize {
    let mut h = fnv(issuer.bytes().chain([0]).chain(subject.bytes()).chain(realm.0.to_be_bytes()));
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    high_bits(h, shards)
}

impl Limiter {
    /// A limiter enforcing `cfg`.
    pub fn new(cfg: LimitConfig) -> Limiter {
        let shards = tally_shards(cfg.tracked);
        let per = cfg.tracked.div_ceil(shards).max(1);
        // Realms are the coordinates the server serves, which its
        // configuration bounds; past the table's slots the cap is a
        // backstop, and a realm with a statement running or rows owed is
        // never the one forgotten.
        let realms = Arc::new(RealmTable::new(cfg.tracked.max(1)));
        Limiter {
            cfg,
            shards: (0..shards)
                .map(|_| {
                    Arc::new(Shard {
                        tallies: Mutex::new(Bounded::new(per)),
                        realms: Arc::clone(&realms),
                    })
                })
                .collect(),
            realms,
            served: None,
        }
    }

    /// A limiter enforcing `cfg`, whose realm-wide limits apply only while
    /// `realms` counts two or more: a server of one tenant holds each of its
    /// identities to its own limits, and the tenant to none beside them.
    /// Read at every admission, so a second realm served from now on is held
    /// to its share from its first statement.
    pub fn with_realms(cfg: LimitConfig, realms: Arc<RealmsServed>) -> Limiter {
        Limiter {
            served: Some(realms),
            ..Limiter::new(cfg)
        }
    }

    /// The limits it enforces.
    pub fn config(&self) -> LimitConfig {
        self.cfg
    }

    /// Admit one statement by `(issuer, subject)` in `realm` at `now_ms`, or
    /// refuse it. Never waits. The principal's limits are weighed first, and
    /// then its realm's; nothing is taken from either unless both admit it.
    /// A principal already tallied is found by its strings, borrowed: the
    /// first admission of a principal keeps one copy of them with its tally,
    /// which its tickets share.
    pub fn admit(&self, issuer: &str, subject: &str, realm: Realm, now_ms: u64) -> Result<Ticket, Refusal> {
        self.admit_keyed(issuer, subject, realm, now_ms, None)
    }

    /// [`Limiter::admit`], for a session standing on `standing`: the
    /// principal's tally is keyed by the standing, shared, and the ticket
    /// holds the session's own, so a statement's admission copies no string
    /// of its principal and writes no count another session's statements
    /// write but its shard's (ledger L-1244).
    pub fn admit_as(&self, standing: &Arc<crate::Standing>, realm: Realm, now_ms: u64) -> Result<Ticket, Refusal> {
        let (issuer, subject) = standing.who();
        self.admit_keyed(issuer, subject, realm, now_ms, Some(standing))
    }

    /// [`Limiter::admit`]: keyed, if the principal is new, by `standing`
    /// when there is one, else by a copy of its strings.
    fn admit_keyed(
        &self,
        issuer: &str,
        subject: &str,
        realm: Realm,
        now_ms: u64,
        standing: Option<&Arc<crate::Standing>>,
    ) -> Result<Ticket, Refusal> {
        let cfg = self.cfg;
        let shard = &self.shards[shard_of(issuer, subject, realm, self.shards.len())];
        let mut tallies = shard.tallies.lock().unwrap_or_else(|e| e.into_inner());
        let (key, t) = tallies.touch_unless_by(
            &(issuer, subject, realm) as &dyn KeyParts,
            || Key {
                who: match standing {
                    Some(s) => Who::Standing(Arc::clone(s)),
                    None => Who::Named(Arc::new((issuer.to_string(), subject.to_string()))),
                },
                realm,
            },
            || Tally::new(cfg.statement_burst, cfg.statements_per_sec, cfg.rows_burst, cfg.rows_per_sec, now_ms),
            |t| t.holds(now_ms),
        );
        let mut refusal = if cfg.concurrent_statements > 0 && t.running >= cfg.concurrent_statements {
            Some((Limited::Concurrency, 0))
        } else if let Some(ms) = (cfg.rows_per_sec > 0).then(|| t.rows.debt_ms(now_ms)).flatten() {
            Some((Limited::Rows, ms))
        } else if cfg.statements_per_sec > 0 {
            t.statements.ready(1, now_ms).err().map(|ms| (Limited::Statements, ms))
        } else {
            None
        };
        // The realm's, in its atomics, while the principal's lock is held so
        // the principal's answer cannot change meanwhile: only once the realm
        // has admitted the statement is anything taken from the principal.
        // Not the system realm's: no tenant's, but the server's own
        // administrators', whom the operator declares — the realm-wide
        // limits stop a tenant minting identities, and held to one there,
        // the operator's automation spending it refused its security
        // administrator's next statement.
        let realm_limited =
            cfg.realm_limited() && realm != crate::SYSTEM_REALM && self.served.as_ref().is_none_or(|r| r.divided());
        let mut held = None;
        if refusal.is_none() && realm_limited {
            match self.admit_in_realm(realm, now_ms) {
                Ok(placing) => held = Some(placing),
                Err(refused) => refusal = Some(refused),
            }
        }
        match refusal {
            None => {
                // Decided. The principal's count and the ticket that frees it
                // are made together, after this point: a crash here leaves
                // nothing of the principal's counted as running, never a slot
                // no ticket will free — and the realm's place, held by
                // `held`, is given back as it unwinds.
                crash_point("limit.between_admitting_a_statement_and_counting_it");
                if cfg.statements_per_sec > 0 {
                    let _ = t.statements.try_take(1, now_ms);
                }
                t.running += 1;
                counted!("limit.statements admitted");
                // The session's own standing, or a share of the copy the
                // tally keeps: nothing is copied.
                let who = match standing {
                    Some(s) => Who::Standing(Arc::clone(s)),
                    None => key.who.clone(),
                };
                Ok(Ticket {
                    who,
                    realm,
                    shard: Arc::clone(shard),
                    running: true,
                    place: held.map(Placing::keep),
                })
            }
            Some((why, retry_after_ms)) => {
                match why {
                    Limited::Statements => {
                        sometimes!("limit.a statement was refused at its principal's rate", true);
                    }
                    Limited::Rows => {
                        sometimes!("limit.a statement was refused while its principal's rows were in debt", true);
                    }
                    Limited::Concurrency => {
                        sometimes!("limit.a statement was refused at its principal's concurrency", true);
                    }
                    Limited::RealmStatements => {
                        sometimes!("limit.a statement was refused at its realm's rate", true);
                    }
                    Limited::RealmRows => {
                        sometimes!("limit.a statement was refused while its realm's rows were in debt", true);
                    }
                    Limited::RealmConcurrency => {
                        sometimes!("limit.a statement was refused at its realm's concurrency", true);
                    }
                }
                counted!("limit.statements refused");
                // On the principal's record, whichever limit it met: the
                // trail says who was refused, and how often, an interval at
                // a time.
                t.refused += 1;
                let due = t
                    .last_audit_ms
                    .is_none_or(|last| now_ms.saturating_sub(last) >= cfg.audit_every_ms);
                let audit = due.then(|| {
                    let n = t.refused;
                    t.refused = 0;
                    t.last_audit_ms = Some(now_ms);
                    n
                });
                Err(Refusal {
                    why,
                    retry_after_ms,
                    audit,
                })
            }
        }
    }

    /// One statement's place in `realm`'s tally, or the realm's limit that
    /// refuses it: a place among its running statements first, given back
    /// if its rows or its rate then refuse — so a statement refused takes
    /// nothing — then its rows, then a token of its rate. The place is held
    /// by the realm's slot, and given back by it.
    fn admit_in_realm(&self, realm: Realm, now_ms: u64) -> Result<Placing<'_>, (Limited, u64)> {
        let cfg = self.cfg;
        let rows_burst = cfg.realm_rows_burst.max(1);
        let at = self.realms.get(realm, |t| {
            Arc::strong_count(t) > 1 || t.rows.debt_ms(rows_burst, cfg.realm_rows_per_sec, &t.latest).is_some()
        });
        let tally = self.realms.at(&at);
        tally.latest.advance(now_ms);
        let counted = cfg.realm_concurrent_statements > 0;
        if counted
            && tally
                .running
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < cfg.realm_concurrent_statements).then_some(n + 1)
                })
                .is_err()
        {
            return Err((Limited::RealmConcurrency, 0));
        }
        let placing = Placing {
            table: &self.realms,
            place: RealmPlace { at, running: counted },
        };
        let tally = placing.tally();
        if let Some(ms) = tally.rows.debt_ms(rows_burst, cfg.realm_rows_per_sec, &tally.latest) {
            return Err((Limited::RealmRows, ms));
        }
        if cfg.realm_statements_per_sec > 0 {
            tally
                .statements
                .try_take(1, cfg.realm_statement_burst.max(1), cfg.realm_statements_per_sec, &tally.latest)
                .map_err(|ms| (Limited::RealmStatements, ms))?;
        }
        Ok(placing)
    }

    /// A statement ended, having returned `rows` rows: its principal's
    /// concurrency and its realm's free, and its rows are charged to both.
    pub fn finish(&self, mut ticket: Ticket, rows: u64, now_ms: u64) {
        let cfg = self.cfg;
        if ticket.running {
            ticket.running = false;
            let (issuer, subject) = ticket.who.parts();
            let mut tallies = ticket.shard.tallies.lock().unwrap_or_else(|e| e.into_inner());
            // Present: a principal with a statement running is never evicted.
            if let Some(t) = tallies.get_mut_by(&(issuer, subject, ticket.realm) as &dyn KeyParts) {
                t.running = t.running.saturating_sub(1);
                if cfg.rows_per_sec > 0 && rows > 0 {
                    t.rows.debit(rows, now_ms);
                }
            }
        }
        // The realm's after the principal's lock is let go: its tallies need
        // none.
        if let Some(place) = ticket.place.take() {
            let realms = &ticket.shard.realms;
            if cfg.realm_rows_per_sec > 0 && rows > 0 {
                let tally = realms.at(&place.at);
                tally.latest.advance(now_ms);
                tally.rows.debit(rows, cfg.realm_rows_per_sec, &tally.latest);
            }
            realms.give_back(place);
        }
    }

    /// Principals tracked right now, across every shard.
    pub fn tracked(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.tallies.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    /// Realms whose tallies are kept right now: the table's slots claimed,
    /// which are never given back, and the realms in its overflow map past
    /// them.
    pub fn realms_tracked(&self) -> usize {
        self.realms.len()
    }

    /// The most realms [`Limiter::realms_tracked`] counts while none has a
    /// statement running or rows owed: every slot of the table, and the
    /// overflow map's cap, `tracked` (one at least).
    pub fn realms_cap(&self) -> usize {
        REALM_SLOTS + self.cfg.tracked.max(1)
    }
}

/// Connections held by authenticated sessions, per principal and per realm
/// (remediation plan M41). `max_connections` bounds the process, and nothing
/// bounded one tenant inside it: one realm's sessions could hold every slot,
/// and every other tenant's next connection was closed as it was accepted.
/// The system realm, the server's own administrators', is held to no realm's
/// share, as the [`Limiter`] holds it to no realm-wide limit; each of its
/// principals still is to its own cap.
/// A session takes a [`ConnectionHold`] when its LOGON binds it, and gives it
/// back when its connection ends, or moves it when it logs on again.
///
/// A principal's count is kept only while it holds a connection, so the
/// principals' are bounded by the connections open — never by how many
/// principals have ever logged on — and sharded, so two principals' LOGONs
/// rarely meet on one lock. A realm's is an atomic, found without a lock, as
/// the limiter's realm tallies are.
pub struct ConnectionCaps {
    per_principal: usize,
    per_realm: usize,
    /// The realms served, when the realm's cap applies only while there are
    /// two or more; `None` — it always applies.
    served: Option<Arc<RealmsServed>>,
    principals: Box<[Mutex<PrincipalsHeld>]>,
    realms: RealmTable<RealmConnections>,
}

/// One shard of the connections each principal holds: `(issuer, subject)`
/// to how many, kept only while it holds one.
type PrincipalsHeld = BTreeMap<(String, String), usize>;

/// The connections one realm's sessions hold.
#[derive(Debug, Default)]
#[repr(align(64))]
struct RealmConnections {
    held: AtomicUsize,
}

/// Why a LOGON was refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRefusal {
    /// Its principal holds this many connections already, its most.
    Principal {
        /// The cap.
        cap: usize,
    },
    /// Its realm holds this many of the server's connections already, its
    /// share.
    Realm {
        /// The cap.
        cap: usize,
    },
}

impl ConnectionRefusal {
    /// The cap's name, for the audit record.
    pub fn bucket(self) -> &'static str {
        match self {
            ConnectionRefusal::Principal { .. } => "principal connections",
            ConnectionRefusal::Realm { .. } => "realm connections",
        }
    }
}

fn principal_shard(p: &(String, String)) -> usize {
    fnv_shard(p.0.bytes().chain([0]).chain(p.1.bytes()), SHARDS)
}

impl ConnectionCaps {
    /// Caps of `per_principal` connections for one principal and
    /// `per_realm` for every session of one realm together; `0` turns one
    /// off.
    pub fn new(per_principal: usize, per_realm: usize) -> Arc<ConnectionCaps> {
        ConnectionCaps::build(per_principal, per_realm, None)
    }

    /// [`ConnectionCaps::new`], with the realm's cap applied only while
    /// `realms` counts two or more: a server of one tenant gives it every
    /// connection. Read at every hold, so a second realm served from now on
    /// divides the connections from its first LOGON.
    pub fn with_realms(per_principal: usize, per_realm: usize, realms: Arc<RealmsServed>) -> Arc<ConnectionCaps> {
        ConnectionCaps::build(per_principal, per_realm, Some(realms))
    }

    fn build(per_principal: usize, per_realm: usize, served: Option<Arc<RealmsServed>>) -> Arc<ConnectionCaps> {
        Arc::new(ConnectionCaps {
            per_principal,
            per_realm,
            served,
            principals: (0..SHARDS).map(|_| Mutex::new(BTreeMap::new())).collect(),
            // A realm holding no connection is forgotten past the cap, and
            // every realm's count is kept while it holds one.
            realms: RealmTable::new(REALM_SLOTS),
        })
    }

    /// A connection for `(issuer, subject)` acting in `realm`, or the cap
    /// that refuses it. Never waits. The principal's cap is weighed first,
    /// under its shard's lock, and then the realm's; nothing is taken from
    /// either unless both admit it.
    pub fn hold(self: &Arc<Self>, issuer: &str, subject: &str, realm: Realm) -> Result<ConnectionHold, ConnectionRefusal> {
        let principal = (issuer.to_string(), subject.to_string());
        let mut principals = self.principals[principal_shard(&principal)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mine = principals.get(&principal).copied().unwrap_or(0);
        if self.per_principal > 0 && mine >= self.per_principal {
            return Err(ConnectionRefusal::Principal { cap: self.per_principal });
        }
        // No share for the system realm, whose sessions are the server's own
        // administrators', as the limiter holds it to no realm-wide limit:
        // the operator's automation holding a tenant's share of the
        // connections refused its security administrator's next.
        let per_realm = if realm != crate::SYSTEM_REALM && self.served.as_ref().is_none_or(|r| r.divided()) {
            self.per_realm
        } else {
            0
        };
        // Counted whether or not the share applies now, so the connections a
        // realm holds already count against it once a second realm is served.
        let at = self
            .realms
            .get(realm, |r| Arc::strong_count(r) > 1 || r.held.load(Ordering::Acquire) > 0);
        if self
            .realms
            .at(&at)
            .held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (per_realm == 0 || n < per_realm).then_some(n + 1))
            .is_err()
        {
            return Err(ConnectionRefusal::Realm { cap: per_realm });
        }
        principals.insert(principal.clone(), mine + 1);
        Ok(ConnectionHold {
            caps: Arc::clone(self),
            principal,
            realm,
            at,
        })
    }

    /// Connections `realm`'s sessions hold now.
    pub fn held_by_realm(&self, realm: Realm) -> usize {
        self.realms
            .find(realm)
            .map_or(0, |at| self.realms.at(&at).held.load(Ordering::Acquire))
    }
}

/// One session's place under [`ConnectionCaps`], given back when it drops.
pub struct ConnectionHold {
    caps: Arc<ConnectionCaps>,
    principal: (String, String),
    realm: Realm,
    /// Where its realm's count is: given back there, by its slot.
    at: RealmAt<RealmConnections>,
}

impl std::fmt::Debug for ConnectionHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionHold").field("realm", &self.realm).finish_non_exhaustive()
    }
}

impl Drop for ConnectionHold {
    fn drop(&mut self) {
        {
            let mut principals = self.caps.principals[principal_shard(&self.principal)]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match principals.get_mut(&self.principal) {
                Some(n) if *n > 1 => *n -= 1,
                Some(_) => {
                    principals.remove(&self.principal);
                }
                None => {}
            }
        }
        self.caps.realms.at(&self.at).held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Rate limiting, as a registered subsystem.
pub struct LimitSeam;

impl Subsystem for LimitSeam {
    const NAME: &'static str = "limit";

    fn register() -> Registration {
        Registration::new()
            .crash_point("limit.between_admitting_a_statement_and_counting_it")
            .sometimes("limit.a statement was refused at its principal's rate")
            .sometimes("limit.a statement was refused while its principal's rows were in debt")
            .sometimes("limit.a statement was refused at its principal's concurrency")
            .sometimes("limit.a statement was refused at its realm's rate")
            .sometimes("limit.a statement was refused while its realm's rows were in debt")
            .sometimes("limit.a statement was refused at its realm's concurrency")
            .counter("limit.statements admitted")
            .counter("limit.statements refused")
            .counter("limit.statements ended without being finished")
            .gate(
                Gate::new(
                    "a limited statement is refused with a retry time, never waited on",
                    Canary::new("g4-a-statement-past-its-principals-rate-is-admitted"),
                ),
            )
            .gate(
                Gate::new(
                    "the limiter's state is bounded however many principals it sees",
                    Canary::new("g4-the-limiter-tracks-every-principal"),
                ),
            )
            .gate(
                Gate::new(
                    "a principal's concurrency holds however many other principals churn the cap",
                    Canary::new("g4-a-principal-with-a-statement-running-is-evicted"),
                ),
            )
            .gate(
                Gate::new(
                    "rows are charged when a statement ends, and a principal in debt is refused its next",
                    Canary::new("g4-a-statements-rows-are-never-charged"),
                ),
            )
            .gate(
                Gate::new(
                    "a realm's principals together are held to the realm's limits, however many there are",
                    Canary::new("g4-a-realms-principals-are-weighed-alone"),
                ),
            )
            .gate(
                Gate::new(
                    "a principal in debt keeps its debt however many other principals churn the cap",
                    Canary::new("g4-a-principal-in-debt-is-evicted"),
                ),
            )
    }
}

#[cfg(test)]
impl Limiter {
    /// How many shares of `realm`'s tally are held besides the table's own:
    /// the tickets of its admissions, each a count of references every one
    /// of them writes.
    fn realm_shares(&self, realm: Realm) -> usize {
        match self.realms.find(realm) {
            Some(RealmAt::Overflow(t)) => Arc::strong_count(&t) - 2,
            _ => 0,
        }
    }

    /// Realms whose tallies are kept past the table's slots, in the overflow
    /// map under its lock.
    fn realms_past_the_table(&self) -> usize {
        self.realms.overflow.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Realms whose tallies are kept in a slot of the table.
    #[cfg(test)]
    fn realms_in_slots(&self) -> usize {
        self.realms.claimed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shard the tally of `(issuer, subject)` acting in `realm` is in.
    fn shard_for(issuer: &str, subject: &str, realm: Realm) -> usize {
        shard_of(issuer, subject, realm, SHARDS)
    }

    /// The shard of `l` the tally of `(issuer, subject)` acting in `realm` is
    /// in.
    fn shard_in(l: &Limiter, issuer: &str, subject: &str, realm: Realm) -> usize {
        shard_of(issuer, subject, realm, l.shards.len())
    }

    fn limiter(f: impl FnOnce(&mut LimitConfig)) -> Limiter {
        let mut cfg = LimitConfig::default();
        f(&mut cfg);
        Limiter::new(cfg)
    }

    /// Twenty subjects whose every byte has the same low four bits.
    fn alike_in_their_low_bits() -> Vec<String> {
        "AQaq".chars().flat_map(|a| "0@P`p".chars().map(move |b| format!("{a}{b}"))).collect()
    }

    /// Principals spread over the shards however they differ (ledger
    /// L-1065): FNV-1a's low four bits depend only on the low four bits of
    /// every byte, so subjects alike there met on one shard's lock and its
    /// share of `tracked` — at 10 realms, 9 of the sweep's 10 principals on
    /// one, and 3 of 10 kept under a cap of 32. Its high bits alone are no
    /// better: a change in the last bytes, the realm's, never reaches them.
    #[test]
    fn principals_that_differ_in_their_high_bits_spread_over_the_limiters_shards() {
        let spread = |shards: Vec<usize>| shards.into_iter().collect::<std::collections::BTreeSet<_>>().len();
        let sweep = spread((1..=10).map(|i| shard_for("local", &format!("t{i}"), Realm(i))).collect());
        assert!(sweep >= 8, "the sweep's ten principals, t<i> in realm i, met on {sweep} shards of {SHARDS}");
        let realms = spread((1..=10).map(|i| shard_for("local", "t1", Realm(i))).collect());
        assert!(realms >= 8, "one subject in ten realms met on {realms} shards of {SHARDS}");
        let alike = alike_in_their_low_bits();
        let subjects = spread(alike.iter().map(|s| shard_for("local", s, Realm(1))).collect());
        assert!(subjects >= 8, "twenty subjects alike in their low bits met on {subjects} shards of {SHARDS}");
        let held = spread(alike.iter().map(|s| principal_shard(&("local".to_string(), s.clone()))).collect());
        assert!(held >= 8, "twenty principals' connections met on {held} shards of {SHARDS}");
        // Spread, the sweep's principals are each kept under a cap of 32.
        let l = limiter(|c| c.tracked = 32);
        for i in 1..=10 {
            let t = l.admit("local", &format!("t{i}"), Realm(i), 0).expect("admitted");
            l.finish(t, 0, 0);
        }
        assert_eq!(l.tracked(), 10, "of ten principals under a cap of 32, some were forgotten");
    }

    /// Sixteen principals of a realm, the sessions a host of sixteen threads
    /// serves at once, rarely share a shard's lock under the default cap
    /// (ledger L-1639). However evenly a hash spreads them, sixteen names on
    /// sixteen shards make 7.5 pairs that share one on average, and with
    /// eight benchmark principals on seven shards an admission and its finish
    /// rose from 367–468 ns to 481–536 (a local run). Counted over sixty-four
    /// realms' sixteen numbered subjects each, the pairs sharing a shard must
    /// average fewer than 3.5.
    #[test]
    fn sixteen_principals_of_a_realm_rarely_share_one_of_the_limiters_shards() {
        let l = limiter(|_| {});
        let mut pairs = 0usize;
        for realm in 1..=64 {
            let mut held = std::collections::BTreeMap::<usize, usize>::new();
            for t in 0..16 {
                *held.entry(shard_in(&l, "local", &format!("user-{t}"), Realm(realm))).or_default() += 1;
            }
            pairs += held.values().map(|n| n * n.saturating_sub(1) / 2).sum::<usize>();
        }
        let mean = pairs as f64 / 64.0;
        assert!(
            mean < 3.5,
            "sixteen principals of a realm shared a shard in {mean:.2} pairs on average, of {} shards",
            l.shards.len()
        );
    }

    /// Principals named in sequence share the limiter's shards no more than
    /// random names do (ledger L-1761). A tally's hash takes the realm's four
    /// bytes after the subject, three of them zero in a low realm: steps that
    /// only multiply, after which a Fibonacci finish spread names that count
    /// up unevenly. Sixteen consecutive identity-provider ids of eighteen
    /// digits, as Zitadel's are, in realm 1 shared a shard in 5.55 pairs on
    /// average, and thirty-two in 20.3, where random names share in 1.88 and
    /// 7.75. Counted over sixty-four runs of each
    /// family, at sixteen and thirty-two principals of one realm, each must
    /// average under a quarter past random names' expectation.
    #[test]
    fn principals_named_in_sequence_share_the_limiters_shards_no_more_than_random_names_do() {
        let l = limiter(|_| {});
        let shards = l.shards.len();
        type Name = fn(u64, u64) -> (&'static str, String, Realm);
        let families: [(&str, Name); 3] = [
            ("consecutive identity-provider ids", |run, t| {
                ("https://auth.example", (263_904_598_235_464_451 + run * 1_000_000_007 + t).to_string(), Realm(1))
            }),
            ("subjects `user-N`", |run, t| ("local", format!("user-{t}"), Realm(run as u32 + 1))),
            ("subjects `pN`", |run, t| ("local", format!("p{t}"), Realm(run as u32 + 1))),
        ];
        for k in [16u64, 32] {
            let even = (k * (k - 1) / 2) as f64 / shards as f64;
            for (family, name) in families {
                let mut pairs = 0usize;
                for run in 0..64 {
                    let mut held = std::collections::BTreeMap::<usize, usize>::new();
                    for t in 0..k {
                        let (issuer, subject, realm) = name(run, t);
                        *held.entry(shard_in(&l, issuer, &subject, realm)).or_default() += 1;
                    }
                    pairs += held.values().map(|n| n * n.saturating_sub(1) / 2).sum::<usize>();
                }
                let mean = pairs as f64 / 64.0;
                assert!(
                    mean < 1.25 * even,
                    "{k} {family} of one realm shared a shard in {mean:.2} pairs on average, where random names \
                     share one in {even:.2}, of {shards} shards"
                );
            }
        }
    }

    /// A ticket holds its statement's place in its realm's tally by the
    /// realm's slot, and no share of the tally (ledger L-388): a share is a
    /// count of references every admission of the realm writes, on a line of
    /// its own beside the tally's. The place is given back whether the
    /// ticket is finished or dropped unfinished, as a statement that unwound.
    #[test]
    fn a_tickets_realm_place_is_given_back_when_it_drops_without_an_arc() {
        let l = limiter(|c| c.realm_concurrent_statements = 1);
        let t = l.admit("local", "alice", Realm(1), 0).expect("the realm's first");
        assert_eq!(
            l.realm_shares(Realm(1)),
            0,
            "the ticket holds a share of its realm's tally: every admission writes its count of references"
        );
        assert_eq!(
            l.admit("local", "bob", Realm(1), 0).expect_err("past the realm's concurrency").why,
            Limited::RealmConcurrency,
            "the ticket held no place in its realm"
        );
        drop(t);
        let again = l
            .admit("local", "bob", Realm(1), 0)
            .expect("the place of a ticket dropped unfinished was not given back");
        assert_eq!(l.realm_shares(Realm(1)), 0);
        l.finish(again, 0, 0);
        let last = l
            .admit("local", "carol", Realm(1), 0)
            .expect("the place of a ticket finished was not given back");
        drop(last);
    }

    /// The owner's rule for a per-tenant structure (owner decisions of
    /// 2026-10-17, item 48): designed and tested at ten thousand tenants. At
    /// ten thousand realms every realm's tally is in a slot of the table,
    /// found without a lock and held by its slot — none past it, in the
    /// overflow map behind its one lock, each ticket a share of its tally —
    /// and every realm's place is held and given back.
    #[test]
    fn every_realm_of_ten_thousand_holds_its_place_by_slot() {
        let l = limiter(|c| c.realm_concurrent_statements = 1);
        let tickets: Vec<Ticket> = (1..=10_000u32)
            .map(|r| l.admit("local", &format!("t{r}"), Realm(r), 0).expect("each realm's first"))
            .collect();
        let past = l.realms_past_the_table();
        assert_eq!(past, 0, "{past} of 10,000 realms were kept past the table, under its lock");
        assert_eq!(l.realms_tracked(), 10_000);
        for r in [1u32, 5_000, 10_000] {
            assert_eq!(l.realm_shares(Realm(r)), 0, "realm {r}'s ticket holds a share of its tally");
            assert_eq!(
                l.admit("local", "other", Realm(r), 0).expect_err("past its concurrency").why,
                Limited::RealmConcurrency,
                "realm {r}'s ticket held no place"
            );
        }
        drop(tickets);
        for r in 1..=10_000u32 {
            let t = l.admit("local", &format!("t{r}"), Realm(r), 0).expect("a realm's place was not given back");
            l.finish(t, 0, 0);
        }
    }

    /// Past the table's slots, a realm's tally is kept in the overflow map,
    /// and the report counts it there too: the realms tracked are the slots
    /// claimed and the overflow map's, so a server of more realms than the
    /// table places reports them all, within its cap. Ten thousand realms fit
    /// in the slots, so the report's own test cannot tell the overflow map's
    /// from them; fifty thousand cannot all be placed.
    #[test]
    fn the_realms_past_the_table_are_counted_beside_its_slots() {
        let l = limiter(|c| {
            c.realm_concurrent_statements = 1_000;
            c.tracked = 32;
        });
        for r in 1..=50_000u32 {
            let t = l.admit("local", "alice", Realm(r), 0).expect("each realm is new");
            l.finish(t, 0, 0);
        }
        let (slots, past) = (l.realms_in_slots(), l.realms_past_the_table());
        assert!(past > 0, "fifty thousand realms were all placed in the table's {slots} claimed slots");
        assert!(slots <= REALM_SLOTS, "{slots} slots claimed of {REALM_SLOTS}");
        assert_eq!(
            l.realms_tracked(),
            slots + past,
            "the report does not count the {past} realms past the table beside the {slots} in its slots"
        );
        assert!(l.realms_tracked() <= l.realms_cap());
    }

    /// A statement's admission copies no string of its principal (ledger
    /// L-1244): a principal's tally is keyed by its session's standing,
    /// shared, and the ticket holds the standing, not a copy of its issuer
    /// and subject. Two strings made and freed every admitted statement
    /// measured +85 to +198 ns at 1 to 16 threads.
    #[test]
    fn a_statements_admission_copies_no_string_of_its_principal() {
        let p = crate::Principal::new(crate::PrincipalParts {
            subject: "alice".into(),
            issuer: "local".into(),
            realms: [Realm(1)].into_iter().collect(),
            authenticated_at_ms: 1_000,
            ..crate::PrincipalParts::default()
        });
        let policy = crate::SessionPolicy::compile(&p, &crate::PolicySnapshot::new(), 1_000).expect("compiles");
        let standing = policy.standing();
        let alone = Arc::strong_count(standing);
        let l = limiter(|_| {});
        // The tally's key, in its map and in the map's age index, and the
        // ticket: three shares of the standing, and no copy of its strings.
        let t = l.admit_as(standing, Realm(1), 0).expect("admitted");
        assert_eq!(
            Arc::strong_count(standing),
            alone + 3,
            "the tally's key and the ticket do not hold the session's standing: they copied its strings"
        );
        l.finish(t, 1, 0);
        assert_eq!(Arc::strong_count(standing), alone + 2, "the finished ticket kept the standing");
        // Admitted again, nothing more is kept: the tally keeps its key.
        let t = l.admit_as(standing, Realm(1), 0).expect("admitted");
        assert_eq!(Arc::strong_count(standing), alone + 3);
        drop(t);
        assert_eq!(Arc::strong_count(standing), alone + 2);
        // Admitted by its strings, it is the same principal's tally.
        let t = l.admit("local", "alice", Realm(1), 0).expect("admitted");
        assert_eq!(l.tracked(), 1, "the principal admitted by its strings is another's tally");
        l.finish(t, 0, 0);
    }
}
