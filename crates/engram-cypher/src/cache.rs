//! A bounded cache of PARSED statements, keyed by their text — the first
//! layer of the remediation plan's P2 (the prepared-plan cache).
//!
//! Parsing is a pure function of the text: the same text always parses to
//! the same statement, whatever the data, the parameters or the session. So
//! a parsed statement can be reused by every session that sends the same
//! text, and never needs invalidating. An application sends a small set of
//! statements over and over with different parameters, which is the case
//! this is for.
//!
//! # One cache per tenant, never one shared
//!
//! The cache is PARTITIONED by a scope the caller names — the session's
//! `(realm, namespace)` — and a statement parsed in one scope is never
//! answered to another. A single shared cache would be a timing oracle:
//! statement text carries literals, so a tenant could send
//! `MATCH (u:User {email: 'victim@x.com'}) …` and time the parse, and a hit
//! would say that some OTHER tenant recently ran exactly that. Each scope has
//! its own least-recently-used order and its own bounds, so one tenant's
//! traffic cannot evict another's entries either.
//!
//! The number of scopes held is bounded too, and so is what every scope's
//! statements cost together ([`StatementCache::within`]): one budget, which
//! the server sizes from the memory it may use, where each scope's own
//! bounds alone let a client using namespace after namespace grow the cache
//! to some 32 GiB. Both bounds are divided into equal shares, one for each
//! tenant the server serves and one for its own realm
//! ([`StatementCache::dividing_by`]): a realm past its share of the scopes
//! gives up its own least recently used scope, never another realm's, and
//! past its share of the budget its own least recently used statements. One
//! order over every realm's scopes would let a realm rotating through its
//! namespaces drop another realm's scope whole, and whether its own oldest
//! scope still hit would tell it whether the other had run anything. A
//! statement that costs more than its realm's whole share is parsed and not
//! cached: caching it would drop it again at once, and every other statement
//! of the realm with it.
//!
//! # One budget for every worker's cache
//!
//! Each engine worker has a cache of its own, so a worker's lookups wait on
//! no other worker's lock: one cache all the workers shared cost a lookup
//! 19 microseconds at 32 workers, five times what parsing a short statement
//! costs. But the budget is the process's, and a tenant's share of it is
//! its own wherever its sessions run: the caches made together
//! ([`StatementCache::sharing`]) keep one account of what each realm holds
//! in all of them. A realm past its share gives up its least recently used
//! statement in the cache caching one more, once that cache holds half its
//! fair part of the share; below that, the caches holding more than their
//! fair part are asked to give some up, and each does at its next
//! statement, under its own lock. For a realm cached in each worker's own
//! cache, no worker's thread waits on the lock of a cache another worker is
//! using; a realm whose statements are held in fewer caches (below) is
//! looked up, cached and given up under the lock of the cache it is held in,
//! by every worker serving it. A cache the realm's sessions have left
//! gives its statements up at once, so a worker they left never keeps the
//! realm's share. Past its share a realm caches about one miss in four.
//! Divided among the workers instead, a tenant's share was a worker's part of
//! its share, and at 10,000 tenants that was less than one statement.
//!
//! # A small share in one cache, which its workers share
//!
//! A cache a worker gives a realm's sessions holds its own copy of each of
//! their statements, so a tenant whose sessions ran on two workers parsed
//! every statement twice, held it twice, and paid the account the two
//! caches kept of it at every miss: at 10,000 tenants on an 8 GiB ceiling a
//! share holds a few statements, half as many held twice, and a parse step
//! cost 5.1 microseconds against 3.0 not caching (L-1616). So a realm's
//! statements are held in as many of the caches as its share gives
//! [`SPREAD_ROOM`] each, one at least, and every worker serving the realm
//! looks them up in one of those (`Pool::spread`): a large share — a server
//! of few tenants — in each worker's own cache, whose lookups wait on no
//! other worker's lock; a small one in one cache, where the realm's
//! statements are parsed and held once, and the workers serving it wait on
//! that cache's lock, which the few realms each cache is home to share. The
//! share is the same either way, and so is what a realm can learn: which
//! cache is home to a realm is fixed by the realm and the count of caches.
//!
//! A cache the account last showed the realm's share full in, holding at
//! least half its fair part of it and no cache the realm's sessions left
//! holding any, caches a miss of the realm past its share without the
//! account (`Full::local`): it gives up its own least recently used
//! statement under its own lock, as the account would have it do, and keeps
//! what it gave up set aside in the share, which the next statement it
//! caches there takes (`Full::slack`). Through the account, every miss such a
//! realm cached took the lock of the account's shard — which the realms of
//! every 256th number share, and every worker serving them — four times
//! (L-1616). A realm held in one cache, which the account showed holding it
//! alone, never needs the account again while the shares and the caches it
//! is spread over stay as they were; a realm held in more looks at it once
//! in `LEDGER_EVERY` of those misses, one lock, so that the account sees
//! each cache serving it still, and a cache the realm's sessions have left
//! is found and its room taken. What is set aside counts as held, so the
//! share holds, and it goes back to the account as soon as anything else
//! needs it: the realm spread over more caches or fewer, a miss there that
//! needs the account's room, the shares divided again, a scope of the realm
//! there dropped, its room asked for, or the cache let go.
//!
//! Divided by the tenants served, and not by the realms that have used the
//! cache so far, no realm's share changes when another realm first uses it,
//! so no realm can learn that another has (L-1184). The shares change only
//! when the count does — an operator serving another tenant — and every
//! realm then over the new shares gives up its least recently used scopes
//! and statements at that moment. A cache told no count divides among the
//! realms held, and so does one holding more realms than the count and its
//! own: then a realm's first statement shrinks the shares, a realm that held
//! more than the new share sees its scopes past it miss, and that first
//! statement drops them, outside the lock, its time saying roughly how many.
//! Nothing a realm runs after its first statement moves another realm's
//! scopes: no realm is left over its share, so a realm's new scope never
//! needs another's room.
//!
//! A realm's scopes are kept until its own traffic drops them, since every
//! realm keeps at least one, or until it is shredded: a shred lets go of
//! every scope of the realm (`StatementCache::forget_realm`), and a `DROP
//! NAMESPACE` of the namespace's (`StatementCache::forget_scope`), with the
//! statement text and the literals they held, and nothing of either is
//! cached again: a statement of it in flight across the forget is parsed
//! and not held. A realm shredded no longer
//! counts among the realms held, so where the bounds are divided by those,
//! the share grows back, and a realm still held learns that a realm went
//! when scopes past the old share stop missing — as it learns an arrival.
//!
//! # What a statement costs
//!
//! Each statement is charged what it holds ([`StatementCache::charge_parsed`]):
//! its text, what parsing it built — walked once as it is cached, so a
//! client's choice of text cannot hold more than it is charged — and its
//! place in the cache.
//!
//! What it does NOT cache is a plan. This engine has no plan to cache: a
//! recogniser plans and executes in one step, and a plan depends on the data
//! (label sizes, sketches) and on the parameters (constant folding) as well
//! as the text. Caching plans needs a plan representation first; that is the
//! rest of P2.
//!
//! A statement that fails to parse is not cached: its error is cheap to
//! reproduce, and a client sending garbage should not evict real work.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::stmt::{IndexHint, Stmt};
use crate::{ParseError, parse_any_hinted};

mod held;
mod pressure;

/// The bytes `e` owns on the heap: what a copy of it takes besides its own
/// size. Counted by one walk of it.
pub fn expr_bytes(e: &crate::ast::Expr) -> usize {
    held::expr(e)
}

/// A cache partition: the session's `(realm, namespace)`.
pub type CacheScope = (u32, u32);

/// The planner hints naming an index a statement's MATCH clauses carry
/// ([`crate::parse_any_hinted`]), held beside its parse so that a hit reads
/// them without parsing again (ledger L-2124): `None` for none, which nearly
/// every statement is, and which holds nothing.
pub type IndexHints = Option<Arc<[IndexHint]>>;

/// `hints`, as a statement holds them: `None` for none.
#[must_use]
pub fn held_hints(hints: Vec<IndexHint>) -> IndexHints {
    (!hints.is_empty()).then(|| Arc::from(hints))
}

/// A text parsed: its statement and its planner hints.
fn parsed(text: &str) -> Result<(Arc<Stmt>, IndexHints), ParseError> {
    parse_any_hinted(text).map(|(stmt, hints)| (Arc::new(stmt), held_hints(hints)))
}

/// Scopes held at once — or one for each realm, past this many realms —
/// divided among the tenants served, or the realms held: past its share a
/// realm's own least recently used scope is dropped whole
/// (`Scopes::touch`).
const SCOPES_MAX: usize = 4_096;

/// What each cached statement is charged besides its text and what parsing
/// it built ([`StatementCache::charge_parsed`]): its two places in its
/// scope's maps, each a key and a value in a tree whose nodes may be half
/// empty.
pub const ENTRY_BYTES: usize = 256;

/// How many statements a realm over its share gives up, at most, to cache
/// one more, before that one is parsed and not cached: other caches sharing
/// the budget may be caching the realm's statements as fast.
const EVICTIONS_PER_INSERT: usize = 64;

/// Of a realm's statements missed while its share is full, about one in this
/// many is cached, giving up one of the realm's for it; the rest are parsed
/// and not cached. A realm whose statements outrun its share gave up one and
/// cached one at every miss, and its misses cost more than parsing alone;
/// cached one in four, a statement run often is cached soon, and one run
/// once seldom pushes it out. Decided by the cache that missed, under its own
/// lock — so a miss not cached touches nothing another worker's cache uses —
/// from a sequence of its own for the realm, so whether a realm's statement
/// is cached never depends on another realm's; and not by a count, which a
/// realm alternating one statement with misses of others would never have
/// cached.
const ADMIT_ONE_IN: u64 = 4;

/// The shards the account of what each realm holds is kept in, so caches
/// caching different tenants' statements seldom wait on one lock.
const LEDGER_SHARDS: usize = 256;

/// What a realm's share must give each cache for its statements to be
/// cached in every worker's own cache (L-1616): below it, in as many caches
/// as the share gives this each, one at least (`Pool::spread`). About 250
/// short statements, or 50 of the LDBC SNB reads.
pub const SPREAD_ROOM: usize = 1 << 20;

/// How many of a realm's misses past its share a cache caches without the
/// account (`Full::local`), the realm held in more caches than one, before
/// it looks at the account again, under one lock of its shard (L-1616): to
/// be seen serving the realm still, and to find whether the share has room,
/// whether a cache the realm's sessions have left holds some of it, and
/// whether this one still holds half its fair part. Through the account,
/// each of those misses took the shard's lock four times. A cache the
/// realm's sessions have left is found so after [`STALE_TURNS`] times as
/// many of those looks as the realm holds statements, and its room is then
/// taken through the account, as before.
const LEDGER_EVERY: u32 = 16;

/// How many turns of a realm's statements a cache sits out before it is
/// taken for one the realm's sessions have left ([`Holder::stale`]). One
/// turn took two caches both serving a realm, each a turn behind the other
/// now and then, for caches left: each then took the other's statements
/// under the other's lock, which the other's thread parked behind.
const STALE_TURNS: u64 = 4;

/// What a cache (or one scope of it) holds and has done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatementCacheStats {
    /// Parses answered from the cache.
    pub hits: u64,
    /// Parses that ran the parser.
    pub misses: u64,
    /// Statements held.
    pub entries: usize,
    /// Bytes of statement text held.
    pub bytes: usize,
    /// Statements dropped to stay within the bounds.
    pub evictions: u64,
    /// What the statements held cost, as the process's budget counts them
    /// ([`StatementCache::charge_parsed`]): their text and what parsing it
    /// built.
    pub charged: usize,
    /// Statements parsed and not cached: each costing more than its realm's
    /// whole share of the budget, missed while the share was full and not
    /// drawn to be cached, or waiting for room another worker's cache was
    /// asked to give up. Of the whole cache only, never of a scope.
    pub uncached: u64,
}

/// A bounded cache of parsed statements, partitioned by scope. See the
/// module comment.
pub struct StatementCache {
    max_entries: usize,
    max_bytes: usize,
    /// This cache's place among the caches sharing its budget.
    me: usize,
    /// This cache's scopes, behind its own lock, and what it was asked to
    /// give up.
    inner: Arc<Member>,
    /// The budget, and what every cache sharing it holds of each realm.
    pool: Arc<Pool>,
    /// Statements parsed and not cached ([`StatementCacheStats::uncached`]).
    uncached: AtomicU64,
}

/// One cache of the caches sharing a budget.
#[derive(Default)]
struct Member {
    scopes: Mutex<Scopes>,
    /// Whether another cache asked this one to give up statements of the
    /// realms in `dues`: read at every statement, so a worker's own thread
    /// gives them up under its own lock, which no other worker's waits on.
    owes: AtomicBool,
    /// The realms it was asked to give up statements of
    /// ([`Holding::owed`]).
    dues: Mutex<Vec<u32>>,
}

/// A count of the tenants served, read each time the bounds are divided.
type Served = Arc<dyn Fn() -> usize + Send + Sync>;

/// What the bounds are divided by now: the tenants served, as last counted
/// (`None` for a cache told no count), the budget, and the realms held.
#[derive(Clone, Copy)]
struct Bounds {
    served: Option<usize>,
    budget: usize,
    held: usize,
}

/// The budget the caches made together share (L-1186), and what each of
/// them holds of each realm: a realm's share is of the process's budget,
/// whichever caches hold it.
struct Pool {
    budget: usize,
    /// What a realm's share gives each cache it is spread over, at least
    /// ([`SPREAD_ROOM`]; `0`: every realm in every worker's own cache).
    spread_room: usize,
    /// The tenants the server serves, as it counts them (L-1184).
    served: Option<Served>,
    /// Every cache sharing the budget, by its place.
    members: Vec<Weak<Member>>,
    /// What each realm holds, by realm, in shards.
    ledger: Vec<Mutex<BTreeMap<u32, Ledger>>>,
    /// The realms holding a scope in any of the caches.
    held: AtomicUsize,
    /// How many ways the bounds were last divided: when it grows, every
    /// realm is held to the smaller shares at once (L-1184).
    divided_by: AtomicUsize,
    /// The count of caches a realm is spread over ([`Pool::spread`]) as a
    /// statement last found it, and how many times that has changed: a
    /// cache's [`Full::local`] holds while it has not.
    spread_seen: AtomicUsize,
    spread_changes: AtomicU64,
    /// The ledger's shards locked, by [`Pool::shard`] (tests only).
    #[cfg(test)]
    ledger_locks: AtomicU64,
    /// Statements cached, in any of the caches (tests only).
    #[cfg(test)]
    inserted: AtomicU64,
}

/// What one realm holds in the caches sharing a budget.
#[derive(Default)]
struct Ledger {
    /// What each cache holds of it, by the cache's place.
    by_cache: BTreeMap<usize, Holding>,
    /// What is set aside for statements being cached now.
    reserved: usize,
    /// The scopes the caches hold of it.
    scopes: usize,
    /// Its statements missed with its share full and drawn to be cached,
    /// or cached, in any of the caches, ever: what each cache's
    /// [`Holding::active_at`] is read against.
    events: u64,
}

/// What one cache holds of a realm.
#[derive(Clone, Copy, Default)]
struct Holding {
    /// Its statements' charges together.
    bytes: usize,
    /// Its statements.
    entries: usize,
    /// The realm's [`Ledger::events`] when this cache last missed or cached
    /// one of its statements.
    active_at: u64,
    /// What it was asked to give up of them, for a cache holding less than
    /// its fair part of the realm's share: given up by its own thread at its
    /// next statement ([`Member::owes`]), or as it gives them up anyway.
    owed: usize,
}

/// A cache holding a realm's statements, as one of them is chosen to give
/// one up ([`Pool::evict_from`]).
#[derive(Clone, Copy)]
struct Holder {
    cache: usize,
    bytes: usize,
    active_at: u64,
    /// It has neither missed nor cached any of the realm's statements while
    /// the realm missed or cached [`STALE_TURNS`] times as many as all the
    /// caches hold, and at least 16: the realm's sessions have left it.
    stale: bool,
}

impl Ledger {
    fn total(&self) -> usize {
        self.by_cache.values().map(|h| h.bytes).sum::<usize>() + self.reserved
    }

    /// The caches holding the realm.
    fn holders(&self) -> Vec<Holder> {
        let entries: usize = self.by_cache.values().map(|h| h.entries).sum();
        self.by_cache
            .iter()
            .map(|(m, h)| Holder {
                cache: *m,
                bytes: h.bytes,
                active_at: h.active_at,
                stale: self.events.saturating_sub(h.active_at) > STALE_TURNS * entries.max(4) as u64,
            })
            .collect()
    }

    fn is_empty(&self) -> bool {
        self.scopes == 0 && self.reserved == 0 && self.by_cache.is_empty()
    }

    /// Whether cache `me`, caching one more of the realm's statements
    /// costing `charge` within its `share`, would give up one of its own for
    /// it, as [`Pool::evict_from`] has it (L-1616): the share full, no cache
    /// the realm's sessions have left holding any of it, and `me` holding at
    /// least half its fair part — the share divided among the caches serving
    /// the realm.
    fn keeps(&self, me: usize, charge: usize, share: usize) -> bool {
        if self.total() + charge <= share {
            return false;
        }
        let holders = self.holders();
        if holders.iter().any(|h| h.stale && h.cache != me) {
            return false;
        }
        let caches = holders.len() + usize::from(!holders.iter().any(|h| h.cache == me));
        let fair = share / caches.max(1);
        let mine = holders.iter().find(|h| h.cache == me).map_or(0, |h| h.bytes);
        mine > 0 && mine >= fair / 2
    }

    /// `freed` of what cache `me` held given back, and as much of what it
    /// owed.
    fn release(&mut self, me: usize, freed: Freed) {
        if let Some(held) = self.by_cache.get_mut(&me) {
            held.bytes = held.bytes.saturating_sub(freed.bytes);
            held.entries = held.entries.saturating_sub(freed.entries);
            held.owed = held.owed.saturating_sub(freed.bytes);
            if held.bytes == 0 {
                self.by_cache.remove(&me);
            }
        }
    }
}

/// Statements given up: their charges together, and how many.
#[derive(Clone, Copy, Default)]
struct Freed {
    bytes: usize,
    entries: usize,
}

impl Freed {
    fn is_empty(&self) -> bool {
        self.bytes == 0 && self.entries == 0
    }
}

/// What [`Scopes::cache_here`] did with a statement.
enum Here {
    /// It was cached, or found cached, the ledger untouched, or looked at
    /// once ([`Pool::keeps`]).
    Cached,
    /// Room is to be set aside in the ledger, with what this cache had set
    /// aside of the realm's here given back to it.
    Ledger(Freed),
}

impl std::ops::AddAssign for Freed {
    fn add_assign(&mut self, other: Freed) {
        self.bytes += other.bytes;
        self.entries += other.entries;
    }
}

/// What [`Pool::evict_from`] did.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Room {
    /// A statement was given up.
    Freed,
    /// Caches serving the realm were asked to give some up, which their own
    /// threads do at their next statements.
    Asked,
    /// Nothing could be.
    None,
}

#[derive(Default)]
struct Scopes {
    by_scope: BTreeMap<CacheScope, (Partition, u64)>,
    /// Realm → (tick → namespace): each realm's scopes, its least recently
    /// used first. Per realm, so a realm's scopes go in its own order and
    /// never in another's.
    by_realm: BTreeMap<u32, BTreeMap<u64, u32>>,
    /// Whether each realm held here found its share full when this cache
    /// last tried to cache one of its statements, and the draw that decides
    /// whether one missed while it is full is tried ([`ADMIT_ONE_IN`]). Kept
    /// while the realm holds a scope here.
    full: BTreeMap<u32, Full>,
    tick: u64,
    /// Realms shredded here ([`StatementCache::forget_realm`]) and namespaces
    /// dropped ([`StatementCache::forget_scope`]): nothing of them is cached
    /// again (ledger L-1711). A statement that passed its boundary before the
    /// shred was recorded can reach this cache after the forget, and was held
    /// again under the scope the forget had let go of, its text and literals
    /// with it, until eviction. A coordinate whose keys were destroyed never
    /// comes back, so each is kept for the cache's life: a few bytes and a
    /// tree node each, and looked up under the lock a lookup takes anyway.
    forgotten_realms: BTreeSet<u32>,
    forgotten_scopes: BTreeSet<CacheScope>,
}

/// [`Scopes::full`]'s entry for a realm.
#[derive(Clone, Copy)]
struct Full {
    full: bool,
    /// An xorshift sequence, started from the realm.
    draw: u64,
    /// What this cache gave up of the realm's statements here, to cache one
    /// more of them, and the ledger still counts it as holding (L-1616): room
    /// in the realm's share set aside for this cache, which the next of the
    /// realm's statements it caches takes. Given back to the ledger as this
    /// cache next sets room aside there, as the realm's last scope here goes,
    /// as the shares are divided again, as it pays what it owes, and as the
    /// cache is let go.
    slack: Freed,
    /// Whether this cache caches the realm's misses past its share without
    /// the ledger (L-1616), and while what holds.
    local: Option<Local>,
}

/// When a cache caches a realm's misses past its share without the ledger
/// ([`Full::local`]): what the ledger last showed it, and while what holds.
/// The ledger showed the realm's share full, this cache holding at least
/// half its fair part of it, and no cache the realm's sessions have left
/// holding any — what the ledger has a cache caching one more give up one
/// of its own for — or this cache holding the realm alone, its statements
/// held in one cache. It holds while the shares are divided as they were,
/// the count of caches the realm is spread over has not changed, no scope of
/// the realm here has been dropped and no cache has asked this one for
/// room.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Local {
    /// The [`Pool::spread_epoch`] the ledger showed it in.
    epoch: u64,
    /// How many ways the bounds were divided ([`Scopes::divisor`]): divided
    /// fewer, the share has room the ledger holds.
    divisor: usize,
    /// How many more of the realm's misses it caches so before it looks at
    /// the ledger again ([`LEDGER_EVERY`], [`Pool::keeps`]); `None` for a
    /// realm held in this cache alone, in one cache, which no other cache
    /// takes statements of while the count of caches it is spread over
    /// stays one: every worker serving the realm looks it up here.
    left: Option<u32>,
}

impl Local {
    /// Whether it holds with the bounds divided `divisor` ways and the count
    /// of caches a realm is spread over in its `epoch`.
    fn holds(self, epoch: u64, divisor: usize) -> bool {
        self.epoch == epoch && self.divisor == divisor
    }
}

/// What [`Pool::settle`] found of a realm, once a statement of it was
/// cached through the ledger.
#[derive(Clone, Copy)]
struct Settled {
    /// The cache is the only one holding the realm, and nothing is set aside
    /// for another.
    alone: bool,
    /// The ledger would have the cache, caching one more as dear, give up one
    /// of its own for it ([`Ledger::keeps`]).
    keeps: bool,
}

impl Settled {
    /// How a cache caches the realm's misses past its share from now on, the
    /// realm spread over `spread` caches: `None` through the ledger, or
    /// without it ([`Local::left`]).
    fn local(self, spread: usize) -> Option<Option<u32>> {
        if self.alone && spread == 1 {
            Some(None)
        } else if self.keeps {
            Some(Some(LEDGER_EVERY))
        } else {
            None
        }
    }
}

impl Full {
    fn of(realm: u32) -> Full {
        Full {
            full: false,
            draw: 0x9E37_79B9_7F4A_7C15 ^ u64::from(realm).wrapping_mul(0xBF58_476D_1CE4_E5B9),
            slack: Freed::default(),
            local: None,
        }
    }

    /// Whether a statement of the realm missed now is tried: always while
    /// its share was not full, and about one in [`ADMIT_ONE_IN`] while it
    /// was.
    fn tries(&mut self) -> bool {
        self.draw ^= self.draw << 13;
        self.draw ^= self.draw >> 7;
        self.draw ^= self.draw << 17;
        !self.full || self.draw.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32 < (1 << 32) / ADMIT_ONE_IN
    }
}

/// Each realm's share of the scopes and of the budget, the bounds divided
/// `divisor` ways. A realm keeps one scope however many share the bound.
fn shares(divisor: usize, budget: usize) -> (usize, usize) {
    ((SCOPES_MAX / divisor).max(1), budget / divisor)
}

/// One cached statement.
struct Entry {
    stmt: Arc<Stmt>,
    /// Its planner hints, read by its parse.
    hints: IndexHints,
    /// Its scope's tick when it was last used.
    used: u64,
    /// What it is charged.
    charge: usize,
}

/// What was dropped to make room, let go of once every lock is released:
/// whole scopes, and single statements. Dropping a statement frees every
/// allocation its parse made, and a worker's lookups wait on the lock it was
/// dropped under.
#[derive(Default)]
struct Gone {
    scopes: Vec<Partition>,
    statements: Vec<(Arc<str>, Entry)>,
}

#[derive(Default)]
struct Partition {
    /// Text → its statement.
    by_text: BTreeMap<Arc<str>, Entry>,
    /// Tick → text: the least recently used first.
    by_use: BTreeMap<u64, Arc<str>>,
    stats: StatementCacheStats,
}

/// `m`'s lock, if no one holds it.
fn try_lock<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
        Ok(g) => Some(g),
        Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding the lock leaves the maps consistent (every
    // mutation below is a whole insert or remove), so a poisoned lock is
    // used as it stands.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl StatementCache {
    /// A cache holding, IN EACH SCOPE, at most `max_entries` statements and
    /// `max_bytes` bytes of their text. `max_entries == 0` caches nothing.
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> StatementCache {
        let inner = Arc::new(Member::default());
        let pool = Pool {
            budget: usize::MAX,
            spread_room: SPREAD_ROOM,
            served: None,
            members: vec![Arc::downgrade(&inner)],
            ledger: (0..LEDGER_SHARDS).map(|_| Mutex::new(BTreeMap::new())).collect(),
            held: AtomicUsize::new(0),
            divided_by: AtomicUsize::new(0),
            spread_seen: AtomicUsize::new(usize::MAX),
            spread_changes: AtomicU64::new(0),
            #[cfg(test)]
            ledger_locks: AtomicU64::new(0),
            #[cfg(test)]
            inserted: AtomicU64::new(0),
        };
        StatementCache {
            max_entries,
            max_bytes,
            me: 0,
            inner,
            pool: Arc::new(pool),
            uncached: AtomicU64::new(0),
        }
    }

    fn configure(&mut self) -> &mut Pool {
        Arc::get_mut(&mut self.pool).expect("a statement cache is configured before it is shared")
    }

    /// The same cache, its bounds divided among the tenants `served`
    /// counts, read each time a scope is touched, and one share more for
    /// the server's own realm — not among the realms that have used it so
    /// far (L-1184). So no tenant's room changes at another tenant's first
    /// statement: only a change to the count does, and then every realm
    /// past the new shares gives up its least recently used scopes at once.
    /// Past that many realms held, the bounds are divided among the realms
    /// held, as a cache told no count divides them.
    #[must_use]
    pub fn dividing_by(mut self, served: impl Fn() -> usize + Send + Sync + 'static) -> StatementCache {
        self.configure().served = Some(Arc::new(served));
        self
    }

    /// The same cache, its statements holding at most `bytes` together
    /// ([`StatementCache::charge_parsed`]), divided like the scope bound
    /// (L-1186): each realm's share is the budget divided as the scopes
    /// are, and a realm past it gives up its own least recently used
    /// statements. So the cache holds no more than the budget however many
    /// scopes are used. A cache given no budget is held only by each scope's
    /// own bounds.
    #[must_use]
    pub fn within(mut self, bytes: usize) -> StatementCache {
        self.configure().budget = bytes;
        self
    }

    /// The same cache, a realm's statements held in every worker's own
    /// cache once its share gives each `bytes` — [`SPREAD_ROOM`] unless
    /// told — and below that in as many as it gives `bytes` each, one at
    /// least, which every worker serving the realm looks them up in
    /// (L-1616). `0` keeps every realm in each worker's own cache, however
    /// small its share.
    #[must_use]
    pub fn spreading_from(mut self, bytes: usize) -> StatementCache {
        self.configure().spread_room = bytes;
        self
    }

    /// The same cache as `n` caches — one for each engine worker — each
    /// with its own scopes and its own lock, sharing its budget and its
    /// count of the tenants served (L-1186): a realm's share is of the
    /// budget, whichever of them hold its statements. A cache caching one
    /// more of a realm past its share gives up one of the realm's it holds,
    /// once it holds half its fair part of the share; below that, it asks
    /// the caches holding more than theirs to give some up, which each does
    /// at its next statement, under its own lock; and it takes them itself
    /// from a cache the realm's sessions have left. At least one.
    #[must_use]
    pub fn sharing(mut self, n: usize) -> Vec<StatementCache> {
        let others: Vec<Arc<Member>> = (1..n.max(1)).map(|_| Arc::new(Member::default())).collect();
        let pool = self.configure();
        pool.members.extend(others.iter().map(Arc::downgrade));
        let (max_entries, max_bytes) = (self.max_entries, self.max_bytes);
        let pool = Arc::clone(&self.pool);
        let mut caches = vec![self];
        caches.extend(others.into_iter().enumerate().map(|(i, inner)| StatementCache {
            max_entries,
            max_bytes,
            me: i + 1,
            inner,
            pool: Arc::clone(&pool),
            uncached: AtomicU64::new(0),
        }));
        caches
    }

    /// The bytes a parsed query holds beyond its own size, counted by one
    /// walk of it.
    #[must_use]
    pub fn query_bytes(q: &crate::stmt::Query) -> usize {
        held::of_query(q)
    }

    /// What a cached statement of `text` costs the budget: as
    /// [`StatementCache::charge_parsed`] counts it, `text` parsed — or, for
    /// a text that does not parse, which is never cached, its text alone.
    #[must_use]
    pub fn charge(text: &str) -> usize {
        match parsed(text) {
            Ok((stmt, hints)) => StatementCache::charge_parsed(text, &stmt) + held::hints(&hints),
            Err(_) => held::alloc(2 * size_of::<usize>() + text.len()) + ENTRY_BYTES,
        }
    }

    /// What a cached statement of `text`, parsed as `stmt`, costs the
    /// budget (L-1186): its text, held once with its counts; the statement,
    /// held with its counts, and everything parsing it built, walked; and
    /// its places in the cache ([`ENTRY_BYTES`]) — every allocation rounded
    /// to the allocator's granule, with the allocator's header besides.
    #[must_use]
    pub fn charge_parsed(text: &str, stmt: &Stmt) -> usize {
        held::alloc(2 * size_of::<usize>() + text.len())
            + held::alloc(2 * size_of::<usize>() + size_of::<Stmt>())
            + held::stmt(text, stmt)
            + ENTRY_BYTES
    }

    fn lock(&self) -> MutexGuard<'_, Scopes> {
        lock(&self.inner.scopes)
    }

    /// `text` parsed in `scope`: the cached statement when this scope has
    /// parsed it before, else parsed now (and cached when it fits).
    pub fn parse(&self, scope: CacheScope, text: &str) -> Result<Arc<Stmt>, ParseError> {
        self.parse_reporting(scope, text).map(|(s, _)| s)
    }

    /// [`StatementCache::parse`], and whether the answer came from the
    /// cache.
    pub fn parse_reporting(&self, scope: CacheScope, text: &str) -> Result<(Arc<Stmt>, bool), ParseError> {
        self.parse_hinted(scope, text).map(|(stmt, _, hit)| (stmt, hit))
    }

    /// [`StatementCache::parse_reporting`], with the statement's planner
    /// hints ([`IndexHints`]), cached beside it: a hit answers both from one
    /// lookup, and a hinted statement is parsed once, as any other is.
    pub fn parse_hinted(&self, scope: CacheScope, text: &str) -> Result<(Arc<Stmt>, IndexHints, bool), ParseError> {
        if self.max_entries == 0 {
            return parsed(text).map(|(s, h)| (s, h, false));
        }
        let pool = &*self.pool;
        let realm = scope.0;
        // The scopes dropped to make room, dropped once the lock is released
        // (declared before every guard, so it outlives each): dropping a
        // scope frees every statement it held, and every session's lookup
        // waits on this lock.
        let mut gone = Gone::default();
        if self.inner.owes.load(Ordering::Acquire) {
            self.pay_dues(self.me, &self.inner, &mut gone);
        }
        let bounds = pool.bounds();
        // The cache holding the realm's statements for this worker: its own,
        // or the one a small share is held in (L-1616).
        let spread = pool.spread(bounds);
        let epoch = pool.spread_epoch(spread);
        let routed = self.routed(realm, spread);
        let (me, member) = match &routed {
            Some((m, member)) => (*m, &**member),
            None => (self.me, &*self.inner),
        };
        if me != self.me && member.owes.load(Ordering::Acquire) {
            self.pay_dues(me, member, &mut gone);
        }
        let divisor = loop {
            let mut g = lock(&member.scopes);
            if g.forgotten(scope) {
                drop(g);
                // A shredded realm's statement, or a dropped namespace's:
                // parsed, and nothing of it held (ledger L-1711).
                let (stmt, hints) = parsed(text)?;
                self.uncached.fetch_add(1, Ordering::Relaxed);
                return Ok((stmt, hints, false));
            }
            let divisor = g.divisor(realm, bounds, pool);
            if divisor > pool.divided_by.load(Ordering::Acquire) {
                // Every realm is held to the smaller shares before anything
                // more is cached, in every cache sharing the budget: this
                // one's lock released first, as a realm over its share is
                // looked for in each of them.
                drop(g);
                pool.reshare(divisor, bounds.budget);
                continue;
            }
            let scopes = pool.scope_share(shares(divisor, bounds.budget).0, spread);
            let part = g.touch(scope, scopes, pool, me, &mut gone);
            match part.lookup(text) {
                Some((stmt, hints)) => {
                    part.stats.hits += 1;
                    return Ok((stmt, hints, true));
                }
                None => part.stats.misses += 1,
            }
            let full = g.full.entry(realm).or_insert_with(|| Full::of(realm));
            let tries = full.tries();
            // Room set aside here while this cache cached the realm's misses
            // without the ledger, which it does no longer: the ledger has it
            // back.
            let local = full.local.is_some_and(|l| l.holds(epoch, divisor));
            let lingering = if local { Freed::default() } else { std::mem::take(&mut full.slack) };
            break (divisor, tries, lingering);
        };
        let (divisor, tries, lingering) = divisor;
        if !lingering.is_empty() {
            pool.released(realm, me, lingering);
        }
        // Parsed OUTSIDE the lock, so a long statement does not hold up
        // every other session's lookups.
        let both = parsed(text)?;
        #[cfg(test)]
        between_parse_and_insert();
        if text.len() > self.max_bytes {
            let (stmt, hints) = both;
            return Ok((stmt, hints, false));
        }
        let (scopes, share) = shares(divisor, bounds.budget);
        let scopes = pool.scope_share(scopes, spread);
        if !tries {
            self.uncached.fetch_add(1, Ordering::Relaxed);
            let (stmt, hints) = both;
            return Ok((stmt, hints, false));
        }
        let charge = StatementCache::charge_parsed(text, &both.0) + held::hints(&both.1);
        // A cache the ledger last showed the realm's share full in, holding
        // half its fair part or more, or holding the realm alone: cached here
        // under this cache's lock, one of its own given up for it, and the
        // ledger every 256th realm and every worker serving them share is
        // not taken, or once in LEDGER_EVERY (L-1616).
        let mut slack = Freed::default();
        if charge <= share {
            let mut g = lock(&member.scopes);
            if !g.forgotten(scope) {
                let limits = (self.max_entries, self.max_bytes);
                let held = (epoch, divisor, share);
                match g.cache_here(scope, (text, &both, charge), scopes, held, limits, pool, me, &mut gone) {
                    Here::Cached => return Ok((both.0, both.1, false)),
                    Here::Ledger(taken) => slack = taken,
                }
            }
        }
        // Room set aside in the realm's share first, its statements given up
        // for it as the realm's caches stand — with no lock of this cache
        // held, for it may hold them.
        let reserved = if charge <= share { pool.reserve(realm, charge, share, me, slack) } else { None };
        let Some(full) = reserved else {
            if charge <= share {
                // Found full, and nothing freed for it: the next of the
                // realm's misses here is tried as one with the share full,
                // through the ledger until it shows this cache one to cache
                // them without it again.
                if let Some(f) = lock(&member.scopes).full.get_mut(&realm) {
                    f.full = true;
                    f.local = None;
                }
            }
            self.uncached.fetch_add(1, Ordering::Relaxed);
            return Ok((both.0, both.1, false));
        };
        let mut g = lock(&member.scopes);
        if g.forgotten(scope) {
            // Forgotten while it was parsed: a statement that passed its
            // boundary before the shred, which the forget's lock went ahead
            // of. Not held, and the room set aside for it goes back.
            drop(g);
            pool.settle(realm, me, (charge, false), Freed::default(), share);
            self.uncached.fetch_add(1, Ordering::Relaxed);
            return Ok((both.0, both.1, false));
        }
        let part = g.touch(scope, scopes, pool, me, &mut gone);
        let (inserted, freed) = part.insert(text, &both, charge, (self.max_entries, self.max_bytes), &mut gone);
        #[cfg(test)]
        pool.inserted.fetch_add(u64::from(inserted), Ordering::Relaxed);
        let settled = pool.settle(realm, me, (charge, inserted), freed, share);
        // Kept while the realm holds a scope here, which it does now: the
        // statement given up for this one may have been its last here, and
        // its scope and its entry gone with it.
        let f = g.full.entry(realm).or_insert_with(|| Full::of(realm));
        f.full = full;
        f.local = settled.local(spread).map(|left| Local { epoch, divisor, left });
        Ok((both.0, both.1, false))
    }

    /// The cache that holds `realm`'s statements for this one's worker, and
    /// its place among the caches sharing the budget, where that is not this
    /// one (L-1616): one of the [`Pool::spread`] caches its share is spread
    /// over, from the one its number falls on, as this worker's place falls
    /// among them. `None`: this one, as for a realm whose share gives every
    /// worker's own cache a part of [`SPREAD_ROOM`].
    fn routed(&self, realm: u32, spread: usize) -> Option<(usize, Arc<Member>)> {
        let caches = self.pool.members.len();
        if spread >= caches {
            return None;
        }
        let m = (realm as usize % caches + self.me % spread) % caches;
        if m == self.me {
            return None;
        }
        self.pool.member(m).map(|member| (m, member))
    }

    /// Give up what other caches asked `member`, the cache at place `me`, to
    /// give up of each realm in its dues ([`Holding::owed`]): its least
    /// recently used statements of the realm, under its own lock, into
    /// `gone`.
    fn pay_dues(&self, me: usize, member: &Member, gone: &mut Gone) {
        member.owes.store(false, Ordering::Release);
        let dues = std::mem::take(&mut *lock(&member.dues));
        for realm in dues {
            // What it set aside of the realm's goes first: it holds nothing.
            // And it caches the realm's misses through the ledger again,
            // which another cache asked it for room through.
            let slack = lock(&member.scopes).full.get_mut(&realm).map(|f| {
                f.local = None;
                std::mem::take(&mut f.slack)
            });
            if let Some(slack) = slack.filter(|s| !s.is_empty()) {
                self.pool.released(realm, me, slack);
            }
            while self.pool.owed(realm, me) > 0 {
                if !lock(&member.scopes).evict_oldest_of(realm, &self.pool, me, gone) {
                    break;
                }
            }
        }
    }

    /// Let go of every scope of `realm`, with the statements and the text
    /// it held: a shred (the follow-up L-1185). Where the bounds are divided
    /// among the realms held, its share goes back to the realms still held.
    /// Returns how many statements went.
    pub fn forget_realm(&self, realm: u32) -> usize {
        // Dropped once the lock is released, as `parse_reporting`'s are.
        let gone: Gone = {
            let mut g = self.lock();
            let namespaces: Vec<u32> = g.by_realm.get(&realm).map(|o| o.values().copied().collect()).unwrap_or_default();
            let mut gone = Gone::default();
            for ns in namespaces {
                g.drop_scope((realm, ns), &self.pool, self.me, &mut gone);
            }
            // In the same hold as the drop: a statement of the realm in
            // flight is either dropped with its scope or never inserted.
            g.forgotten_realms.insert(realm);
            gone
        };
        gone.scopes.iter().map(|p| p.by_text.len()).sum()
    }

    /// Let go of `scope`, with the statements and the text it held: a `DROP
    /// NAMESPACE` (the follow-up L-1185). Returns how many statements went.
    pub fn forget_scope(&self, scope: CacheScope) -> usize {
        let gone: Gone = {
            let mut g = self.lock();
            let mut gone = Gone::default();
            g.drop_scope(scope, &self.pool, self.me, &mut gone);
            g.forgotten_scopes.insert(scope);
            gone
        };
        gone.scopes.iter().map(|p| p.by_text.len()).sum()
    }

    /// Let go of the statements and the text `scope` holds now, whose
    /// literals may be values of a property that has just been encrypted.
    /// Those it sends from here on are held as before. Returns how many went.
    pub fn let_go_of_scope(&self, scope: CacheScope) -> usize {
        let gone: Gone = {
            let mut g = self.lock();
            let mut gone = Gone::default();
            g.drop_scope(scope, &self.pool, self.me, &mut gone);
            gone
        };
        gone.scopes.iter().map(|p| p.by_text.len()).sum()
    }

    /// What one scope holds and has done.
    #[must_use]
    pub fn stats_for(&self, scope: CacheScope) -> StatementCacheStats {
        let g = self.lock();
        g.by_scope.get(&scope).map_or_else(StatementCacheStats::default, |(p, _)| StatementCacheStats {
            entries: p.by_text.len(),
            ..p.stats
        })
    }

    /// Whether this cache holds `text` in `scope` (tests only).
    #[cfg(test)]
    fn holds(&self, scope: CacheScope, text: &str) -> bool {
        self.lock().by_scope.get(&scope).is_some_and(|(p, _)| p.by_text.contains_key(text))
    }

    /// What the whole cache holds and has done, summed over its scopes.
    #[must_use]
    pub fn stats(&self) -> StatementCacheStats {
        let g = self.lock();
        let mut s = StatementCacheStats {
            uncached: self.uncached.load(Ordering::Relaxed),
            ..StatementCacheStats::default()
        };
        for (p, _) in g.by_scope.values() {
            s.hits += p.stats.hits;
            s.misses += p.stats.misses;
            s.entries += p.by_text.len();
            s.bytes += p.stats.bytes;
            s.evictions += p.stats.evictions;
            s.charged += p.stats.charged;
        }
        s
    }

    /// What every cache sharing this one's budget holds together, as the
    /// budget counts it, less the room each has set aside for statements it
    /// has not cached yet (`Full::slack`): never more than the budget.
    #[must_use]
    pub fn charged_together(&self) -> usize {
        let counted: usize = self
            .pool
            .ledger
            .iter()
            .map(|shard| lock(shard).values().map(Ledger::total).sum::<usize>())
            .sum();
        let set_aside: usize = (0..self.pool.members.len())
            .filter_map(|m| self.pool.member(m))
            .map(|m| lock(&m.scopes).full.values().map(|f| f.slack.bytes).sum::<usize>())
            .sum();
        counted.saturating_sub(set_aside)
    }
}

impl Drop for StatementCache {
    /// A cache let go gives what it held of each realm back to the budget
    /// it shares, so no realm's share stays spent on statements nothing
    /// holds.
    fn drop(&mut self) {
        let scopes = std::mem::take(&mut *self.lock());
        // Room set aside first: a realm's account goes with its last scope.
        for (realm, f) in &scopes.full {
            if !f.slack.is_empty() {
                self.pool.released(*realm, self.me, f.slack);
            }
        }
        for (scope, (part, _)) in &scopes.by_scope {
            self.pool.scope_dropped(scope.0, self.me, part.freed());
        }
    }
}

impl Pool {
    fn shard(&self, realm: u32) -> MutexGuard<'_, BTreeMap<u32, Ledger>> {
        #[cfg(test)]
        self.ledger_locks.fetch_add(1, Ordering::Relaxed);
        lock(&self.ledger[realm as usize % LEDGER_SHARDS])
    }

    fn bounds(&self) -> Bounds {
        Bounds {
            served: self.served.as_ref().map(|count| count()),
            budget: self.budget,
            held: self.held.load(Ordering::Acquire),
        }
    }

    /// How many of the caches sharing the budget a realm's statements are
    /// held in (L-1616): as many as its share — the budget divided as the
    /// bounds are, by the tenants served and one more, or the realms held —
    /// gives [`Pool::spread_room`] each, one at least, and every one of them
    /// for a cache given no budget.
    fn spread(&self, bounds: Bounds) -> usize {
        let caches = self.members.len();
        if caches <= 1 || self.spread_room == 0 || bounds.budget == usize::MAX {
            return caches;
        }
        let ways = match bounds.served {
            Some(n) => n.saturating_add(1).max(bounds.held),
            None => bounds.held,
        };
        (bounds.budget / ways.max(1) / self.spread_room).clamp(1, caches)
    }

    /// How many times the count of caches a realm is spread over has
    /// changed, with `spread` the count a statement finds now: what the
    /// ledger showed of a cache in an earlier count's time — holding a realm
    /// alone, or its fair part of it — may not hold now ([`Full::local`]).
    /// Read, and written only as the count
    /// changes, so every worker's statements do not write one place.
    fn spread_epoch(&self, spread: usize) -> u64 {
        if self.spread_seen.load(Ordering::Acquire) != spread {
            self.spread_seen.store(spread, Ordering::Release);
            self.spread_changes.fetch_add(1, Ordering::AcqRel);
        }
        self.spread_changes.load(Ordering::Acquire)
    }

    /// A realm's share `scopes` of the scope bound in each cache that holds
    /// it, its statements `spread` over that many of the caches: as many
    /// times more as the caches it is not spread over, so a realm holds as
    /// many scopes in all as it did in every worker's own cache. Held in one,
    /// a tenant at 10,000 tenants had room for one of its namespaces, and two
    /// in use had each one's statements drop the other's.
    fn scope_share(&self, scopes: usize, spread: usize) -> usize {
        scopes.saturating_mul(self.members.len().div_ceil(spread.max(1)))
    }

    /// Whether any cache sharing the budget holds a scope of `realm`.
    fn holds(&self, realm: u32) -> bool {
        self.shard(realm).get(&realm).is_some_and(|l| l.scopes > 0)
    }

    /// What cache `me` was asked to give up of `realm`, and has not.
    fn owed(&self, realm: u32, me: usize) -> usize {
        self.shard(realm)
            .get(&realm)
            .and_then(|l| l.by_cache.get(&me))
            .map_or(0, |h| h.owed)
    }

    /// A scope of `realm` was made.
    fn scope_added(&self, realm: u32) {
        let mut g = self.shard(realm);
        let l = g.entry(realm).or_default();
        l.scopes += 1;
        if l.scopes == 1 {
            self.held.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// A scope of `realm` that cache `me` held was dropped, with the
    /// statements it held, `freed`.
    fn scope_dropped(&self, realm: u32, me: usize, freed: Freed) {
        let mut g = self.shard(realm);
        let Some(l) = g.get_mut(&realm) else {
            return;
        };
        l.release(me, freed);
        l.scopes = l.scopes.saturating_sub(1);
        if l.scopes == 0 {
            self.held.fetch_sub(1, Ordering::AcqRel);
        }
        if l.is_empty() {
            g.remove(&realm);
        }
    }

    /// Statements of `realm` that cache `me` held, `freed`, were dropped.
    fn released(&self, realm: u32, me: usize, freed: Freed) {
        let mut g = self.shard(realm);
        if let Some(l) = g.get_mut(&realm) {
            l.release(me, freed);
        }
    }

    /// Room for `charge` more of `realm` within `share`, set aside for cache
    /// `me` — the realm's statements given up for it ([`Pool::evict_from`])
    /// — and whether the share was full; or `None`: caches holding more of
    /// the realm than `me` were asked to give some up, for its next one, or
    /// none could be. What `me` had set aside of the realm's itself,
    /// `slack`, is given back first.
    fn reserve(&self, realm: u32, charge: usize, share: usize, me: usize, slack: Freed) -> Option<bool> {
        for tries in 0..=EVICTIONS_PER_INSERT {
            let holders = {
                let mut g = self.shard(realm);
                let l = g.entry(realm).or_default();
                if tries == 0 && !slack.is_empty() {
                    l.release(me, slack);
                }
                if l.total() + charge <= share {
                    l.reserved += charge;
                    // Full still, unless there is room for another as dear.
                    return Some(tries > 0 || l.total() + charge > share);
                }
                if tries == 0 {
                    l.events += 1;
                    let now = l.events;
                    if let Some(h) = l.by_cache.get_mut(&me) {
                        h.active_at = now;
                    }
                }
                l.holders()
            };
            if self.evict_from(realm, &holders, Some((me, share))) != Room::Freed {
                break;
            }
        }
        // Nothing was set aside, but an entry may have been made for it.
        let mut g = self.shard(realm);
        if g.get(&realm).is_some_and(Ledger::is_empty) {
            g.remove(&realm);
        }
        None
    }

    /// A statement of `realm` costing `charge`, for which room was set
    /// aside, cached by cache `me` — or not, when `inserted` is false — and
    /// `freed` of the realm's dropped there to make room in its scope: what
    /// the realm's account then shows of `me`, the realm's share `share`.
    fn settle(&self, realm: u32, me: usize, (charge, inserted): (usize, bool), freed: Freed, share: usize) -> Settled {
        let mut g = self.shard(realm);
        let l = g.entry(realm).or_default();
        l.reserved = l.reserved.saturating_sub(charge);
        if inserted {
            l.events += 1;
            let now = l.events;
            let held = l.by_cache.entry(me).or_default();
            held.bytes += charge;
            held.entries += 1;
            held.active_at = now;
        }
        l.release(me, freed);
        let settled = Settled {
            alone: l.reserved == 0 && l.by_cache.keys().all(|m| *m == me) && l.by_cache.contains_key(&me),
            keeps: l.keeps(me, charge, share),
        };
        if l.is_empty() {
            g.remove(&realm);
        }
        settled
    }

    /// Whether cache `me`, which has cached [`LEDGER_EVERY`] of `realm`'s
    /// misses past its `share` without the ledger, goes on so for the next,
    /// costing `charge` (L-1616): what [`Ledger::keeps`] says, under one lock
    /// of the realm's shard, the ledger counting `me` serving the realm now,
    /// as a miss through it would. A cache the realm's sessions have left is
    /// found so as it is through the ledger, after [`STALE_TURNS`] times as
    /// many of the realm's events as it holds statements, each of these
    /// looks one; and its room is then taken through the ledger.
    fn keeps(&self, realm: u32, me: usize, charge: usize, share: usize) -> bool {
        let mut g = self.shard(realm);
        let Some(l) = g.get_mut(&realm) else {
            return false;
        };
        l.events += 1;
        let now = l.events;
        if let Some(h) = l.by_cache.get_mut(&me) {
            h.active_at = now;
        }
        l.keeps(me, charge, share)
    }

    /// The cache at place `m`, while it is held.
    fn member(&self, m: usize) -> Option<Arc<Member>> {
        self.members.get(m).and_then(Weak::upgrade)
    }

    /// Give up one of `realm`'s statements, waiting on any cache's lock: for
    /// the shares. `false` when no cache holds one.
    fn evict_one(&self, realm: u32) -> bool {
        let holders = self.shard(realm).get(&realm).map(Ledger::holders).unwrap_or_default();
        self.evict_from(realm, &holders, None) == Room::Freed
    }

    /// Make room for one of `realm`'s statements, of the caches `holders`
    /// that hold them, for one cache `me` is caching within the realm's
    /// `share` — or, with `None`, for the shares, waiting on every cache's
    /// lock and giving up the least recently cached first.
    ///
    /// A cache the realm's sessions have left ([`Holder::stale`]) gives up
    /// one at once, if its lock is free: a worker they left must not keep the
    /// realm's share. Then, once `me` holds half its fair part — the share
    /// divided among the caches serving the realm — it gives up one of its
    /// own, its least recently used, under its own lock. Below that, the
    /// caches serving the realm that hold more than their fair part are
    /// asked to give up the rest ([`Holding::owed`]), and each does at its
    /// next statement, under its own lock: this statement is not cached, and
    /// a later one finds the room.
    ///
    /// For a realm cached in each worker's own cache, no cache serving it is
    /// given up from by another worker's thread. Two workers each serving a
    /// session of a realm whose statements outran its share gave up each
    /// other's statements by turns, each holding the other's lock while it
    /// did, and the other's own thread parked behind it: at 10,000 tenants on
    /// 32 workers a miss cost several times its parse, and every statement on
    /// those workers, of every tenant, waited. A realm whose statements are
    /// held in fewer caches (L-1616) is given up from under the lock of the
    /// cache it is held in, `me`, on the thread of whichever worker serving
    /// it missed: those workers share that cache, and the few realms it is
    /// home to share its lock.
    fn evict_from(&self, realm: u32, holders: &[Holder], me: Option<(usize, usize)>) -> Room {
        let mut gone = Gone::default();
        let give_up = |m: usize, wait: bool, gone: &mut Gone| -> bool {
            let Some(cache) = self.member(m) else {
                return false;
            };
            let g = if wait { Some(lock(&cache.scopes)) } else { try_lock(&cache.scopes) };
            g.is_some_and(|mut g| g.evict_oldest_of(realm, self, m, gone))
        };
        let Some((me, share)) = me else {
            let mut order = holders.to_vec();
            order.sort_unstable_by_key(|h| (!h.stale, h.active_at, h.cache));
            let freed = order.iter().any(|h| give_up(h.cache, true, &mut gone));
            return if freed { Room::Freed } else { Room::None };
        };
        let mut stale: Vec<&Holder> = holders.iter().filter(|h| h.stale && h.cache != me).collect();
        stale.sort_unstable_by_key(|h| (h.active_at, h.cache));
        if stale.iter().any(|h| give_up(h.cache, false, &mut gone)) {
            return Room::Freed;
        }
        let serving: Vec<&Holder> = holders.iter().filter(|h| !h.stale || h.cache == me).collect();
        let caches = serving.len() + usize::from(!serving.iter().any(|h| h.cache == me));
        let fair = share / caches.max(1);
        let mine = holders.iter().find(|h| h.cache == me).map_or(0, |h| h.bytes);
        // At half its fair part or more, it gives up its own: asked at any
        // shortfall, two caches serving the realm asked each other by turns,
        // and the room each gave up was cached and given up again.
        if mine >= fair / 2 && mine > 0 {
            return if give_up(me, true, &mut gone) { Room::Freed } else { Room::None };
        }
        let over: Vec<(usize, usize)> = serving
            .iter()
            .filter(|h| h.cache != me && h.bytes > fair)
            .map(|h| (h.cache, h.bytes - fair))
            .collect();
        if over.is_empty() {
            return if give_up(me, true, &mut gone) { Room::Freed } else { Room::None };
        }
        {
            let mut g = self.shard(realm);
            if let Some(l) = g.get_mut(&realm) {
                for (m, excess) in &over {
                    if let Some(h) = l.by_cache.get_mut(m) {
                        h.owed = h.owed.max(*excess);
                    }
                }
            }
        }
        for (m, _) in over {
            if let Some(cache) = self.member(m) {
                let mut dues = lock(&cache.dues);
                if !dues.contains(&realm) {
                    dues.push(realm);
                }
                cache.owes.store(true, Ordering::Release);
            }
        }
        Room::Asked
    }

    /// Hold every realm to the shares of the bounds divided `divisor` ways,
    /// if that is more ways than they last were: in every cache sharing the
    /// budget, each realm past its share of the scopes gives up its least
    /// recently used, and each past its share of the budget its least
    /// recently cached statements, wherever they are held.
    fn reshare(&self, divisor: usize, budget: usize) {
        if self.divided_by.fetch_max(divisor, Ordering::AcqRel) >= divisor {
            return;
        }
        let (scopes, bytes) = shares(divisor, budget);
        let spread = self.spread(Bounds {
            served: None,
            budget,
            held: divisor,
        });
        let scopes = self.scope_share(scopes, spread);
        for (m, cache) in self.members.iter().enumerate() {
            let Some(cache) = cache.upgrade() else {
                continue;
            };
            let mut gone = Gone::default();
            let mut g = lock(&cache.scopes);
            g.hold_scopes_to(scopes, self, m, &mut gone);
            // Room each cache set aside goes back, so a realm over the new
            // share gives up what it set aside before any statement.
            g.release_slack(self, m);
            drop(g);
            drop(gone);
        }
        let over: Vec<u32> = self
            .ledger
            .iter()
            .flat_map(|shard| {
                lock(shard)
                    .iter()
                    .filter(|(_, l)| l.total() > bytes)
                    .map(|(r, _)| *r)
                    .collect::<Vec<_>>()
            })
            .collect();
        for realm in over {
            while self.shard(realm).get(&realm).is_some_and(|l| l.total() > bytes) {
                if !self.evict_one(realm) {
                    break;
                }
            }
        }
    }
}

impl Scopes {
    /// Whether `scope`'s realm was shredded here, or its namespace dropped:
    /// then nothing of it is cached again ([`Scopes::forgotten_realms`]).
    fn forgotten(&self, (realm, namespace): CacheScope) -> bool {
        self.forgotten_realms.contains(&realm) || self.forgotten_scopes.contains(&(realm, namespace))
    }

    /// How many ways the bounds are divided with `realm` held: one for each
    /// tenant served and one for the server's own realm (L-1184) — or, past
    /// those, or with no count of the tenants, one for each realm held in
    /// any cache sharing the budget.
    fn divisor(&self, realm: u32, bounds: Bounds, pool: &Pool) -> usize {
        let held = |b: Bounds| b.held + usize::from(!self.by_realm.contains_key(&realm) && !pool.holds(realm));
        match bounds.served {
            // Fewer realms held than the shares: the realm's own is one of
            // them, held or not.
            Some(n) if bounds.held < n.saturating_add(1) => n.saturating_add(1),
            Some(n) => n.saturating_add(1).max(held(bounds)),
            None => held(bounds).max(1),
        }
    }

    /// `scope`'s partition, marked most recently used — created on first
    /// use, once its realm has room for one of its `scopes` there. What is
    /// dropped is left in `gone`.
    fn touch(
        &mut self,
        scope: CacheScope,
        scopes: usize,
        pool: &Pool,
        me: usize,
        gone: &mut Gone,
    ) -> &mut Partition {
        self.tick += 1;
        let tick = self.tick;
        let (realm, namespace) = scope;
        if let Some((_, used)) = self.by_scope.get_mut(&scope) {
            let old = std::mem::replace(used, tick);
            if let Some(order) = self.by_realm.get_mut(&realm) {
                order.remove(&old);
            }
        } else {
            // A realm at its share gives up its own least recently used.
            while self.by_realm.get(&realm).is_some_and(|order| order.len() >= scopes) {
                self.drop_oldest_of(realm, pool, me, gone);
            }
            self.by_scope.insert(scope, (Partition::default(), tick));
            pool.scope_added(realm);
        }
        self.by_realm.entry(realm).or_default().insert(tick, namespace);
        &mut self.by_scope.get_mut(&scope).expect("just inserted or found").0
    }

    /// Every realm held to `scopes` scopes, its least recently used given
    /// up.
    fn hold_scopes_to(&mut self, scopes: usize, pool: &Pool, me: usize, gone: &mut Gone) {
        let realms: Vec<u32> = self.by_realm.keys().copied().collect();
        for r in realms {
            while self.by_realm.get(&r).is_some_and(|order| order.len() > scopes) {
                self.drop_oldest_of(r, pool, me, gone);
            }
        }
    }

    /// Give up `realm`'s least recently used statement here — the least
    /// recently used of its least recently used scope — and the scope with
    /// it if that was its last: `false` when it holds none.
    fn evict_oldest_of(&mut self, realm: u32, pool: &Pool, me: usize, gone: &mut Gone) -> bool {
        let Some(ns) = self.by_realm.get(&realm).and_then(|o| o.values().next().copied()) else {
            return false;
        };
        let Some((part, _)) = self.by_scope.get_mut(&(realm, ns)) else {
            return false;
        };
        let freed = part.evict_oldest(gone).unwrap_or_default();
        if part.by_text.is_empty() {
            // Its last, or an empty scope: given up whole.
            self.drop_scope_freeing((realm, ns), freed, pool, me, gone);
        } else {
            pool.released(realm, me, freed);
        }
        true
    }

    /// Cache `stmt`, the statement of `text` charged `charge`, in `scope`
    /// here, without the ledger, while what the ledger last showed of this
    /// cache holds ([`Full::local`]) with the bounds divided as `held` says
    /// — the [`Pool::spread_epoch`], the divisor and the realm's share
    /// (L-1616): from what this cache set aside of the realm's share, and
    /// past that from its own statements of the realm, its least recently
    /// used given up — what the ledger's path gives up for it too — and kept
    /// set aside, so the share the ledger counts holds. A realm held in more
    /// caches than one looks at the ledger once in [`LEDGER_EVERY`] of these
    /// ([`Pool::keeps`]). Otherwise, and where giving one up would empty
    /// another scope of the realm, which the ledger counts, or past
    /// [`EVICTIONS_PER_INSERT`], the ledger's path, with what this cache set
    /// aside given back to it.
    #[allow(clippy::too_many_arguments)]
    fn cache_here(
        &mut self,
        scope: CacheScope,
        (text, stmt, charge): (&str, &(Arc<Stmt>, IndexHints), usize),
        scopes: usize,
        (epoch, divisor, share): (u64, usize, usize),
        limits: (usize, usize),
        pool: &Pool,
        me: usize,
        gone: &mut Gone,
    ) -> Here {
        let realm = scope.0;
        let Some(f) = self.full.get_mut(&realm) else {
            return Here::Ledger(Freed::default());
        };
        let Some(local) = f.local.filter(|l| l.holds(epoch, divisor)) else {
            // Not a cache the ledger showed one to cache without it, or not
            // with the shares and the caches as they are now.
            return Here::Ledger(std::mem::take(&mut f.slack));
        };
        if !f.full && f.slack.bytes < charge {
            // Room in the share the ledger has.
            return Here::Ledger(std::mem::take(&mut f.slack));
        }
        if local.left == Some(0) {
            // Its turn to look at the ledger, one lock: under this cache's
            // lock, which a cache takes before a shard's.
            if !pool.keeps(realm, me, charge, share) {
                f.local = None;
                return Here::Ledger(std::mem::take(&mut f.slack));
            }
            f.local = Some(Local {
                left: Some(LEDGER_EVERY),
                ..local
            });
        }
        let mut gave_up = 0;
        while self.full.get(&realm).is_some_and(|f| f.slack.bytes < charge) {
            let freed = if gave_up < EVICTIONS_PER_INSERT { self.evict_keeping_scopes(realm, scope, gone) } else { None };
            let f = self.full.get_mut(&realm).expect("held while its scopes are");
            let Some(freed) = freed else {
                return Here::Ledger(std::mem::take(&mut f.slack));
            };
            f.slack += freed;
            gave_up += 1;
        }
        // Taken from what is set aside before the scope is touched, which
        // may drop the realm's scope past its share, and with its last the
        // rest of what is set aside.
        let f = self.full.get_mut(&realm).expect("held while its scopes are");
        f.slack.bytes -= charge;
        f.slack.entries = f.slack.entries.saturating_sub(1);
        if let Some(Local { left: Some(left), .. }) = &mut f.local {
            *left = left.saturating_sub(1);
        }
        let part = self.touch(scope, scopes, pool, me, gone);
        let (inserted, freed) = part.insert(text, stmt, charge, limits, gone);
        #[cfg(test)]
        pool.inserted.fetch_add(u64::from(inserted), Ordering::Relaxed);
        let f = self.full.entry(realm).or_insert_with(|| Full::of(realm));
        if !inserted {
            f.slack += Freed { bytes: charge, entries: 1 };
        }
        f.slack += freed;
        // Full still, unless what is set aside has room for another as dear.
        f.full = gave_up > 0 || f.slack.bytes < charge;
        Here::Cached
    }

    /// Give up `realm`'s least recently used statement here, as
    /// [`Scopes::evict_oldest_of`] does, telling the ledger nothing: what it
    /// gave back, or `None` when it holds none, or when that statement is the
    /// last of a scope other than `keeping`, which the ledger counts.
    fn evict_keeping_scopes(&mut self, realm: u32, keeping: CacheScope, gone: &mut Gone) -> Option<Freed> {
        let ns = self.by_realm.get(&realm).and_then(|o| o.values().next().copied())?;
        let (part, _) = self.by_scope.get_mut(&(realm, ns))?;
        if part.by_text.len() <= 1 && (realm, ns) != keeping {
            return None;
        }
        part.evict_oldest(gone)
    }

    /// Give back to the ledger what this cache, at place `me`, set aside of
    /// each realm's share ([`Full::slack`]).
    fn release_slack(&mut self, pool: &Pool, me: usize) {
        for (realm, f) in &mut self.full {
            let slack = std::mem::take(&mut f.slack);
            if !slack.is_empty() {
                pool.released(*realm, me, slack);
            }
        }
    }

    /// Drop `realm`'s least recently used scope, whole, into `gone`.
    fn drop_oldest_of(&mut self, realm: u32, pool: &Pool, me: usize, gone: &mut Gone) {
        let oldest = self.by_realm.get(&realm).and_then(|order| order.values().next().copied());
        if let Some(namespace) = oldest {
            self.drop_scope((realm, namespace), pool, me, gone);
        }
    }

    /// Drop `scope`, whole, into `gone`, and what it held from its realm's
    /// account.
    fn drop_scope(&mut self, scope: CacheScope, pool: &Pool, me: usize, gone: &mut Gone) {
        self.drop_scope_freeing(scope, Freed::default(), pool, me, gone);
    }

    /// [`Scopes::drop_scope`], with `freed` more of its realm's, evicted
    /// from it just now, given back with it.
    fn drop_scope_freeing(&mut self, scope: CacheScope, freed: Freed, pool: &Pool, me: usize, gone: &mut Gone) {
        let (realm, _) = scope;
        let Some((part, used)) = self.by_scope.remove(&scope) else {
            pool.released(realm, me, freed);
            return;
        };
        let mut freed = freed;
        if let Some(order) = self.by_realm.get_mut(&realm) {
            order.remove(&used);
            if order.is_empty() {
                self.by_realm.remove(&realm);
                // What it set aside of the realm's goes back with its last
                // scope here.
                if let Some(f) = self.full.remove(&realm) {
                    freed += f.slack;
                }
            } else if let Some(f) = self.full.get_mut(&realm) {
                // What the scope held goes back to the ledger, whose room the
                // realm's next miss here finds there (L-1616).
                f.local = None;
            }
        }
        freed += part.freed();
        pool.scope_dropped(realm, me, freed);
        gone.scopes.push(part);
    }
}

impl Partition {
    /// What dropping it whole gives back.
    fn freed(&self) -> Freed {
        Freed {
            bytes: self.stats.charged,
            entries: self.by_text.len(),
        }
    }

    fn lookup(&mut self, text: &str) -> Option<(Arc<Stmt>, IndexHints)> {
        let next = self.by_use.last_key_value().map_or(1, |(t, _)| t + 1);
        let entry = self.by_text.get_mut(text)?;
        let old = std::mem::replace(&mut entry.used, next);
        let stmt = Arc::clone(&entry.stmt);
        let hints = entry.hints.clone();
        let key = self.by_use.remove(&old).expect("every entry has a use tick");
        self.by_use.insert(next, key);
        Some((stmt, hints))
    }

    /// `text`'s statement, charged `charge`, cached within the scope's own
    /// bounds: whether it was, and what the statements dropped to make room
    /// for it gave back.
    fn insert(
        &mut self,
        text: &str,
        (stmt, hints): &(Arc<Stmt>, IndexHints),
        charge: usize,
        (max_entries, max_bytes): (usize, usize),
        gone: &mut Gone,
    ) -> (bool, Freed) {
        if self.by_text.contains_key(text) {
            return (false, Freed::default());
        }
        let next = self.by_use.last_key_value().map_or(1, |(t, _)| t + 1);
        let key: Arc<str> = Arc::from(text);
        self.by_text.insert(
            Arc::clone(&key),
            Entry {
                stmt: Arc::clone(stmt),
                hints: hints.clone(),
                used: next,
                charge,
            },
        );
        self.by_use.insert(next, key);
        self.stats.bytes += text.len();
        self.stats.charged += charge;
        let mut freed = Freed::default();
        while self.by_text.len() > max_entries || self.stats.bytes > max_bytes {
            match self.evict_oldest(gone) {
                Some(f) => freed += f,
                None => break,
            }
        }
        (true, freed)
    }

    /// Drop the least recently used statement, into `gone`: what that
    /// gives back, or `None` when none is held.
    fn evict_oldest(&mut self, gone: &mut Gone) -> Option<Freed> {
        let (_, oldest) = self.by_use.pop_first()?;
        let entry = self.by_text.remove(&oldest)?;
        self.stats.bytes -= oldest.len();
        self.stats.charged -= entry.charge;
        self.stats.evictions += 1;
        let freed = Freed {
            bytes: entry.charge,
            entries: 1,
        };
        gone.statements.push((oldest, entry));
        Some(freed)
    }
}

#[cfg(test)]
std::thread_local! {
    /// What a test runs once, on this thread, between a statement's parse and
    /// its insert: where a shred's forget lands under a statement in flight.
    static BETWEEN_PARSE_AND_INSERT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the hook a test armed ([`BETWEEN_PARSE_AND_INSERT`]), once, with no
/// lock of any cache held.
#[cfg(test)]
fn between_parse_and_insert() {
    if let Some(hook) = BETWEEN_PARSE_AND_INSERT.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_any;

    const A: CacheScope = (1, 1);
    const B: CacheScope = (2, 1);

    #[test]
    fn the_same_text_is_parsed_once_within_a_scope() {
        let c = StatementCache::new(8, 1 << 20);
        let (a, hit_a) = c.parse_reporting(A, "MATCH (n) RETURN n").expect("parses");
        let (b, hit_b) = c.parse_reporting(A, "MATCH (n) RETURN n").expect("parses");
        assert!(!hit_a && hit_b);
        assert!(Arc::ptr_eq(&a, &b));
        // Equal to a fresh parse: a cached statement is the statement.
        assert_eq!(format!("{:?}", *a), format!("{:?}", parse_any("MATCH (n) RETURN n").expect("parses")));
        let (c2, hit) = c.parse_reporting(A, "MATCH (m) RETURN m").expect("parses");
        assert!(!hit && !Arc::ptr_eq(&a, &c2));
        let s = c.stats_for(A);
        assert_eq!((s.hits, s.misses, s.entries), (1, 2, 2));
    }

    /// A STATEMENT'S PLANNER HINTS ARE CACHED BESIDE IT (ledger L-2124): a
    /// hit answers them from the parse that cached the statement, and a
    /// hinted statement is parsed once, where a server parsed every RUN
    /// whose text held `USING` a second time for its hints. A statement with
    /// none holds none, and what a hinted one holds is charged.
    #[test]
    fn a_statements_planner_hints_are_cached_beside_it() {
        let c = StatementCache::new(8, 1 << 20);
        let text = "MATCH (n:A) USING INDEX n:A(p) WHERE n.p = 1 RETURN n";
        let (_, first, hit) = c.parse_hinted(A, text).expect("parses");
        assert!(!hit);
        let (_, again, hit) = c.parse_hinted(A, text).expect("parses");
        assert!(hit, "the hinted statement's second parse was not a hit");
        let (first, again) = (first.expect("the hint read"), again.expect("the hint cached"));
        assert!(Arc::ptr_eq(&first, &again), "the hit answered hints of another parse");
        assert_eq!(first.len(), 1);
        assert_eq!((first[0].label.as_str(), first[0].props.as_slice()), ("A", &["p".to_string()][..]));
        assert!(!first[0].on_relationships, "a node's hint read as a relationship's");
        let (_, none, _) = c.parse_hinted(A, "MATCH (n:A) RETURN n").expect("parses");
        assert!(none.is_none(), "a statement with no hint holds some");
        let rel = "MATCH ()-[r:T]->() USING INDEX r:T(p) RETURN r";
        let (_, rel_hints, _) = c.parse_hinted(A, rel).expect("parses");
        assert!(rel_hints.expect("the hint read")[0].on_relationships, "a relationship's hint read as a node's");
        let plain = StatementCache::charge_parsed(text, &parse_any(text).expect("parses"));
        assert!(StatementCache::charge(text) > plain, "the hint's names were not charged");
    }

    #[test]
    fn a_statement_one_tenant_ran_is_never_answered_to_another() {
        // The G3-style oracle test: realm B runs a statement; realm A's parse
        // of the same text must not come from B's entry. Asserted on the
        // per-scope counters, never on timing.
        let c = StatementCache::new(8, 1 << 20);
        let text = "MATCH (u:User {email: 'victim@x.com'}) RETURN u";
        c.parse(B, text).expect("parses");
        assert!(c.parse_reporting(B, text).expect("parses").1, "B's own second parse is a hit");
        let (_, hit) = c.parse_reporting(A, text).expect("parses");
        assert!(!hit, "A's parse did not come from B's entry");
        assert_eq!((c.stats_for(A).hits, c.stats_for(A).misses), (0, 1));
        assert_eq!((c.stats_for(B).hits, c.stats_for(B).misses), (1, 1));
        // Another namespace of the same realm is another scope too.
        assert!(!c.parse_reporting((2, 2), text).expect("parses").1);
    }

    #[test]
    fn one_tenants_traffic_cannot_evict_anothers_entries() {
        let c = StatementCache::new(3, 1 << 20);
        c.parse(A, "RETURN 'a'").expect("parses");
        for i in 0..50 {
            c.parse(B, &format!("RETURN {i}")).expect("parses");
        }
        assert!(c.parse_reporting(A, "RETURN 'a'").expect("parses").1, "A's entry survived B's traffic");
        assert_eq!(c.stats_for(B).entries, 3, "B's own bound");
        assert!(c.stats_for(B).evictions >= 47);
        assert_eq!(c.stats().entries, 4);
    }

    #[test]
    fn one_realms_namespaces_past_the_scope_bound_never_drop_another_realms_scope() {
        // The bound on scopes is the process's, and it was one least-recently-
        // used order over every realm: realm 1 rotating through its
        // namespaces dropped realm 2's scope whole, and by watching its own
        // oldest scope realm 1 learned whether realm 2 had run anything.
        // Asserted on realm 2's counters, never on timing.
        let c = StatementCache::new(8, 1 << 20);
        let theirs: CacheScope = (2, 1);
        c.parse(theirs, "RETURN 'b'").expect("parses");
        let past = u32::try_from(SCOPES_MAX).expect("fits") + 1;
        for ns in 0..past {
            c.parse((1, ns), "RETURN 'a'").expect("parses");
        }
        assert!(
            c.parse_reporting(theirs, "RETURN 'b'").expect("parses").1,
            "realm 1's namespaces dropped realm 2's scope"
        );
        assert_eq!((c.stats_for(theirs).hits, c.stats_for(theirs).misses), (1, 1));
        // Realm 1 is held to its share of the bound, and lost its own least
        // recently used scopes to stay in it.
        let held = (0..past).filter(|ns| c.stats_for((1, *ns)).misses > 0).count();
        assert_eq!(held, SCOPES_MAX / 2, "realm 1 holds more than its share");
        assert_eq!(c.stats_for((1, past - 1)).misses, 1, "its most recent scope was dropped");
        assert_eq!(c.stats_for((1, 0)).misses, 0, "its least recently used scope stayed");

        // A realm arriving while one realm holds the whole bound trims every
        // realm to the new share there and then, its least recently used
        // scopes first: no realm is left over its share for a later scope of
        // another realm to take room from.
        let c = StatementCache::new(8, 1 << 20);
        let max = u32::try_from(SCOPES_MAX).expect("fits");
        for ns in 0..max {
            c.parse((1, ns), "RETURN 'a'").expect("parses");
        }
        let held = |c: &StatementCache| (0..max).filter(|ns| c.stats_for((1, *ns)).misses > 0).count();
        c.parse(theirs, "RETURN 'b'").expect("parses");
        assert_eq!(held(&c), SCOPES_MAX / 2, "realm 2's arrival left realm 1 over its share");
        c.parse((3, 1), "RETURN 'c'").expect("parses");
        assert_eq!(held(&c), SCOPES_MAX / 3, "realm 3's arrival left realm 1 over its share");
        assert_eq!(c.stats_for((1, max - 1)).misses, 1, "realm 1's most recent scope was dropped");
        assert!(c.parse_reporting(theirs, "RETURN 'b'").expect("parses").1, "realm 3 dropped realm 2's scope");
        assert!(c.parse_reporting((3, 1), "RETURN 'c'").expect("parses").1, "realm 3 was not held");
        assert_eq!(c.stats().entries, SCOPES_MAX / 3 + 2, "a realm was trimmed past its share");
    }

    #[test]
    fn a_realm_over_its_share_learns_nothing_of_another_realms_first_statement() {
        // Trimmed only when it next added a scope of its own, realm 1 stayed
        // over its share after realm 2 arrived for as long as it touched only
        // scopes it held; then realm 2's first statement in a new namespace
        // took the room from realm 1's oldest scope, and whether that scope
        // still hit told realm 1 whether realm 2 had run anything. Realm 2's
        // arrival is what realm 1 may learn. After it, what realm 1 sees must
        // not depend on what realm 2 runs. Asserted on hits, never on timing.
        let max = u32::try_from(SCOPES_MAX).expect("fits");
        let seen = |realm_2_runs: bool| -> Vec<bool> {
            let c = StatementCache::new(8, 1 << 20);
            for ns in 0..max {
                c.parse((1, ns), "RETURN 'a'").expect("parses");
            }
            c.parse((2, 0), "RETURN 'b'").expect("parses");
            let hit = |ns: u32| c.parse_reporting((1, ns), "RETURN 'a'").expect("parses").1;
            // Realm 1 reads the newer half of its namespaces, in order...
            let mut seen: Vec<bool> = (max / 2..max).map(hit).collect();
            if realm_2_runs {
                c.parse((2, 1), "RETURN 'b'").expect("parses");
            }
            // ...and probes the first of them, now its oldest of that half,
            // then namespace 1: its oldest of all when an arrival took one
            // scope and left it over its share.
            seen.extend([max / 2, 1].map(hit));
            seen
        };
        let (idle, ran) = (seen(false), seen(true));
        let differs = idle.iter().zip(&ran).position(|(a, b)| a != b);
        assert_eq!(differs, None, "realm 1 learned whether realm 2 ran a statement");
        assert!(ran[..=SCOPES_MAX / 2].iter().all(|hit| *hit), "realm 1 lost a scope within its share");
    }

    #[test]
    fn past_as_many_realms_as_the_scope_bound_each_realm_keeps_one_scope() {
        // The bound on scopes is SCOPES_MAX, or one per realm past that many
        // realms: a share is never less than one scope.
        let c = StatementCache::new(8, 1 << 20);
        let realms = u32::try_from(SCOPES_MAX).expect("fits") + 2;
        for r in 0..realms {
            c.parse((r, 0), "RETURN 'a'").expect("parses");
            c.parse((r, 1), "RETURN 'a'").expect("parses");
        }
        assert_eq!(c.stats().entries, usize::try_from(realms).expect("fits"));
        let kept = |r: u32| c.stats_for((r, 1)).misses == 1 && c.stats_for((r, 0)).misses == 0;
        assert!((0..realms).all(kept), "a realm kept other than its most recent scope");
    }

    #[test]
    fn the_least_recently_used_goes_first_within_both_bounds() {
        let c = StatementCache::new(3, 1 << 20);
        for q in ["RETURN 1", "RETURN 2", "RETURN 3"] {
            c.parse(A, q).expect("parses");
        }
        c.parse(A, "RETURN 1").expect("parses"); // 1 is now the most recent
        c.parse(A, "RETURN 4").expect("parses"); // evicts 2
        assert!(c.parse_reporting(A, "RETURN 1").expect("parses").1);
        assert!(c.parse_reporting(A, "RETURN 3").expect("parses").1);
        assert!(!c.parse_reporting(A, "RETURN 2").expect("parses").1, "evicted");
        let s = c.stats_for(A);
        assert_eq!(s.entries, 3);
        assert!(s.evictions >= 2);
        // The byte bound: 20 bytes holds two 8-byte texts, not three.
        let c = StatementCache::new(100, 20);
        for q in ["RETURN 1", "RETURN 2", "RETURN 3"] {
            c.parse(A, q).expect("parses");
        }
        let s = c.stats_for(A);
        assert_eq!((s.entries, s.bytes), (2, 16));
        // A text longer than the whole bound is parsed, never held.
        let long = format!("RETURN '{}'", "x".repeat(40));
        c.parse(A, &long).expect("parses");
        assert_eq!(c.stats_for(A).entries, 2);
    }

    #[test]
    fn a_shredded_realms_statements_go_with_it_and_its_share_comes_back() {
        // A shred let go of the realm's graphs and everything they cached,
        // and left its statement texts, literals and all, in this cache: a
        // realm that sends no more statements evicts nothing, and its scopes
        // went on counting against every other realm's share (the follow-up
        // L-1185). Asserted on the counters, never on timing.
        let c = StatementCache::new(8, 1 << 20);
        let text = "MATCH (u:User {email: 'victim@x.com'}) RETURN u";
        for scope in [(7, 1), (7, 2), (8, 1)] {
            c.parse(scope, text).expect("parses");
        }
        assert_eq!(c.forget_realm(7), 2, "the shredded realm's two statements");
        assert_eq!(c.stats_for((7, 1)), StatementCacheStats::default(), "its statement is still held");
        assert_eq!(c.stats_for((7, 2)), StatementCacheStats::default(), "its statement is still held");
        let s = c.stats();
        assert_eq!((s.entries, s.bytes), (1, text.len()), "the shredded realm's text is still counted");
        assert!(c.parse_reporting((8, 1), text).expect("parses").1, "the neighbour's statement went too");

        // One namespace dropped: its scope goes, the realm's others stay. Of
        // a realm never shredded: a shredded one caches nothing again.
        c.parse((9, 1), text).expect("parses");
        c.parse((9, 2), text).expect("parses");
        assert_eq!(c.forget_scope((9, 2)), 1, "the dropped namespace's statement");
        assert_eq!(c.stats_for((9, 2)), StatementCacheStats::default(), "its statement is still held");
        assert!(c.parse_reporting((9, 1), text).expect("parses").1, "the realm's other namespace lost its statement");

        // A realm forgotten gives its share of the scope bound back: the
        // realm left holds the whole bound again.
        let c = StatementCache::new(8, 1 << 20);
        let max = u32::try_from(SCOPES_MAX).expect("fits");
        c.parse((2, 0), "RETURN 'b'").expect("parses");
        for ns in 0..max {
            c.parse((1, ns), "RETURN 'a'").expect("parses");
        }
        let held = |c: &StatementCache| (0..max).filter(|ns| c.stats_for((1, *ns)).misses > 0).count();
        assert_eq!(held(&c), SCOPES_MAX / 2, "realm 1 held to its share");
        c.forget_realm(2);
        for ns in 0..max {
            c.parse((1, ns), "RETURN 'a'").expect("parses");
        }
        assert_eq!(held(&c), SCOPES_MAX, "the shredded realm's share was not given back");
        assert_eq!(c.stats().entries, SCOPES_MAX);
    }

    /// A statement parsed in a realm after its shred's forget, or in a
    /// namespace after its drop's, is not held under the scope the forget let
    /// go of (ledger L-1711). The server parses a statement uncached once its
    /// statement boundary has seen the coordinate's keys destroyed (L-1576),
    /// but one that passed its boundary before the shred was recorded still
    /// reached this cache after the forget, and its text, literals and all,
    /// was held again under the forgotten scope until eviction.
    #[test]
    fn a_statement_parsed_after_its_coordinates_forget_is_not_held_again() {
        let c = StatementCache::new(8, 1 << 20);
        let text = "MATCH (u:User {email: 'victim@x.com'}) RETURN u";
        c.parse((7, 1), text).expect("parses");
        assert_eq!(c.forget_realm(7), 1, "the premise: the shred let go of the realm's statement");
        for ns in [1, 2] {
            let (_, hit) = c.parse_reporting((7, ns), text).expect("a shredded realm's statement still parses");
            assert!(!hit, "a shredded realm's statement was answered from the cache");
            assert!(!c.holds((7, ns), text), "a statement of shredded realm 7 was held again in namespace {ns}");
        }
        assert_eq!(c.stats().entries, 0, "the shredded realm's text is held again: {:?}", c.stats());

        // A namespace dropped: its statements are not held again, and the
        // realm's other namespaces cache as before.
        c.parse((9, 1), text).expect("parses");
        c.parse((9, 2), text).expect("parses");
        assert_eq!(c.forget_scope((9, 2)), 1, "the premise: the drop let go of the namespace's statement");
        c.parse((9, 2), text).expect("a dropped namespace's statement still parses");
        assert!(!c.holds((9, 2), text), "a statement of the dropped namespace was held again");
        assert!(c.parse_reporting((9, 1), text).expect("parses").1, "the realm's other namespace lost its statement");
        c.parse((9, 3), "RETURN 3").expect("parses");
        assert!(c.holds((9, 3), "RETURN 3"), "a namespace of the realm never dropped was not cached");
    }

    /// The race itself: a statement looked up before its realm's shred,
    /// parsed while the forget lands, is not inserted after it under the
    /// forgotten scope (ledger L-1711).
    #[test]
    fn a_statement_in_flight_across_a_shred_is_not_held_under_the_forgotten_scope() {
        for drop_one in [false, true] {
            let c = Arc::new(StatementCache::new(8, 1 << 20));
            let text = "MATCH (u:User {email: 'victim@x.com'}) RETURN u";
            let forget = Arc::clone(&c);
            BETWEEN_PARSE_AND_INSERT.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || {
                    if drop_one {
                        forget.forget_scope((7, 1));
                    } else {
                        forget.forget_realm(7);
                    }
                }));
            });
            let (_, hit) = c.parse_reporting((7, 1), text).expect("parses");
            assert!(!hit);
            let what = if drop_one { "namespace drop" } else { "shred" };
            assert!(!c.holds((7, 1), text), "a statement in flight across a {what} was held under the forgotten scope");
            assert_eq!(c.stats().entries, 0, "{what}: {:?}", c.stats());
        }
    }

    #[test]
    fn a_failed_parse_is_not_cached_and_a_zero_cache_holds_nothing() {
        let c = StatementCache::new(8, 1 << 20);
        assert!(c.parse(A, "MATCH (n RETURN").is_err());
        assert!(c.parse(A, "MATCH (n RETURN").is_err());
        assert_eq!(c.stats_for(A).entries, 0);
        let off = StatementCache::new(0, 1 << 20);
        off.parse(A, "RETURN 1").expect("parses");
        assert!(!off.parse_reporting(A, "RETURN 1").expect("parses").1);
        assert_eq!(off.stats().entries, 0);
    }

    /// The tenants a server is configured with, and its own realm: what the
    /// bounds are divided by once a cache is told the count.
    const SERVED: usize = 10_000;

    /// A tenant's room does not change at another tenant's first statement,
    /// at 10,000 configured tenants (L-1184, L-1169; the owner's items 48
    /// and 52). Divided by the realms held, the room shrank at every realm's
    /// first statement and a realm then over the new share lost its least
    /// recently used scopes: by watching its own oldest scope, a tenant
    /// learned that another had arrived. Divided by the tenants served, a
    /// tenant's room is the same whoever else has run anything. Asserted on
    /// hits, never on timing, and on the bytes held as on the scopes: realm
    /// 1's share holds several of its statements and fewer than it parses,
    /// so both arms hit and both miss, and a trim of realm 1 at another's
    /// arrival would show.
    #[test]
    fn a_tenants_room_does_not_change_at_another_tenants_first_statement() {
        let served = || SERVED;
        let budget = (SERVED + 1) * (64 << 10);
        let room = SCOPES_MAX / (SERVED + 1);
        let statement = |i: u32| format!("MATCH (n:N{i}) WHERE n.v = 'tenant-1' RETURN n");
        // Realm 1 parses in more namespaces than its share, and statements
        // past its share of the budget; then, after every other tenant's
        // first statement or none, reads them back, newest first.
        let seen = |others: bool| -> (Vec<bool>, usize, usize) {
            let c = StatementCache::new(64, 1 << 20).dividing_by(served).within(budget);
            for ns in 0..8u32 {
                for i in 0..16 {
                    c.parse((1, ns), &statement(i)).expect("parses");
                }
            }
            if others {
                for r in 2..=u32::try_from(SERVED).expect("fits") {
                    c.parse((r, 0), "MATCH (n) RETURN count(n)").expect("parses");
                }
            }
            let held_scopes = (0..8u32).filter(|ns| c.stats_for((1, *ns)).entries > 0).count();
            let held: usize = (0..8u32).map(|ns| c.stats_for((1, ns)).entries).sum();
            let hits = (0..8u32)
                .rev()
                .flat_map(|ns| (0..16).rev().map(move |i| (ns, i)))
                .map(|(ns, i)| c.parse_reporting((1, ns), &statement(i)).expect("parses").1)
                .collect();
            (hits, held_scopes, held)
        };
        let (alone, scopes_alone, held_alone) = seen(false);
        let (beside, scopes_beside, held_beside) = seen(true);
        assert!(
            (2..8 * 16).contains(&held_alone),
            "the fixture: realm 1 held {held_alone} of its {} statements, where its share holds several and fewer \
             than it parses",
            8 * 16
        );
        assert!(alone.iter().any(|hit| *hit) && !alone.iter().all(|hit| *hit), "the fixture: realm 1's reads all hit or all missed");
        assert_eq!(
            (scopes_alone, held_alone),
            (scopes_beside, held_beside),
            "realm 1's scopes and statements changed at 9,999 other tenants' first statements"
        );
        let differs = alone.iter().zip(&beside).position(|(a, b)| a != b);
        assert_eq!(differs, None, "realm 1 learned whether other tenants had run anything");
        assert!(scopes_alone <= room.max(1), "realm 1 held {scopes_alone} scopes past its share of {room}");
    }

    /// The statement cache never holds more than its budget, at 10,000
    /// configured tenants (L-1186; the owner's items 48 and 53). Its bounds
    /// were each scope's alone — 1,024 statements and 8 MiB of text in each
    /// of up to 4,096 scopes, some 32 GiB at worst — so a client using
    /// namespace after namespace grew it as far as that. Every tenant here
    /// runs statements in several namespaces, and one tenant alone in many;
    /// what the cache holds, text and parsed statements together, stays
    /// within the budget throughout.
    #[test]
    fn the_statement_cache_never_holds_more_than_its_budget() {
        let budget = 64 << 20;
        let c = StatementCache::new(1_024, 8 << 20).dividing_by(|| SERVED).within(budget);
        let mut most = 0;
        for r in 0..u32::try_from(SERVED).expect("fits") {
            for ns in 0..3 {
                c.parse((r, ns), &format!("MATCH (n:Person {{name: 'tenant-{r}'}}) RETURN n LIMIT {ns}")).expect("parses");
            }
            most = most.max(c.stats().charged);
        }
        assert!(most <= budget, "10,000 tenants' statements held {most} bytes past a budget of {budget}");
        assert!(most > budget / 4, "the fixture: 10,000 tenants' statements held only {most} of {budget}");
        assert_eq!(c.charged_together(), c.stats().charged, "the budget's account is not what the cache holds");
        // One tenant alone, in namespace after namespace, with long texts.
        let budget = 2 << 20;
        let c = StatementCache::new(1_024, 8 << 20).dividing_by(|| 1).within(budget);
        let long = "x".repeat(2_000);
        let mut most = 0;
        for ns in 0..4_096u32 {
            for i in 0..4 {
                c.parse((1, ns), &format!("RETURN '{long}' AS s{i}")).expect("parses");
            }
            most = most.max(c.stats().charged);
        }
        assert!(most <= budget, "one tenant's namespaces held {most} bytes past a budget of {budget}");
        assert!(most > budget / 4, "the fixture: one tenant's statements held only {most} of {budget}");
    }

    /// What a statement is charged is what parsing it built, whatever its
    /// text (L-1186; the review of P-owner-audit-scale). Charged by the byte
    /// of text, `RETURN [0],[0],…` was charged 41 bytes for each of its own
    /// and held over a hundred: a tenant filling its share with such texts
    /// held two and a half times its share. Walked, the denser text is
    /// charged more for each byte, and every statement at least what its
    /// own allocations come to.
    #[test]
    fn a_statement_is_charged_what_parsing_it_built() {
        let dense = format!("RETURN {}", vec!["[0]"; 2_000].join(","));
        let plain = format!("RETURN '{}'", "x".repeat(dense.len()));
        let (dense_charge, plain_charge) = (StatementCache::charge(&dense), StatementCache::charge(&plain));
        assert!(
            dense_charge > 100 * dense.len(),
            "{} bytes of `RETURN [0],[0],…` charged {dense_charge}, under 100 a byte",
            dense.len()
        );
        assert!(
            plain_charge * 10 < dense_charge,
            "a string literal as long charged {plain_charge}, near the dense text's {dense_charge}"
        );
        // Each [0] is a list of one expression, an item and its column's
        // name: at least an allocation of an expression and one of a name.
        assert!(dense_charge >= 2_000 * (size_of::<crate::Expr>() + 32), "{dense_charge}");
    }

    /// A statement that costs more than its realm's whole share is parsed and
    /// not cached (the review of P-owner-audit-scale). Cached, it was dropped
    /// again at once: every such statement parsed, took the cache's lock
    /// twice and counted an eviction, and dropped the realm's other
    /// statements first.
    #[test]
    fn a_statement_dearer_than_its_realms_share_is_parsed_and_not_cached() {
        let short = "MATCH (n:User {id: $id}) RETURN n";
        let share = StatementCache::charge(short) * 2;
        let c = StatementCache::new(64, 1 << 20).dividing_by(|| 1).within(share * 2);
        c.parse((1, 1), short).expect("parses");
        let long = format!("RETURN {}", vec!["[0]"; 200].join(","));
        assert!(StatementCache::charge(&long) > share, "the fixture");
        for _ in 0..3 {
            assert!(!c.parse_reporting((1, 1), &long).expect("parses").1, "a statement past the share hit");
        }
        let s = c.stats();
        assert_eq!((s.entries, s.evictions, s.uncached), (1, 0, 3), "{s:?}");
        assert!(c.parse_reporting((1, 1), short).expect("parses").1, "the realm's statement went for one it could not hold");
    }

    /// A realm whose statements outrun its share caches one of its misses in
    /// [`ADMIT_ONE_IN`], and parses the rest without caching them: giving one
    /// up and caching one at every miss made each miss of such a realm cost
    /// more than parsing alone. A statement it runs often is still cached.
    #[test]
    fn a_realm_whose_statements_outrun_its_share_caches_one_miss_in_four() {
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        // Realm 1's share holds two of them.
        let share = 2 * StatementCache::charge(&text(10)) + 64;
        let c = StatementCache::new(64, 1 << 20).dividing_by(|| 1).within(2 * share);
        for _ in 0..10 {
            for i in 10..18 {
                c.parse((1, 1), &text(i)).expect("parses");
            }
        }
        let s = c.stats();
        assert_eq!(s.entries, 2, "{s:?}");
        let full_misses = s.uncached + s.evictions;
        assert!(
            s.evictions * ADMIT_ONE_IN * 2 > full_misses && s.evictions * ADMIT_ONE_IN < full_misses * 2,
            "not about one in {ADMIT_ONE_IN} of the misses with the share full was cached: {s:?}"
        );
        // One it runs between every other is cached soon, and stays.
        for i in (10..18).cycle().take(32) {
            c.parse((1, 1), &text(99)).expect("parses");
            c.parse((1, 1), &text(i)).expect("parses");
        }
        assert!(c.parse_reporting((1, 1), &text(99)).expect("parses").1, "a statement run every other time was not cached");
    }

    /// The caches every worker keeps share one budget, and a tenant's share
    /// of it is its own wherever its sessions run (L-1186; the review of
    /// P-owner-audit-scale). Split among the workers, a tenant's share was
    /// its share of one worker's part: at 10,000 tenants on 32 workers, less
    /// than any statement's charge. Shared, a tenant holds its share in
    /// whichever caches its sessions use, and never takes another tenant's
    /// room. A worker its sessions moved to takes the tenant's statements
    /// from the worker it left, up to its fair part first and the rest once
    /// the worker it left has cached none of them for a turn of them — so a
    /// worker a tenant left never keeps its share. And a worker caching one
    /// more gives up the least recently used where it goes. With the share
    /// full, one miss in [`ADMIT_ONE_IN`] is cached.
    #[test]
    fn a_tenants_share_is_of_the_budget_whichever_workers_cache_holds_it() {
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        let each = StatementCache::charge(&text(10));
        // Realm 1's share holds four statements and not five, in each
        // worker's own cache, however small (L-1616).
        let budget = 2 * (4 * each + each / 2);
        let workers = StatementCache::new(64, 1 << 20).dividing_by(|| 1).within(budget).spreading_from(0).sharing(4);
        assert_eq!(workers.len(), 4);
        let hits = |w: &StatementCache, from: u32| (from..from + 4).filter(|i| w.parse_reporting((1, 1), &text(*i)).expect("parses").1).count();
        // Realm 2 on worker 3: two statements, which nothing of realm 1's
        // touches.
        for i in 0..2 {
            workers[3].parse((2, 1), &text(i)).expect("parses");
        }
        // Realm 1 on worker 0: its four, its whole share, not a worker's part.
        for i in 10..14 {
            workers[0].parse((1, 1), &text(i)).expect("parses");
        }
        assert_eq!(hits(&workers[0], 10), 4, "realm 1's four on worker 0");
        // Then on worker 1 alone, with four it has not run: within a few
        // turns of them it holds all four there, and worker 0 none.
        let turns = (1..=48).find(|_| hits(&workers[1], 20) == 4);
        assert!(turns.is_some(), "realm 1 never held its share on the worker its sessions moved to");
        assert_eq!(workers[0].stats_for((1, 1)).entries, 0, "the worker realm 1 left still holds its statements");
        assert_eq!(hits(&workers[1], 20), 4, "realm 1's four on worker 1");
        assert!((0..2).all(|i| workers[3].parse_reporting((2, 1), &text(i)).expect("parses").1), "realm 1 took realm 2's room");
        let held: usize = workers.iter().map(|w| w.stats().charged).sum();
        assert_eq!(held, workers[0].charged_together(), "the budget's account is not what the caches hold");
        assert!(held <= budget, "the caches hold {held} past their budget of {budget}");
        // Realm 1 back on worker 0 too, which holds none of its statements:
        // worker 1, serving another tenant all the while, gives up its
        // statements past its fair part at its next statement, its least
        // recently used first, and worker 0 caches in the room.
        for i in [21, 22, 23] {
            workers[1].parse((1, 1), &text(i)).expect("parses");
        }
        for _ in 0..8 * ADMIT_ONE_IN {
            if workers[0].stats_for((1, 1)).entries == 0 {
                workers[0].parse((1, 1), &text(30)).expect("parses");
                workers[1].parse((3, 1), "RETURN 1").expect("parses");
            }
        }
        assert_eq!(workers[0].stats_for((1, 1)).entries, 1, "realm 1 could not cache on worker 0");
        let kept = workers[1].stats_for((1, 1)).entries;
        assert!((2..=3).contains(&kept), "worker 1 kept {kept} of realm 1's four, not its fair part");
        let hit = |i: u32| workers[1].parse_reporting((1, 1), &text(i)).expect("parses").1;
        assert!(hit(23), "worker 1 gave up the one it used most recently");
        assert!(!hit(20), "worker 1's least recently used is still held");
        // Let go of, a cache gives what it held back to the budget.
        let rest = workers[0].charged_together();
        let mut workers = workers;
        let gone = workers.remove(1).stats().charged;
        assert!(gone > 0);
        assert_eq!(workers[0].charged_together(), rest - gone, "a cache let go still spends its realms' shares");
    }

    /// A worker below its fair part of a realm's share asks the worker
    /// holding more to give some up, and that worker does at its next
    /// statement, of any realm, under its own lock: the asking worker's
    /// thread never takes the statements of a cache another worker is
    /// using. Taking them, it held the other's lock and the other's thread
    /// parked behind it, and every statement on that worker waited.
    #[test]
    fn a_worker_below_its_fair_part_is_given_room_at_the_other_workers_next_statement() {
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        let each = StatementCache::charge(&text(10));
        // Realm 1's share holds eight statements and not nine, in each
        // worker's own cache, however small (L-1616).
        let budget = 2 * (8 * each + each / 2);
        let workers = StatementCache::new(64, 1 << 20).dividing_by(|| 1).within(budget).spreading_from(0).sharing(2);
        for i in 10..18 {
            workers[0].parse((1, 1), &text(i)).expect("parses");
        }
        // Worker 1 misses, its share full, until one of its misses asks.
        let owes = |w: &StatementCache| w.inner.owes.load(Ordering::Acquire);
        let asked = (0..8).any(|_| {
            workers[1].parse((1, 1), &text(20)).expect("parses");
            owes(&workers[0])
        });
        assert!(asked, "worker 1 never asked worker 0 for room");
        assert_eq!(workers[0].stats_for((1, 1)).entries, 8, "worker 1's thread took worker 0's statements");
        assert_eq!(workers[1].stats_for((1, 1)).entries, 0, "worker 1 cached past the share");
        // Worker 0's next statement, another realm's, gives up its excess:
        // its least recently used, down to its fair part.
        workers[0].parse((2, 1), "RETURN 1").expect("parses");
        assert!(!owes(&workers[0]), "worker 0 still owes");
        assert_eq!(workers[0].stats_for((1, 1)).entries, 4, "worker 0 did not give up its excess");
        let hit = |w: &StatementCache, i: u32| w.parse_reporting((1, 1), &text(i)).expect("parses").1;
        assert!((14..18).all(|i| hit(&workers[0], i)), "worker 0 gave up one it used more recently");
        // Worker 1 now caches what it misses.
        let cached = (0..32).any(|_| {
            workers[1].parse((1, 1), &text(20)).expect("parses");
            workers[1].stats_for((1, 1)).entries == 1
        });
        assert!(cached, "worker 1 found no room after worker 0 gave it up");
        let held: usize = workers.iter().map(|w| w.stats().charged).sum();
        assert!(held <= budget, "the caches hold {held} past their budget of {budget}");
    }

    /// Caches sharing one budget hold no more than it together, at 10,000
    /// tenants on 32 workers, each tenant's statements cached on two of them
    /// (L-1186; the owner's item 48).
    #[test]
    fn caches_sharing_a_budget_hold_no_more_than_it_at_ten_thousand_tenants() {
        let budget = 128 << 20;
        let workers = StatementCache::new(1_024, 8 << 20).dividing_by(|| SERVED).within(budget).sharing(32);
        let mut most = 0;
        for r in 0..u32::try_from(SERVED).expect("fits") {
            for ns in 0..2 {
                let w = &workers[(r as usize + ns as usize * 7) % 32];
                w.parse((r, ns), &format!("MATCH (n:Person {{name: 'tenant-{r}'}}) RETURN n LIMIT {ns}")).expect("parses");
            }
            if r % 1_000 == 0 {
                most = most.max(workers[0].charged_together());
            }
        }
        let held: usize = workers.iter().map(|w| w.stats().charged).sum();
        assert_eq!(held, workers[0].charged_together(), "the budget's account is not what the caches hold");
        assert!(most.max(held) <= budget, "32 caches held {} past their budget of {budget}", most.max(held));
        assert!(held > budget / 4, "the fixture: 10,000 tenants' statements held only {held} of {budget}");
    }

    /// A tenant's statement is parsed once and held once, whichever worker
    /// runs it, where its share is too small to give each worker a part
    /// worth keeping (L-1616; the owner's item 48). Each worker cached a
    /// tenant's statements in its own cache, so a tenant whose sessions ran
    /// on two workers parsed each statement on both and held it twice: at
    /// 10,000 tenants on an 8 GiB ceiling, a share of a few statements held
    /// half as many, and its misses paid for the account two caches kept of
    /// it — 5.1 us a parse step against 3.0 us not caching. Asserted on what
    /// is held and hit, never on timing: the same statements run on two
    /// workers by turns hold as many, and hit as often, as on one.
    #[test]
    fn a_tenants_statement_is_held_once_whichever_worker_runs_it_at_ten_thousand_tenants() {
        let budget = 128 << 20;
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        let workers = StatementCache::new(1_024, 8 << 20).dividing_by(|| SERVED).within(budget).sharing(8);
        let (first, cached) = workers[0].parse_reporting((1, 1), &text(0)).expect("parses");
        assert!(!cached, "the fixture: a statement never run was a hit");
        let (again, hit) = workers[1].parse_reporting((1, 1), &text(0)).expect("parses");
        assert!(
            hit && Arc::ptr_eq(&first, &again),
            "realm 1's statement, parsed on worker 0, was parsed again on worker 1 and held there too"
        );
        // Two sessions of realm 1 run the same sixteen statements, on two
        // workers or on one, round after round.
        let run = |two: bool| -> (usize, u64) {
            let workers = StatementCache::new(1_024, 8 << 20).dividing_by(|| SERVED).within(budget).sharing(8);
            let mut hits = 0;
            for _ in 0..8 {
                for i in 0..16 {
                    for session in 0..2 {
                        let w = if two { session } else { 0 };
                        hits += u64::from(workers[w].parse_reporting((1, 1), &text(i)).expect("parses").1);
                    }
                }
            }
            let held: std::collections::BTreeSet<u32> =
                (0..16).filter(|i| workers.iter().any(|w| w.holds((1, 1), &text(*i)))).collect();
            let copies: usize = workers.iter().map(|w| w.stats_for((1, 1)).entries).sum();
            assert_eq!(copies, held.len(), "realm 1's statements are held {copies} times over, {} of them", held.len());
            (held.len(), hits)
        };
        let (one, two) = (run(false), run(true));
        eprintln!(
            "[L-1616] 10,000 tenants, 8 workers: realm 1's sixteen statements, two sessions, 8 rounds: held and hit \
             {two:?} on two workers, {one:?} on one"
        );
        assert!(one.0 > 0, "the fixture: realm 1's share held none of its statements");
        assert_eq!(two, one, "on two workers realm 1's share held and hit (statements, hits) {two:?}, on one {one:?}");
    }

    /// A tenant whose share gives every worker a part worth keeping is
    /// cached in each worker's own cache (L-1616): a worker's lookups wait on
    /// no other worker's lock, which one cache all the workers shared made a
    /// lookup cost 19 microseconds at 32 workers. A server serving one tenant
    /// keeps a cache a worker.
    #[test]
    fn a_tenant_with_a_large_share_is_cached_in_each_workers_own_cache() {
        let workers = StatementCache::new(1_024, 8 << 20).dividing_by(|| 1).within(128 << 20).sharing(8);
        let text = "MATCH (n:User {id: $id}) RETURN n";
        for w in &workers {
            assert!(!w.parse_reporting((1, 1), text).expect("parses").1, "a worker hit a statement only another ran");
            assert!(w.parse_reporting((1, 1), text).expect("parses").1, "a worker missed a statement it ran");
        }
        for w in &workers {
            let s = w.stats_for((1, 1));
            assert_eq!((s.hits, s.misses, s.entries), (1, 1, 1), "a worker's cache served another worker's lookups");
        }
    }

    /// A realm whose statements outrun its share, held in one cache, gives
    /// up one of its own there for each miss it caches, under that cache's
    /// lock, and takes the shared ledger's lock for none of them (L-1616;
    /// the owner's item 48). Every miss it tried to cache took the ledger's
    /// shard lock — which the realms of every 256th number share, and every
    /// worker serving them — to set room aside, again for each statement it
    /// gave up for it, again to set room aside, and again to settle: four
    /// times a miss, at 10,000 tenants on an 8 GiB ceiling, where a share
    /// holds a few statements. Asserted on a count of the ledger's locks,
    /// never on timing, with the share kept.
    #[test]
    fn a_realm_past_its_share_in_one_cache_takes_no_ledger_lock_for_a_miss_it_caches() {
        let budget = 128 << 20;
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        let workers = StatementCache::new(1_024, 8 << 20).dividing_by(|| SERVED).within(budget).sharing(8);
        // Realm 1's two sessions, on two workers, run sixteen statements
        // round after round: more than its share holds.
        let round = || {
            for i in 0..16 {
                for w in &workers[..2] {
                    w.parse((1, 1), &text(i)).expect("parses");
                }
            }
        };
        let locks = || workers[0].pool.ledger_locks.load(Ordering::Relaxed);
        let evictions = || workers.iter().map(|w| w.stats().evictions).sum::<u64>();
        for _ in 0..4 {
            round();
        }
        let (locks_before, cached_before) = (locks(), evictions());
        for _ in 0..16 {
            round();
        }
        let (locks, cached) = (locks() - locks_before, evictions() - cached_before);
        let held: usize = workers.iter().map(|w| w.stats().charged).sum();
        let share = budget / (SERVED + 1);
        assert!(cached > 0, "the fixture: realm 1 cached none of the misses past its share");
        assert!(held <= share, "realm 1 holds {held} bytes past its share of {share}");
        assert_eq!(held, workers[0].charged_together(), "the budget's account is not what the caches hold");
        assert_eq!(
            locks, 0,
            "realm 1, past its share and held in one cache, took the shared ledger's lock {locks} times for the \
             {cached} misses it cached"
        );
    }

    /// A realm whose statements outrun its share, held in two of the caches
    /// or in each worker's own, gives up one of its own for each miss it
    /// caches, under the lock of the cache it caches in, and takes the shared
    /// ledger's lock once in [`LEDGER_EVERY`] of them (L-1616; the owner's
    /// item 48). Only a realm held in one cache was kept off the ledger: one
    /// spread over two caches or more took its shard lock four times for
    /// every miss it cached past its share — on an 8 GiB ceiling, every
    /// tenant of a server of fewer than some 64, and a tenant whose sessions
    /// span workers. Asserted on a count of the ledger's locks, never on
    /// timing, with the share kept.
    #[test]
    fn a_realm_past_its_share_in_several_caches_seldom_takes_the_ledger_lock_for_a_miss_it_caches() {
        let budget = 128 << 20;
        let share = budget / (SERVED + 1);
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        // Two caches, the share giving each half; then each worker's own.
        let mut seen = Vec::new();
        for (spread_room, held_in) in [(share / 2, 2usize), (0, 8)] {
            let workers =
                StatementCache::new(1_024, 8 << 20).dividing_by(|| SERVED).within(budget).spreading_from(spread_room).sharing(8);
            let round = || {
                for i in 0..16 {
                    for w in &workers[..2] {
                        w.parse((1, 1), &text(i)).expect("parses");
                    }
                }
            };
            let locks = || workers[0].pool.ledger_locks.load(Ordering::Relaxed);
            let cached = || workers[0].pool.inserted.load(Ordering::Relaxed);
            for _ in 0..4 {
                round();
            }
            let (locks_before, cached_before) = (locks(), cached());
            for _ in 0..32 {
                round();
            }
            let (locks, cached) = (locks() - locks_before, cached() - cached_before);
            let holding = workers.iter().filter(|w| w.stats_for((1, 1)).entries > 0).count();
            let held: usize = workers.iter().map(|w| w.stats().charged).sum();
            eprintln!(
                "[L-1616] 10,000 tenants, 8 workers, realm 1 spread over {held_in} caches: {locks} ledger locks for the \
                 {cached} misses cached past its share, {held} bytes held in {holding} caches"
            );
            assert_eq!(holding, 2, "the fixture: realm 1's two sessions are not held in two caches ({held_in})");
            assert!(held <= share, "realm 1 holds {held} bytes past its share of {share} ({held_in})");
            assert_eq!(held, workers[0].charged_together(), "the budget's account is not what the caches hold");
            // Its sessions leave worker 0: the cache worker 0 used — cache 1,
            // where realm 1's two caches are 1 and 2, or worker 0's own — is
            // found left as worker 1's looks at the ledger come, and its room
            // taken.
            let left = if held_in == 2 { &workers[1] } else { &workers[0] };
            let rounds = (1..=256).find(|_| {
                for i in 0..16 {
                    workers[1].parse((1, 1), &text(i)).expect("parses");
                }
                left.stats_for((1, 1)).entries == 0
            });
            eprintln!("[L-1616] realm 1's sessions left worker 0: its cache held none of it after {rounds:?} rounds ({held_in})");
            assert!(rounds.is_some(), "the cache realm 1's sessions left kept its statements ({held_in})");
            let held: usize = workers.iter().map(|w| w.stats().charged).sum();
            assert!(held <= share, "realm 1 holds {held} bytes past its share of {share} ({held_in})");
            seen.push((held_in, locks, cached));
        }
        for (held_in, locks, cached) in seen {
            assert!(cached > 0, "the fixture: realm 1 cached none of the misses past its share ({held_in})");
            assert!(
                locks * 8 <= cached,
                "realm 1, past its share and spread over {held_in} caches, took the shared ledger's lock {locks} \
                 times for the {cached} misses it cached"
            );
        }
    }

    /// A realm caching its misses past its share without the account takes
    /// the room its share gains (L-1616). Held in one cache, it went on
    /// giving up its own statements for every miss it cached, at the share
    /// it had, after the tenants served fell and every share doubled: the
    /// ledger, which would have had room for them, was never asked again.
    /// 10,000 tenants served, then 5,000: a share of three short statements,
    /// then of six.
    #[test]
    fn a_realm_caching_past_its_share_without_the_account_takes_the_room_its_share_gains() {
        let budget = 128 << 20;
        let served = Arc::new(AtomicUsize::new(SERVED));
        let count = Arc::clone(&served);
        let workers = StatementCache::new(1_024, 8 << 20)
            .dividing_by(move || count.load(Ordering::Relaxed))
            .within(budget)
            .sharing(8);
        let text = |i: u32| format!("MATCH (n:User {{id: $id}}) WHERE n.k = {i} RETURN n");
        let rounds = |n: usize, ns: u32| {
            for _ in 0..n {
                for i in 0..16 {
                    for w in &workers[..2] {
                        w.parse((1, ns), &text(i)).expect("parses");
                    }
                }
            }
        };
        let held = || workers.iter().map(|w| w.stats().charged).sum::<usize>();
        rounds(8, 1);
        let before = held();
        let share = |served: usize| budget / (served + 1);
        assert!(before <= share(SERVED), "the fixture: realm 1 held {before} past its share");
        assert!(before > share(SERVED) / 2, "the fixture: realm 1 held only {before} of its share {}", share(SERVED));
        served.store(SERVED / 2, Ordering::Relaxed);
        rounds(8, 1);
        let after = held();
        eprintln!(
            "[L-1616] realm 1 past its share in one cache: {before} bytes held at a share of {}, {after} once the share \
             is {}",
            share(SERVED),
            share(SERVED / 2)
        );
        assert!(after <= share(SERVED / 2), "realm 1 holds {after} bytes past its share of {}", share(SERVED / 2));
        assert!(
            after > share(SERVED),
            "realm 1's share grew from {} to {}, and it held {after} bytes, no more than before",
            share(SERVED),
            share(SERVED / 2)
        );
        assert_eq!(after, workers[0].charged_together(), "the budget's account is not what the caches hold");
    }
}
