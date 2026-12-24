//! Throttling before and at authentication (security milestone §4.2, §5.2):
//! failed logins back off per source and per claimed principal, a single
//! source cannot hold every unauthenticated slot, and a token bucket for the
//! limits that follow.
//!
//! Everything here is PURE: time is an argument (`now_ms`), clamped against a
//! clock that runs backwards rather than trusted, so the simulation drives it
//! with a virtual clock and no test sleeps. Every map is bounded — a throttle
//! whose own bookkeeping grows without limit is a memory-exhaustion surface
//! aimed at the thing meant to stop one.

use std::collections::BTreeMap;

use engram_observe::sometimes;

/// A map capped at `cap` entries, evicting the least recently touched.
#[derive(Debug, Clone)]
pub struct Bounded<K: Ord + Clone, V> {
    cap: usize,
    tick: u64,
    entries: BTreeMap<K, (u64, V)>,
    by_age: BTreeMap<u64, K>,
}

impl<K: Ord + Clone, V> Bounded<K, V> {
    /// An empty map holding at most `cap` entries (at least one).
    pub fn new(cap: usize) -> Self {
        Bounded {
            cap: cap.max(1),
            tick: 0,
            entries: BTreeMap::new(),
            by_age: BTreeMap::new(),
        }
    }

    /// The entry for `k`, touched — created by `make` if absent, evicting the
    /// least recently touched entry when full.
    pub fn touch(&mut self, k: &K, make: impl FnOnce() -> V) -> &mut V {
        self.touch_evicting(k, make).0
    }

    /// [`touch`](Self::touch), and the entry it evicted to make room, if it
    /// evicted one.
    pub fn touch_evicting(&mut self, k: &K, make: impl FnOnce() -> V) -> (&mut V, Option<(K, V)>) {
        self.tick += 1;
        let tick = self.tick;
        let mut evicted = None;
        if let Some((age, _)) = self.entries.get(k) {
            self.by_age.remove(age);
        } else if self.entries.len() >= self.cap {
            if let Some((_, old)) = self.by_age.pop_first() {
                evicted = self.entries.remove(&old).map(|(_, v)| (old, v));
                sometimes!("authz.a throttle entry was evicted at its cap", true);
            }
        }
        self.by_age.insert(tick, k.clone());
        let slot = self.entries.entry(k.clone()).or_insert_with(|| (tick, make()));
        slot.0 = tick;
        (&mut slot.1, evicted)
    }

    /// Evict the least recently touched entry, if there is one.
    pub fn evict_oldest(&mut self) {
        if let Some((_, old)) = self.by_age.pop_first() {
            self.entries.remove(&old);
            sometimes!("authz.a throttle entry was evicted at its cap", true);
        }
    }

    /// [`touch`](Self::touch), except that an entry `keep` holds is never
    /// the one evicted: the least recently touched entry it does not hold
    /// goes instead, and when it holds every one the map grows past its cap.
    /// So the cap is exceeded by at most the number of entries `keep` holds,
    /// which the caller must itself bound.
    pub fn touch_unless(&mut self, k: &K, make: impl FnOnce() -> V, keep: impl Fn(&V) -> bool) -> &mut V {
        self.tick += 1;
        let tick = self.tick;
        // The common case — a principal already tracked — moves its age and
        // clones the key once, for the age index, never for the map.
        if self.entries.contains_key(k) {
            let slot = self.entries.get_mut(k).expect("present: checked above");
            self.by_age.remove(&slot.0);
            self.by_age.insert(tick, k.clone());
            slot.0 = tick;
            return &mut slot.1;
        }
        if self.entries.len() >= self.cap {
            let victim = self
                .by_age
                .iter()
                .find(|(_, key)| self.entries.get(*key).is_some_and(|(_, v)| !keep(v)))
                .map(|(age, key)| (*age, key.clone()));
            if let Some((age, old)) = victim {
                self.by_age.remove(&age);
                self.entries.remove(&old);
                sometimes!("authz.a throttle entry was evicted at its cap", true);
            }
        }
        self.by_age.insert(tick, k.clone());
        let slot = self.entries.entry(k.clone()).or_insert_with(|| (tick, make()));
        slot.0 = tick;
        &mut slot.1
    }

    /// [`touch_unless`](Self::touch_unless), the entry found by `q` — a
    /// borrowed form of its key — and keyed by `key()` only if it is made.
    /// The entry's key is handed back with it. An entry the map holds is
    /// touched with nothing copied: its age index keeps the key it had,
    /// moved to the new age, so a lookup by a key of strings makes none.
    pub fn touch_unless_by<Q: Ord + ?Sized>(
        &mut self,
        q: &Q,
        key: impl FnOnce() -> K,
        make: impl FnOnce() -> V,
        keep: impl Fn(&V) -> bool,
    ) -> (&K, &mut V)
    where
        K: std::borrow::Borrow<Q>,
    {
        use std::ops::Bound::Included;
        self.tick += 1;
        let tick = self.tick;
        if self.entries.contains_key(q) {
            let (k, slot) = self
                .entries
                .range_mut::<Q, _>((Included(q), Included(q)))
                .next()
                .expect("present: checked above");
            let aged = self.by_age.remove(&slot.0).unwrap_or_else(|| k.clone());
            self.by_age.insert(tick, aged);
            slot.0 = tick;
            return (k, &mut slot.1);
        }
        if self.entries.len() >= self.cap {
            let victim = self
                .by_age
                .iter()
                .find(|(_, key)| self.entries.get::<K>(*key).is_some_and(|(_, v)| !keep(v)))
                .map(|(age, _)| *age);
            if let Some(age) = victim {
                if let Some(old) = self.by_age.remove(&age) {
                    self.entries.remove::<K>(&old);
                }
                sometimes!("authz.a throttle entry was evicted at its cap", true);
            }
        }
        let k = key();
        self.by_age.insert(tick, k.clone());
        self.entries.insert(k, (tick, make()));
        let (k, slot) = self
            .entries
            .range_mut::<Q, _>((Included(q), Included(q)))
            .next()
            .expect("present: inserted just above");
        (k, &mut slot.1)
    }

    /// The entry found by `q`, a borrowed form of its key, mutably and
    /// untouched.
    pub fn get_mut_by<Q: Ord + ?Sized>(&mut self, q: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.entries.get_mut(q).map(|(_, v)| v)
    }

    /// The entry for `k`, untouched.
    pub fn get(&self, k: &K) -> Option<&V> {
        self.entries.get(k).map(|(_, v)| v)
    }

    /// The entry for `k`, mutably and untouched.
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.entries.get_mut(k).map(|(_, v)| v)
    }

    /// Remove `k`.
    pub fn remove(&mut self, k: &K) {
        self.take(k);
    }

    /// Remove `k`, and return what it held.
    pub fn take(&mut self, k: &K) -> Option<V> {
        let (age, v) = self.entries.remove(k)?;
        self.by_age.remove(&age);
        Some(v)
    }

    /// How many entries it holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// How failed logins back off.
#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    /// Failures tolerated before any delay — a typo is not an attack.
    pub free_failures: u32,
    /// The first delay; each further failure doubles it.
    pub base_ms: u64,
    /// The longest delay.
    pub max_ms: u64,
    /// Entries kept per key kind.
    pub capacity: usize,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        ThrottleConfig {
            free_failures: 3,
            base_ms: 250,
            max_ms: 5 * 60 * 1000,
            capacity: 65_536,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Backoff {
    failures: u32,
    blocked_until_ms: u64,
    /// When the latest failure was charged.
    last_ms: u64,
}

impl Backoff {
    /// One more failure: past the free ones, blocked for a delay that
    /// doubles with each.
    fn charge(&mut self, cfg: &ThrottleConfig, now: u64) {
        self.failures = self.failures.saturating_add(1);
        self.last_ms = now;
        if self.failures > cfg.free_failures {
            let doublings = (self.failures - cfg.free_failures - 1).min(32);
            let delay = cfg.base_ms.saturating_mul(1u64 << doublings).min(cfg.max_ms);
            self.blocked_until_ms = now.saturating_add(delay);
        }
    }

    /// Start afresh if nothing has been charged for the longest delay since
    /// the latest failure, or since the block it earned lapsed, whichever is
    /// later: a count that only grew blocked, at each next failure, for as
    /// long as the process ran.
    fn forgive_if_quiet(&mut self, cfg: &ThrottleConfig, now: u64) {
        if now >= self.blocked_until_ms.max(self.last_ms).saturating_add(cfg.max_ms) {
            *self = Backoff::default();
        }
    }
}

/// One claimed principal at one source.
#[derive(Debug, Clone, Copy, Default)]
struct Pair {
    /// Its own failures' backoff.
    backoff: Backoff,
    /// It logged on from this source, and has not failed from it since but
    /// in tokens that verified nothing: the source has shown it holds this
    /// principal's credential.
    known_good: bool,
    /// It has logged on from this source, failed there since or not: the
    /// source answers for it to its own failures there, and failures
    /// claiming it elsewhere do not hold it back here (remediation plan M7).
    /// Kept through a failure, so one typo of its owner's does not hand her
    /// to a stranger's guesses at its name, which only a success clears.
    logged_on: bool,
    /// Among the accounts its source is charged with having failed against.
    counted: bool,
}

/// Failed-login backoff (remediation plan G3/G4), keyed three ways:
///
/// - by CLAIMED PRINCIPAL, wherever it is claimed from, for a password's
///   name: password spraying, one account guessed at from many addresses;
/// - by SOURCE AND PRINCIPAL together, so a source's failures for one account
///   back that account off from it however often the account itself logs on
///   elsewhere and clears its own record;
/// - by SOURCE, counting the ACCOUNTS it has failed against rather than its
///   failures: credential stuffing, a few guesses at each of many accounts
///   from one address.
///
/// Everyone behind one address — a NAT, a load balancer, one host serving
/// several tenants' clients — shares a source. The source's backoff once
/// counted every failure from it, so four failed logins by one tenant's user
/// held back every other tenant's LOGON from that address. Now a source is
/// charged once per account — a typo corrected and later repeated is still
/// one — and its backoff holds back only the principals it has not shown it
/// holds: one never logged on from it, one that has failed from it since,
/// and a credential that claims none. A principal that logged on from a
/// source is held back there only by its own failures there and, once it has
/// failed there since, the source's backoff — never by failures claiming it
/// elsewhere, even after its owner mistypes there: one typo once held her to
/// a stranger's guesses at her name, which only a success, refused her
/// meanwhile, would clear. A source quiet
/// for the longest delay after its latest block lapsed is forgiven the
/// accounts it failed against: its count once only grew, and a busy shared
/// address stayed blocked for every account not known good there.
///
/// Only a password's name is held back everywhere, for spraying. A token's
/// claim ([`crate::issued_claim`]) is read before anything verifies the
/// token, so anyone can fail under it, in a token that does not verify; and
/// a token's signature cannot be guessed, so holding its subject back
/// everywhere protects nothing. A client certificate's claim
/// ([`crate::certificate_claim`]) is the identity its transport verified,
/// which nobody presenting another certificate, or guessing, can fail under.
/// Both back off at the sources they failed from and nowhere else: held back
/// everywhere, failures under their text would be a lockout of the subject
/// that anyone could aim from anywhere — at every address it had not logged
/// on from, its first logon from a new client was refused. Failures under a
/// claim from a source still back it off there, its owner with them, since
/// before the credential is read the two cannot be told apart — except a
/// token's that verified nothing, at a source where its claim is known good
/// ([`LoginThrottle::record_unverified_failure`]): a signature cannot be
/// guessed, so a forgery there is not its owner's failure, and charged to
/// her it let a neighbour at a shared address back her off there at will.
///
/// A source made by [`uncounted_source`] is never counted: a program's own
/// in-process connections, which are all the program, with no address
/// between them and the database. Counted, one caller's mistyped names held
/// back every other caller's first logon. Each principal's own backoff there
/// still holds, and a password's name everywhere.
///
/// A claimed principal is the client's text, up to a credential's size — a
/// password's name, a token's issuer and subject, or a certificate's
/// identity, as its authenticator reads them
/// ([`crate::Authenticator::claimed`]) — and is tracked by its SHA-256: an
/// entry costs the same whatever was claimed, so a full map of names chosen
/// to be long costs no more than a full map of short ones. A source is the
/// peer's address, which the server supplies, or an [`uncounted_source`],
/// and is keyed by its [`source_prefix`]: every address of an IPv6 /64 is
/// one source — to its backoff, its count of accounts and its record of who
/// logged on from it — so a peer that moves address between guesses is held
/// back as one that stays, and an account known good at its host's address
/// is known good at the next one its host takes.
///
/// Every map is bounded by the configured capacity, the least recently
/// touched entry evicted first — except what a success marked. The record
/// that a principal logged on from a source is kept apart from the pairs
/// failures make, in at most half the room the pairs have: failures under
/// fresh pairs from address after address, however many, once evicted it,
/// and held its owner at her own address to the backoff a stranger's guesses
/// at her name earned. Only a success marks a pair, and each principal keeps
/// the marks of its [`MARKED_PER_PRINCIPAL`] most recent sources, so neither
/// a flood of failures nor one account logging on from address after address
/// can push the others' out; past either bound the oldest mark goes back
/// among the pairs, to be evicted as they are.
#[derive(Debug, Clone)]
pub struct LoginThrottle {
    cfg: ThrottleConfig,
    sources: Bounded<String, Backoff>,
    principals: Bounded<NameKey, Backoff>,
    /// Principals at a source that no success has marked.
    pairs: Bounded<NameKey, Pair>,
    /// Principals at a source a success marked, each with its principal:
    /// touched only by a success, so failures never evict one.
    marked: Bounded<NameKey, (NameKey, Pair)>,
    /// Each principal's marked pairs, least recently marked first.
    marked_of: BTreeMap<NameKey, Vec<NameKey>>,
    latest_ms: u64,
}

/// The sources a principal's successes keep marked against a flood: its
/// most recent this many, as a local account remembers its own.
pub const MARKED_PER_PRINCIPAL: usize = 16;

/// What a claimed principal, alone or at a source, is tracked under.
type NameKey = [u8; 32];

/// What every [`uncounted_source`] begins with: no address and no label a
/// server makes a source of does.
const UNCOUNTED_SOURCE: &str = "\u{0}uncounted\u{0}";

/// A source, named `name`, that the throttle never counts the accounts of:
/// for connections with no address between them and the database — a
/// program's own, opened in-process — whose callers are all the program.
/// Its failures are charged to the principals they claimed and never to it,
/// and a principal claimed from it answers there to its own backoff alone
/// (and, for a password's name, to its backoff everywhere). The server makes
/// every source; no address and no label it makes one of spells this form.
pub fn uncounted_source(name: &str) -> String {
    format!("{UNCOUNTED_SOURCE}{name}")
}

/// The name `source` goes by on the audit record: an [`uncounted_source`]'s
/// own name — the marker that sets it apart from every address and label is
/// the throttle's, and its NUL bytes no record's reader should be handed —
/// and any other source as it is.
pub fn recorded_source(source: &str) -> &str {
    source.strip_prefix(UNCOUNTED_SOURCE).unwrap_or(source)
}

/// Whether `source` is counted: every source but an [`uncounted_source`].
fn counted(source: &str) -> bool {
    !source.starts_with(UNCOUNTED_SOURCE)
}

/// Whether `source` is one [`uncounted_source`] made: a program's own
/// in-process connections, which a server holds to no per-source share — of
/// the login throttle's counts, or of the room LOGONs wait in — since every
/// caller behind it is the program.
pub fn is_uncounted_source(source: &str) -> bool {
    !counted(source)
}

/// What every [`forwarded_source`] begins with: no address a socket's peer
/// could have does, nor an [`uncounted_source`].
const FORWARDED_SOURCE: &str = "forwarded:";

/// The source a client a program relays is counted under: `forwarded:` and
/// `label`, the name the program gave it. It is never a socket peer's
/// address, nor the program's own [`uncounted_source`], whatever the label
/// says. It keeps the label whole, for the records that name it, and
/// [`source_prefix`] keys a label that is an address by that address's
/// prefix wherever sources are counted.
pub fn forwarded_source(label: &str) -> String {
    format!("{FORWARDED_SOURCE}{label}")
}

/// The label of a relayed client's source ([`forwarded_source`]), or `None`
/// for any other source.
pub fn forwarded_label(source: &str) -> Option<&str> {
    source.strip_prefix(FORWARDED_SOURCE)
}

/// What of a peer's address names the peer, for counting what it does
/// before it logs on: an IPv4 address whole — an IPv4-mapped IPv6 address,
/// and one in the well-known translation prefix 64:ff9b::/96, as the IPv4
/// address it carries — and an IPv6 address by its /64. Every address of a
/// /64 is one source, whether the /64 is one host's or is shared by the hosts
/// of a LAN or a cloud subnet, as the clients behind one NAT share an IPv4
/// address: keyed whole, one IPv6 host would be 2^64 sources, each its own
/// first. A relayed client's source ([`forwarded_source`]) whose label is
/// an address is `forwarded:` and that address's prefix, so a program that
/// labels its clients by address has them counted as their sockets would be
/// — and still apart from every socket's peer. Anything else, such as
/// `unknown` or a label that is not an address, is itself.
///
/// The [`LoginThrottle`] and the [`SourceGate`] key every source on it, as
/// the audit trail's source groups and repeat counts do, so a peer that moves
/// between the addresses of its /64 is one source to all of them.
pub fn source_prefix(source: &str) -> std::borrow::Cow<'_, str> {
    // A relayed client's: `forwarded:` and its label's prefix. One level
    // only: a label that is itself `forwarded:…` is not an address.
    if let Some(label) = forwarded_label(source) {
        return match address_prefix(label) {
            std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Borrowed(source),
            std::borrow::Cow::Owned(prefix) => std::borrow::Cow::Owned(forwarded_source(&prefix)),
        };
    }
    address_prefix(source)
}

/// [`source_prefix`] of what may be an address: borrowed when it is itself.
fn address_prefix(source: &str) -> std::borrow::Cow<'_, str> {
    let ip = source.parse::<std::net::IpAddr>().map(|ip| match ip.to_canonical() {
        // A translator in front of an IPv6-only listener puts every IPv4
        // peer it carries in this one /64, so each is keyed by the IPv4
        // address in its last 32 bits. Replies to the prefix go to the
        // translator, so a peer can hold such an address only through it.
        std::net::IpAddr::V6(v6) if v6.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] => {
            let o = v6.octets();
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]))
        }
        ip => ip,
    });
    match ip {
        Ok(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            std::borrow::Cow::Owned(format!("{net}/64"))
        }
        Ok(std::net::IpAddr::V4(v4)) => {
            let whole = v4.to_string();
            if whole == source {
                std::borrow::Cow::Borrowed(source)
            } else {
                std::borrow::Cow::Owned(whole)
            }
        }
        Err(_) => std::borrow::Cow::Borrowed(source),
    }
}

/// Whether failures claiming `principal` back it off wherever it is claimed
/// from: a password's name, which spraying guesses at from many addresses.
/// Not a token's claim, which anyone can make in a token that does not
/// verify, nor a certificate's identity, which its transport verified.
fn principal_wide(principal: &str) -> bool {
    !crate::authn::is_issued_claim(principal) && !crate::authn::is_certificate_claim(principal)
}

/// The SHA-256 of `principal`, at `source` when one is given — each part
/// length-prefixed and the two kinds of key told apart, so no name and no
/// source-and-name share a key.
fn name_key(source: Option<&str>, principal: &str) -> NameKey {
    let mut d = ring::digest::Context::new(&ring::digest::SHA256);
    let mut part = |b: &[u8]| {
        d.update(&(b.len() as u64).to_be_bytes());
        d.update(b);
    };
    match source {
        Some(s) => {
            part(b"source and principal");
            part(s.as_bytes());
        }
        None => part(b"principal"),
    }
    part(principal.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.finish().as_ref());
    out
}

impl LoginThrottle {
    /// A throttle. A capacity below two is taken as two: the marks successes
    /// make are kept in half the pairs' room.
    pub fn new(cfg: ThrottleConfig) -> Self {
        let cfg = ThrottleConfig {
            capacity: cfg.capacity.max(2),
            ..cfg
        };
        LoginThrottle {
            cfg,
            sources: Bounded::new(cfg.capacity),
            principals: Bounded::new(cfg.capacity),
            pairs: Bounded::new(cfg.capacity),
            marked: Bounded::new(cfg.capacity / 2),
            marked_of: BTreeMap::new(),
            latest_ms: 0,
        }
    }

    /// The pair `key` names, marked or not, as it stands.
    fn pair(&self, key: &NameKey) -> Pair {
        self.marked
            .get(key)
            .map(|(_, p)| *p)
            .or_else(|| self.pairs.get(key).copied())
            .unwrap_or_default()
    }

    /// The pair `key` names, to charge: a marked one where it stands, never
    /// touched, so a failure moves no mark nearer eviction; any other
    /// touched among the pairs, which together with the marks stay within
    /// the capacity.
    fn pair_to_charge(&mut self, key: &NameKey) -> &mut Pair {
        if self.marked.get(key).is_some() {
            return &mut self.marked.get_mut(key).expect("present: checked above").1;
        }
        self.unmarked(key, Pair::default)
    }

    /// `key` among the pairs no success marked, made by `make` if absent:
    /// room is made first, so the pairs and the marks together never pass
    /// the capacity.
    fn unmarked(&mut self, key: &NameKey, make: impl FnOnce() -> Pair) -> &mut Pair {
        if self.pairs.get(key).is_none() && self.pairs.len() + self.marked.len() >= self.cfg.capacity {
            self.pairs.evict_oldest();
        }
        self.pairs.touch(key, make)
    }

    /// Mark `key`, `who` at a source, as logged on from there: its pair
    /// leaves the ones failures can evict, and `who`'s oldest mark past
    /// [`MARKED_PER_PRINCIPAL`], or the least recently made of all when the
    /// marks' room is full, goes back among them.
    fn mark(&mut self, key: NameKey, who: NameKey, pair: Pair) {
        self.pairs.remove(&key);
        let (slot, evicted) = self.marked.touch_evicting(&key, || (who, pair));
        *slot = (who, pair);
        let mine = self.marked_of.entry(who).or_default();
        mine.retain(|k| *k != key);
        mine.push(key);
        let over = (mine.len() > MARKED_PER_PRINCIPAL).then(|| mine.remove(0));
        if let Some((old, (old_who, old_pair))) = evicted {
            if let Some(theirs) = self.marked_of.get_mut(&old_who) {
                theirs.retain(|k| *k != old);
                if theirs.is_empty() {
                    self.marked_of.remove(&old_who);
                }
            }
            self.unmarked(&old, || old_pair);
        }
        if let Some(old) = over {
            if let Some((_, old_pair)) = self.marked.take(&old) {
                self.unmarked(&old, || old_pair);
            }
        }
        // A new mark takes room the pairs had.
        while self.pairs.len() + self.marked.len() > self.cfg.capacity && !self.pairs.is_empty() {
            self.pairs.evict_oldest();
        }
    }

    /// `now_ms`, never earlier than a time already seen: a clock that jumps
    /// back must not lift a block early.
    fn clock(&mut self, now_ms: u64) -> u64 {
        self.latest_ms = self.latest_ms.max(now_ms);
        self.latest_ms
    }

    /// May a login from `source`, claiming `principal`, be attempted now?
    /// `Err` carries how long to wait.
    ///
    /// A principal known good from `source` answers only to its own
    /// failures there: neither the source's backoff, which another tenant's
    /// failures at the address may have earned, nor the principal's, which
    /// failures claiming it from anywhere else may have. One that logged on
    /// from `source` and has failed there since answers to the source's
    /// backoff as well, and still not to the principal's.
    pub fn check(&mut self, source: &str, principal: Option<&str>, now_ms: u64) -> Result<(), u64> {
        let now = self.clock(now_ms);
        let source = &*source_prefix(source);
        let blocked = |b: Option<&Backoff>| b.map_or(0, |b| b.blocked_until_ms);
        let source_until = if counted(source) {
            blocked(self.sources.get(&source.to_string()))
        } else {
            0
        };
        let until = match principal {
            None => source_until,
            Some(p) => {
                let pair = self.pair(&name_key(Some(source), p));
                if pair.known_good {
                    pair.backoff.blocked_until_ms
                } else {
                    let everywhere = if principal_wide(p) && !pair.logged_on {
                        blocked(self.principals.get(&name_key(None, p)))
                    } else {
                        0
                    };
                    pair.backoff.blocked_until_ms.max(everywhere).max(source_until)
                }
            }
        };
        if until > now {
            sometimes!("authz.login throttled", true);
            Err(until - now)
        } else {
            Ok(())
        }
    }

    /// Charge a failure: to the principal — a password's name, never a
    /// token's claim or a certificate's identity — to the principal at the
    /// source, and — the first time this principal fails there, or every
    /// time for a credential that claims none — to the source, unless it is
    /// an [`uncounted_source`]. A failure that verified nothing a token
    /// claims is charged by [`LoginThrottle::record_unverified_failure`].
    pub fn record_failure(&mut self, source: &str, principal: Option<&str>, now_ms: u64) {
        self.charge(source, principal, true, now_ms);
    }

    /// [`LoginThrottle::record_failure`], for a failure decided before
    /// anything the credential claims was verified
    /// ([`crate::AuthError::verified_nothing`]): a token that could not be
    /// read, or whose signature did not verify. A token's claim is read
    /// before anything verifies it, so such a failure may be anyone's at the
    /// source, and a signature cannot be guessed: where the claim is known
    /// good it stays so, and its backoff there is not charged. Everything
    /// else is charged as a failure is — the claim where it is not known
    /// good, and the source once for it — so a flood of forgeries from one
    /// address still holds back there every claim it has not shown it holds.
    /// A password's name and a certificate's identity are verified whenever
    /// they fail, and are charged as any failure is.
    pub fn record_unverified_failure(&mut self, source: &str, principal: Option<&str>, now_ms: u64) {
        self.charge(source, principal, false, now_ms);
    }

    fn charge(&mut self, source: &str, principal: Option<&str>, verified: bool, now_ms: u64) {
        let now = self.clock(now_ms);
        let source = &*source_prefix(source);
        let cfg = self.cfg;
        let charge_source = match principal {
            None => true,
            Some(p) => {
                if principal_wide(p) {
                    self.principals.touch(&name_key(None, p), Backoff::default).charge(&cfg, now);
                }
                let pair = self.pair_to_charge(&name_key(Some(source), p));
                // A forgery under a claim known good here is not its owner's
                // failure (remediation plan M7): charged to her, a neighbour
                // at a shared address backed her off there at will.
                let forged = !verified && crate::authn::is_issued_claim(p) && pair.known_good;
                if !forged {
                    pair.backoff.charge(&cfg, now);
                    // Known good no longer: what failed from this source may
                    // be anyone behind it. It has still logged on from it, so
                    // `logged_on` stays.
                    pair.known_good = false;
                }
                !std::mem::replace(&mut pair.counted, true)
            }
        };
        if charge_source && counted(source) {
            let b = self.sources.touch(&source.to_string(), Backoff::default);
            b.forgive_if_quiet(&cfg, now);
            b.charge(&cfg, now);
        }
    }

    /// `principal` logged on from `source`. Its record clears — the
    /// principal's, when it is one held back everywhere, and the principal's
    /// at this source — and the source is known to hold its credential. The
    /// SOURCE's record is not cleared: one valid account must not be a way
    /// for a spraying source to reset its own backoff. Nor is it forgotten
    /// that the source was charged for this account: its next failure there
    /// is the same account failing again, not one more the source has failed
    /// against.
    ///
    /// The mark that it logged on from the source is kept against a flood
    /// of failures ([`LoginThrottle`]): among the [`MARKED_PER_PRINCIPAL`]
    /// most recent of this principal's, in the room the marks have.
    pub fn record_success(&mut self, source: &str, principal: &str) {
        let source = &*source_prefix(source);
        if principal_wide(principal) {
            self.principals.remove(&name_key(None, principal));
        }
        let key = name_key(Some(source), principal);
        let counted = self.pair(&key).counted;
        let marked = Pair {
            known_good: true,
            logged_on: true,
            counted,
            ..Pair::default()
        };
        self.mark(key, name_key(None, principal), marked);
    }

    /// `principal` logged on from `source` before this throttle was made — a
    /// server's earlier run, which kept the sources its local accounts logged
    /// on from (the owner's decision of 2026-10-17, item 64). Marked as a
    /// success marks it — known good, kept against a flood of failures — so
    /// held back there by its own failures there alone, as before the
    /// restart: never by failures claiming it elsewhere, nor by the source's
    /// backoff, which other accounts' failures from a shared address raise.
    /// Remembered as having logged on and no more, it answered to that
    /// backoff at its own address until it logged on there again, which the
    /// backoff, renewed by each neighbour's failure, refused it. Its first
    /// failure there makes it answer to the source's backoff, as it would
    /// have before the restart.
    pub fn remember_logged_on(&mut self, source: &str, principal: &str) {
        let source = &*source_prefix(source);
        let key = name_key(Some(source), principal);
        let remembered = Pair {
            known_good: true,
            logged_on: true,
            ..self.pair(&key)
        };
        self.mark(key, name_key(None, principal), remembered);
    }

    /// Entries held — sources, principals, and principals at a source,
    /// marked by a success or not — each bounded by the configured capacity.
    pub fn sizes(&self) -> [usize; 3] {
        [self.sources.len(), self.principals.len(), self.pairs.len() + self.marked.len()]
    }
}

/// Why an unauthenticated connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRefusal {
    /// This source holds its share already.
    PerSource,
    /// Every unauthenticated slot is taken.
    Total,
}

/// Unauthenticated connections: a total cap inside `max_connections`, and a
/// per-source share of it, so a flood of connections that never
/// authenticate — from one address or many — cannot take the slots
/// authenticated clients need. A source is keyed by its [`source_prefix`],
/// so a peer connecting from address after address of its IPv6 /64 holds
/// one source's share, not one for each.
#[derive(Debug, Clone)]
pub struct SourceGate {
    per_source: usize,
    total: usize,
    open: BTreeMap<String, usize>,
    open_total: usize,
}

impl SourceGate {
    /// A gate: at most `total` unauthenticated connections, at most
    /// `per_source` from one source.
    pub fn new(per_source: usize, total: usize) -> Self {
        SourceGate {
            per_source: per_source.max(1),
            total: total.max(1),
            open: BTreeMap::new(),
            open_total: 0,
        }
    }

    /// Admit one unauthenticated connection from `source`, or refuse it.
    pub fn try_admit(&mut self, source: &str) -> Result<(), GateRefusal> {
        let source = &*source_prefix(source);
        if self.open_total >= self.total {
            sometimes!("authz.pre-auth connection refused at the total cap", true);
            return Err(GateRefusal::Total);
        }
        let n = self.open.get(source).copied().unwrap_or(0);
        if n >= self.per_source {
            sometimes!("authz.pre-auth connection refused at a source's share", true);
            return Err(GateRefusal::PerSource);
        }
        self.open.insert(source.to_string(), n + 1);
        self.open_total += 1;
        Ok(())
    }

    /// The connection authenticated or closed: its slot is free.
    pub fn release(&mut self, source: &str) {
        let source = &*source_prefix(source);
        if let Some(n) = self.open.get_mut(source) {
            *n -= 1;
            self.open_total -= 1;
            if *n == 0 {
                self.open.remove(source);
            }
        }
    }

    /// Unauthenticated connections open now.
    pub fn open(&self) -> usize {
        self.open_total
    }
}

/// A token bucket: `capacity` tokens, refilled at `per_sec`, taken per
/// statement (never per row). Refuses rather than waits — the caller answers
/// with a transient error and a retry time, and no thread is parked.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    capacity: f64,
    per_ms: f64,
    tokens: f64,
    last_ms: u64,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(capacity: u64, per_sec: u64, now_ms: u64) -> Self {
        TokenBucket {
            capacity: capacity as f64,
            per_ms: per_sec as f64 / 1000.0,
            tokens: capacity as f64,
            last_ms: now_ms,
        }
    }

    /// Take `n` tokens at `now_ms`, or say how long until they are there. A
    /// clock that runs backwards refills nothing — it never mints tokens.
    pub fn try_take(&mut self, n: u64, now_ms: u64) -> Result<(), u64> {
        self.ready(n, now_ms)?;
        self.tokens -= n as f64;
        Ok(())
    }

    /// [`TokenBucket::try_take`]'s answer without taking anything: `Ok` when
    /// `n` tokens are there at `now_ms`. For a caller that must ask another
    /// bucket too before it takes from either.
    pub fn ready(&mut self, n: u64, now_ms: u64) -> Result<(), u64> {
        self.refill(now_ms);
        let n = n as f64;
        if self.tokens >= n {
            Ok(())
        } else if self.per_ms <= 0.0 || n > self.capacity {
            Err(u64::MAX)
        } else {
            Err(((n - self.tokens) / self.per_ms).ceil() as u64)
        }
    }

    /// Tokens available now (without refilling).
    pub fn available(&self) -> u64 {
        self.tokens.max(0.0) as u64
    }

    /// Whether it is in debt at `now_ms`, refilled to then but untouched.
    pub fn in_debt_at(&self, now_ms: u64) -> bool {
        let dt = now_ms.saturating_sub(self.last_ms) as f64;
        (self.tokens + dt * self.per_ms).min(self.capacity) < 0.0
    }

    fn refill(&mut self, now_ms: u64) {
        if now_ms > self.last_ms {
            let dt = (now_ms - self.last_ms) as f64;
            self.tokens = (self.tokens + dt * self.per_ms).min(self.capacity);
            self.last_ms = now_ms;
        }
    }

    /// Charge `n` tokens after the fact — work already done, such as the rows
    /// a statement returned — going into debt if they are not there. A bucket
    /// in debt refuses [`TokenBucket::try_take`] until it has refilled.
    pub fn debit(&mut self, n: u64, now_ms: u64) {
        self.refill(now_ms);
        self.tokens -= n as f64;
    }

    /// How long until a bucket in debt is out of it, at `now_ms`; `None` when
    /// it is not in debt.
    pub fn debt_ms(&mut self, now_ms: u64) -> Option<u64> {
        self.refill(now_ms);
        if self.tokens >= 0.0 {
            return None;
        }
        if self.per_ms <= 0.0 {
            return Some(u64::MAX);
        }
        Some((-self.tokens / self.per_ms).ceil() as u64)
    }
}
