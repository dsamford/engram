//! Pseudonymised subjects (security milestone §5.1): retention and erasure,
//! both at once.
//!
//! A subject identifier is personal data, and an audit trail must be
//! retained; an erasure request must also be honoured. The two are reconciled
//! by never writing the subject into the chain. A record carries a
//! [`Pseudonym`] — 16 RANDOM bytes — and the table here maps it back. Erasing
//! a subject deletes its entry: the records stay, the chain still verifies,
//! and nothing can recompute the pseudonym from the subject, because it was
//! never derived from the subject in the first place. Activity after the
//! erasure gets a fresh pseudonym, unlinked to the old one.
//!
//! The table finds a subject's current pseudonym by a lookup handle — an
//! HMAC of the subject under a per-realm key — so the table's own keys do not
//! name anyone either.
//!
//! **Parties** (remediation plan M31) — the address a peer connected from,
//! and the principal a refused login's credential claimed — are personal
//! data too, and are held the same way, apart from subjects: each kind under
//! a lookup handle of its own, which no subject's, and no other kind's, can
//! be. A subject is an identity the policy knows, so the subjects are as many
//! as it allows; a party is whatever a client sends, so the parties are
//! bounded, and held so that a flood of them lets go only what it is held
//! among:
//!
//! - each realm's apart from every other's, so what clients not yet logged
//!   on send — the system realm's — lets go no tenant's;
//! - the system realm's in [`PARTY_GROUPS`] groups by the source they came
//!   from (an IPv6 address by its /64), placed by a digest under the realm's
//!   key, so no client can choose the group its addresses fall in;
//! - in each group, the sources only a session's opening named apart from
//!   the parties a login named ([`Held`]): a peer can open connection after
//!   connection before it sends a byte, and a session's source never takes
//!   a login's place.
//!
//! Each is let go least recently named first, as one past its bound is
//! minted, and counted ([`Subjects::take_let_go`]) for the log to record: a
//! pseudonym let go no longer resolves, as an erased subject's does not, and
//! the chain says why. The parties are written apart from the subjects, and
//! each realm's apart from every other's ([`Subjects::encode_party_file`];
//! L-1737), so a flood of them adds nothing to what a subject's minting or
//! erasure writes, and one tenant's adds nothing to what another's writes:
//! written whole, every realm's together, a change to one tenant's parties
//! rewrote every tenant's, some 1.1 GB at 10,000 tenants at their bounds.
//!
//! **The keys and the subjects are written as they change** (L-1614), never
//! whole: on disk they are segments, each a run of frames
//! ([`Subjects::load_frame`]). What a pass mints is one frame more of the
//! newest segment ([`Subjects::unwritten_frame`]), and an erasure writes what
//! the segment that held what it erased still holds again, as one frame of a
//! segment of its own that names the segments it takes the place of
//! ([`Subjects::rewrites`], [`Subjects::merged_frame`]). Written whole on
//! every pass that minted or erased a subject, the table cost that pass as
//! much as every tenant's identities together — at the default limit, 10,000
//! tenants may hold 100 million of them — on the one thread every tenant's
//! records wait on. The table here keeps which segment holds each entry,
//! which of them are not written yet, and about how many bytes each segment
//! holds, so a segment that erasures left small is written together with
//! the others that are (L-1738): the segments a start reads stay about as
//! many as the table fills, however much was erased. Which segments are the
//! table's, and at which generation an erasure last wrote each realm's
//! parties, is a record of its own ([`TableIndex`]; L-1741), which the
//! server seals and writes beside them.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use engram_crypto::KeyRng;
use engram_key::Realm;
use ring::{digest, hmac};

use crate::record::{Pseudonym, kept};

/// The issuer a peer's source is held under, beside its address: what
/// [`Subjects::resolve`] answers for a source's pseudonym
/// ([`Subjects::source_pseudonym`]).
pub const SOURCE_ISSUER: &str = "source";

/// The groups the system realm's parties are held in, by the source they
/// came from.
pub const PARTY_GROUPS: u16 = 64;

/// The parties a login named that each group of the system realm holds.
pub const GROUP_LOGIN_PARTIES: usize = 192;

/// The sources only a session's opening named that each group of the system
/// realm holds, and any other realm.
pub const GROUP_SESSION_SOURCES: usize = 64;

/// The parties a login named that a realm other than the system realm holds:
/// a tenant's, the sources of its own sessions whose credentials failed them.
pub const REALM_LOGIN_PARTIES: usize = 1_024;

/// The most parties the system realm holds — the sources and claimed
/// principals of what came before a login. Past a group's bound for its
/// kind, the least recently named of that kind there is let go as a new one
/// is minted: its pseudonym no longer resolves, and its records stay as they
/// were. So a flood of addresses or of claims, which a client chooses, grows
/// neither the table nor the file it is sealed to past this.
pub const PARTIES_HELD: usize = PARTY_GROUPS as usize * (GROUP_LOGIN_PARTIES + GROUP_SESSION_SOURCES);

/// The realm a record from before a login is filed under, whose parties are
/// held in groups.
const SYSTEM_REALM: Realm = Realm(0);

/// The identities a tenant's realm holds in the subject table, unless
/// `[audit] subjects_per_tenant` says otherwise (L-962).
pub const DEFAULT_SUBJECTS_PER_TENANT: usize = 10_000;

/// The shards a [`SubjectRoll`] keeps its realms in, so logins to different
/// tenants seldom wait on one lock.
const ROLL_SHARDS: usize = 16;

/// The identities the subject table holds in each tenant's realm, counted
/// where the server's gates can read them (L-962): every subject the table
/// mints is one entry it keeps for good, in memory and on disk, and a tenant
/// whose identity provider mints fresh subjects — each login a new one —
/// grew it without bound. So each tenant's
/// realm holds at most a limit of them, and past it a login or a grant that
/// would name a new identity there is refused by name before anything is
/// recorded ([`SubjectRoll::admit`]): the growth is the tenant's own, and no
/// other tenant's identities are held back by it. Nothing is refused at the
/// table itself — every record keeps its name, so an identity the gates did
/// not see (a principal of two tenants acting in its second, say) is minted
/// all the same, and counted.
///
/// The roll holds a digest of each identity, never its name, beside the
/// table that holds the name; it is rebuilt from the table when the trail
/// opens. An identity a gate admitted whose record was never written stays
/// counted until then. The system realm, the server's own, is held to no
/// limit: its identities are its administrators and tenants' principals
/// acting outside their own realms, whose logins their tenants' limits hold.
///
/// Such a principal is counted against its tenant from its login, and its
/// entry is of the system realm, which says nothing of a tenant. So the
/// server tells the roll, as it pseudonymises the principal there, which of
/// its realms hold it ([`SubjectRoll::acting_outside`]), and the table keeps
/// those tenants beside its entry there, and tells them again when it opens
/// (L-1615): rebuilt from entries alone, a tenant whose identity provider
/// minted a fresh administrator for every session held none of them after a
/// restart, and grew the system realm by as many as its limit again.
pub struct SubjectRoll {
    per_tenant: usize,
    realms: Vec<Mutex<BTreeMap<Realm, BTreeSet<[u8; 32]>>>>,
    /// The tenants each identity acting outside its realms is counted
    /// against, as the server said, until the table takes them for its
    /// entry in the system realm: by digest, in shards by its first byte.
    outside: Vec<Mutex<BTreeMap<[u8; 32], BTreeSet<Realm>>>>,
}

/// A login or grant that would name a new identity in a tenant's realm
/// whose subject table is at its limit (L-962), refused by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectsAtLimit {
    /// The tenant's realm.
    pub realm: Realm,
    /// Its limit (`[audit] subjects_per_tenant`).
    pub limit: usize,
}

impl std::fmt::Display for SubjectsAtLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "realm {}'s audit subject table holds {} identities, its limit: no new identity is taken there until \
             one is erased, or the limit (subjects_per_tenant under [audit]) is raised",
            self.realm.0, self.limit
        )
    }
}

impl SubjectRoll {
    /// A roll holding each tenant's realm to `per_tenant` identities, at
    /// least one.
    pub fn new(per_tenant: usize) -> Arc<SubjectRoll> {
        Arc::new(SubjectRoll {
            per_tenant: per_tenant.max(1),
            realms: (0..ROLL_SHARDS).map(|_| Mutex::new(BTreeMap::new())).collect(),
            outside: (0..ROLL_SHARDS).map(|_| Mutex::new(BTreeMap::new())).collect(),
        })
    }

    /// The limit each tenant's realm is held to.
    pub fn per_tenant(&self) -> usize {
        self.per_tenant
    }

    fn shard(&self, realm: Realm) -> std::sync::MutexGuard<'_, BTreeMap<Realm, BTreeSet<[u8; 32]>>> {
        self.realms[realm.0 as usize % ROLL_SHARDS]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `realm` may name `(issuer, subject)`: one it holds, or a new
    /// one while it holds fewer than its limit — held from now on, so two
    /// logins at once cannot both take its last room.
    pub fn admit(&self, realm: Realm, issuer: &str, subject: &str) -> Result<(), SubjectsAtLimit> {
        if realm == SYSTEM_REALM {
            return Ok(());
        }
        let id = identity(issuer, subject);
        let mut shard = self.shard(realm);
        let held = shard.entry(realm).or_default();
        if held.contains(&id) {
            return Ok(());
        }
        if held.len() >= self.per_tenant {
            return Err(SubjectsAtLimit {
                realm,
                limit: self.per_tenant,
            });
        }
        held.insert(id);
        Ok(())
    }

    /// The identities `realm` holds.
    pub fn held(&self, realm: Realm) -> usize {
        self.shard(realm).get(&realm).map_or(0, BTreeSet::len)
    }

    /// The table minted `(issuer, subject)` in `realm`: held from now on,
    /// past the limit too.
    fn minted(&self, realm: Realm, issuer: &str, subject: &str) {
        if realm != SYSTEM_REALM {
            self.shard(realm).entry(realm).or_default().insert(identity(issuer, subject));
        }
    }

    /// The table erased `(issuer, subject)` in `realm`: its room is free.
    fn erased(&self, realm: Realm, issuer: &str, subject: &str) {
        let mut shard = self.shard(realm);
        if let Some(held) = shard.get_mut(&realm) {
            held.remove(&identity(issuer, subject));
            if held.is_empty() {
                shard.remove(&realm);
            }
        }
    }

    fn outside_shard(&self, id: &[u8; 32]) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 32], BTreeSet<Realm>>> {
        self.outside[usize::from(id[0]) % ROLL_SHARDS]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `(issuer, subject)`, an identity of `realms`, acts outside them, and
    /// is pseudonymised in the system realm (L-1615): the realms of them
    /// that hold it are noted, for the table to keep beside its entry there
    /// as the tenants it is counted against, and to tell the roll of again
    /// when it opens. A realm that does not hold it is passed over: no gate
    /// counted it there.
    pub fn acting_outside(&self, realms: impl IntoIterator<Item = Realm>, issuer: &str, subject: &str) {
        let id = identity(issuer, subject);
        let holding: BTreeSet<Realm> = realms
            .into_iter()
            .filter(|r| *r != SYSTEM_REALM && self.shard(*r).get(r).is_some_and(|held| held.contains(&id)))
            .collect();
        if !holding.is_empty() {
            self.outside_shard(&id).entry(id).or_default().extend(holding);
        }
    }

    /// The tenants noted for `(issuer, subject)` since the table last took
    /// them ([`SubjectRoll::acting_outside`]), taken.
    fn take_outside(&self, issuer: &str, subject: &str) -> BTreeSet<Realm> {
        let id = identity(issuer, subject);
        self.outside_shard(&id).remove(&id).unwrap_or_default()
    }
}

/// What a [`SubjectRoll`] holds of an identity: a digest of its issuer and
/// subject, never the names.
fn identity(issuer: &str, subject: &str) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&(issuer.len() as u64).to_be_bytes());
    ctx.update(issuer.as_bytes());
    ctx.update(subject.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// What leads a source's lookup handle, a claimed principal's, and the digest
/// a party's group is chosen by: bytes no text holds, so none is ever a
/// subject's handle, nor another's.
const SOURCE_HANDLE: u8 = 0xFF;
const CLAIMED_HANDLE: u8 = 0xFE;
const GROUP_HANDLE: u8 = 0xFD;

/// One subject's entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    pseudonym: Pseudonym,
    issuer: String,
    subject: String,
    /// The segment on disk that holds it (L-1614), or [`UNWRITTEN`]. A
    /// party's is always that: the parties are written apart, whole.
    segment: u32,
}

/// The segment of an entry, or a key, that no segment on disk holds yet.
const UNWRITTEN: u32 = 0;

/// A frame's first byte: how its items are written.
const FRAME_VERSION: u8 = 1;
/// An item of a frame: a realm's key.
const ITEM_KEY: u8 = 0;
/// An item of a frame: a subject's entry, with the tenants it is counted
/// against when it is of the system realm (L-1615).
const ITEM_SUBJECT: u8 = 1;
/// An item of a frame, only ever its first, and only of the first frame of
/// a segment: the segments it takes the place of (L-1738), whose keys and
/// subjects it holds as they are now, so whatever of them a start finds is
/// read as gone.
const ITEM_REPLACES: u8 = 2;

/// What a key's item in a frame takes: its tag, its realm and the key.
const KEY_ITEM_BYTES: usize = 1 + 4 + 32;

/// What of the table's keys and subjects the segments on disk hold, and
/// which hold what (L-1614): see the module docs.
#[derive(Default)]
struct Store {
    /// The realms whose key no segment holds yet.
    keys: BTreeSet<Realm>,
    /// The subjects no segment holds yet.
    subjects: BTreeSet<(Realm, [u8; 32])>,
    /// What each segment holds.
    segments: BTreeMap<u32, Segment>,
    /// The segments whose file holds what the table no longer holds as it
    /// does — an entry erased since, or one whose tenants have changed — to
    /// be written again whole.
    stale: BTreeSet<u32>,
    /// The entries erased from a segment whose file still holds them, by
    /// handle, with that segment (L-1821): until it is written again, an
    /// entry minted again under the same handle is not appended beside it
    /// ([`Subjects::unwritten_frame_held`]), or the segments would hold one
    /// identity twice, which a start refuses as bytes no build writes.
    erased: BTreeMap<(Realm, [u8; 32]), u32>,
}

/// What one segment on disk holds.
#[derive(Default)]
struct Segment {
    keys: Vec<Realm>,
    /// Its subjects, by pseudonym.
    subjects: Vec<Pseudonym>,
    /// About how many bytes of items it holds: what written again it takes
    /// (L-1738). Counted as each item goes in and comes out, an entry's
    /// tenants as they were then.
    bytes: usize,
}

impl Store {
    /// `key`'s entry, `e`, taking `size` bytes of its segment, is gone from
    /// the table: from what is to be written, or from its segment, which is
    /// then written again.
    fn forget(&mut self, key: (Realm, [u8; 32]), e: &Entry, size: usize) {
        if e.segment == UNWRITTEN {
            self.subjects.remove(&key);
            return;
        }
        if let Some(s) = self.segments.get_mut(&e.segment) {
            if let Some(i) = s.subjects.iter().position(|p| *p == e.pseudonym) {
                s.subjects.swap_remove(i);
            }
            s.bytes = s.bytes.saturating_sub(size);
        }
        self.stale.insert(e.segment);
        self.erased.insert(key, e.segment);
    }

    /// Whether the subject under `key` may be appended to the segments
    /// while erasures are held from them: none erased under its handle is
    /// still in a segment's file.
    fn appendable(&self, key: &(Realm, [u8; 32]), held: bool) -> bool {
        !held || !self.erased.contains_key(key)
    }
}

/// What named a party, which decides what it is held among.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Held {
    /// A source only a session's opening has named — a connection, which a
    /// peer can open from address after address before it sends a byte.
    BySession,
    /// A source or a claimed principal a failed or throttled login named, or
    /// a session whose credential failed it later. A source a session's
    /// opening named is held so, under the same pseudonym, once a login
    /// names it.
    ByLogin,
}

/// Parties a realm let go for room since they were last taken
/// ([`Subjects::take_let_go`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LetGo {
    /// Sources only sessions' openings named.
    pub sessions: u64,
    /// Parties logins named.
    pub logins: u64,
}

impl LetGo {
    /// Whether it counts none.
    pub fn is_empty(&self) -> bool {
        self.sessions == 0 && self.logins == 0
    }
}

/// Where a party is held: its realm, its group there, and what named it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Pool {
    realm: Realm,
    group: u16,
    held: Held,
}

impl Pool {
    /// How many parties it holds at most.
    fn bound(&self) -> usize {
        match (self.realm == SYSTEM_REALM, self.held) {
            (_, Held::BySession) => GROUP_SESSION_SOURCES,
            (true, Held::ByLogin) => GROUP_LOGIN_PARTIES,
            (false, Held::ByLogin) => REALM_LOGIN_PARTIES,
        }
    }
}

/// How many groups `realm`'s parties are held in.
fn groups(realm: Realm) -> u16 {
    if realm == SYSTEM_REALM { PARTY_GROUPS } else { 1 }
}

/// What of a source places its party: an IPv6 address by its /64, the
/// block one host is given, so the addresses of one host are one group; any
/// other source whole.
fn prefix(source: &str) -> Cow<'_, str> {
    match source.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            Cow::Owned(format!("{}/64", std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)))
        }
        _ => Cow::Borrowed(source),
    }
}

/// A party's entry, where it is held, and when it was last named.
struct HeldParty {
    entry: Entry,
    pool: Pool,
    named: u64,
}

/// The parties' entries, by handle and pseudonym, and in each pool by when
/// each was last named, least recently first.
#[derive(Default)]
struct Parties {
    by_handle: BTreeMap<(Realm, [u8; 32]), HeldParty>,
    by_pseudonym: BTreeMap<Pseudonym, (Realm, [u8; 32])>,
    by_naming: BTreeMap<(Pool, u64), (Realm, [u8; 32])>,
    held: BTreeMap<Pool, usize>,
    /// The next naming's place.
    next: u64,
    /// The realms whose parties' file on disk does not hold them as they
    /// are now (L-1737), each by when it first changed since it was written,
    /// and in that order.
    changed: BTreeMap<Realm, u64>,
    by_change: BTreeSet<(u64, Realm)>,
    /// The next change's place.
    next_change: u64,
    /// The realms among those whose parties an erasure changed: owed at
    /// once.
    erased: BTreeSet<Realm>,
}

impl Parties {
    fn insert(&mut self, key: (Realm, [u8; 32]), entry: Entry, pool: Pool) {
        let named = self.next;
        self.next += 1;
        self.by_pseudonym.insert(entry.pseudonym, key);
        self.by_naming.insert((pool, named), key);
        *self.held.entry(pool).or_default() += 1;
        self.by_handle.insert(key, HeldParty { entry, pool, named });
    }

    fn remove(&mut self, key: &(Realm, [u8; 32])) -> Option<HeldParty> {
        let p = self.by_handle.remove(key)?;
        self.by_naming.remove(&(p.pool, p.named));
        self.by_pseudonym.remove(&p.entry.pseudonym);
        if let Some(n) = self.held.get_mut(&p.pool) {
            *n -= 1;
            if *n == 0 {
                self.held.remove(&p.pool);
            }
        }
        Some(p)
    }

    /// The party under `key`, named again: the most recently named of
    /// `pool`, which it is moved to if it was held elsewhere.
    fn named_again(&mut self, key: (Realm, [u8; 32]), pool: Pool) {
        if let Some(p) = self.remove(&key) {
            self.insert(key, p.entry, pool);
        }
    }

    /// The least recently named party of `pool`.
    fn stalest(&self, pool: Pool) -> Option<(Realm, [u8; 32])> {
        self.by_naming.range((pool, 0)..=(pool, u64::MAX)).next().map(|(_, k)| *k)
    }

    fn held(&self, pool: Pool) -> usize {
        self.held.get(&pool).copied().unwrap_or(0)
    }

    /// `realm`'s parties changed — by an erasure when `erased` says — and
    /// its file is to be written again.
    fn changed(&mut self, realm: Realm, erased: bool) {
        if !self.changed.contains_key(&realm) {
            let at = self.next_change;
            self.next_change += 1;
            self.changed.insert(realm, at);
            self.by_change.insert((at, realm));
        }
        if erased {
            self.erased.insert(realm);
        }
    }

    /// `realm`'s parties, with the group each is held in and what named it,
    /// the least recently named first: what its file holds.
    fn of_realm(&self, realm: Realm) -> Vec<(&(Realm, [u8; 32]), &HeldParty)> {
        let first = Pool {
            realm,
            group: 0,
            held: Held::BySession,
        };
        let last = Pool {
            realm,
            group: u16::MAX,
            held: Held::ByLogin,
        };
        let mut held: Vec<_> = self
            .by_naming
            .range((first, 0)..=(last, u64::MAX))
            .filter_map(|(_, key)| self.by_handle.get_key_value(key))
            .collect();
        held.sort_by_key(|(_, p)| p.named);
        held
    }
}

/// The pseudonym table. See the module docs.
#[derive(Default)]
pub struct Subjects {
    keys: BTreeMap<Realm, [u8; 32]>,
    /// Each realm's key, ready to sign with: every record that names a party
    /// takes a handle or two, and the key's setup is half a handle's cost.
    macs: BTreeMap<Realm, hmac::Key>,
    by_handle: BTreeMap<(Realm, [u8; 32]), Entry>,
    by_pseudonym: BTreeMap<Pseudonym, (Realm, [u8; 32])>,
    parties: Parties,
    /// Parties let go for room, by realm, not yet taken.
    let_go: BTreeMap<Realm, LetGo>,
    /// Keys and subjects minted or erased since the table was made: a number
    /// that moves whenever [`Subjects::encode`]'s bytes may have.
    changes: u64,
    /// Parties minted, let go, moved or erased since the table was made: a
    /// number that moves whenever [`Subjects::encode_parties`]'s may have.
    party_changes: u64,
    /// Parties erased since the table was made.
    party_erasures: u64,
    /// The identities each tenant's realm holds, as the server's gates read
    /// them (L-962): told of every subject minted and erased.
    roll: Option<Arc<SubjectRoll>>,
    /// Which segments on disk hold the keys and the subjects (L-1614).
    store: Store,
    /// The tenants each subject of the system realm is counted against
    /// (L-1615), by its handle there: kept with its entry, and told to the
    /// roll again when the table opens.
    charged: BTreeMap<[u8; 32], BTreeSet<Realm>>,
}

impl std::fmt::Debug for Subjects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Subjects({} entries, {} parties)", self.by_handle.len(), self.parties.by_handle.len())
    }
}

/// Why the table refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectsError {
    /// The key generator was unavailable.
    Rng,
    /// Table bytes this build did not write.
    Malformed,
}

impl Subjects {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tell `roll` of every subject the table holds, and of each one it
    /// mints or erases from now on (L-962).
    pub fn with_roll(mut self, roll: Arc<SubjectRoll>) -> Self {
        for ((realm, h), e) in &self.by_handle {
            roll.minted(*realm, &e.issuer, &e.subject);
            // A subject of the system realm, in each tenant it is counted
            // against (L-1615).
            for tenant in self.charged.get(h).into_iter().flatten() {
                roll.minted(*tenant, &e.issuer, &e.subject);
            }
        }
        self.roll = Some(roll);
        self
    }

    fn handle(&mut self, realm: Realm, issuer: &str, subject: &str, rng: &dyn KeyRng) -> Result<[u8; 32], SubjectsError> {
        self.handle_of(realm, &[issuer.as_bytes(), &[0], subject.as_bytes()].concat(), rng)
    }

    /// The lookup handle of a claimed principal's `(issuer, subject)`.
    fn claimed_handle(&mut self, realm: Realm, issuer: &str, subject: &str, rng: &dyn KeyRng) -> Result<[u8; 32], SubjectsError> {
        self.handle_of(realm, &[&[CLAIMED_HANDLE], issuer.as_bytes(), &[0], subject.as_bytes()].concat(), rng)
    }

    /// The lookup handle of `named` in `realm`.
    fn handle_of(&mut self, realm: Realm, named: &[u8], rng: &dyn KeyRng) -> Result<[u8; 32], SubjectsError> {
        if !self.macs.contains_key(&realm) {
            let key = match self.keys.get(&realm) {
                Some(k) => *k,
                None => {
                    let mut k = [0u8; 32];
                    rng.fill(&mut k).map_err(|_| SubjectsError::Rng)?;
                    self.keys.insert(realm, k);
                    self.store.keys.insert(realm);
                    self.changes += 1;
                    k
                }
            };
            self.macs.insert(realm, hmac::Key::new(hmac::HMAC_SHA256, &key));
        }
        let tag = hmac::sign(&self.macs[&realm], named);
        let mut h = [0u8; 32];
        h.copy_from_slice(tag.as_ref());
        Ok(h)
    }

    /// The group of `realm` a party that came from `source` is held in.
    fn group(&mut self, realm: Realm, source: &str, rng: &dyn KeyRng) -> Result<u16, SubjectsError> {
        let n = groups(realm);
        if n == 1 {
            return Ok(0);
        }
        let d = self.handle_of(realm, &[&[GROUP_HANDLE], prefix(source).as_bytes()].concat(), rng)?;
        Ok(u16::from_be_bytes([d[0], d[1]]) % n)
    }

    /// The subject's current pseudonym in `realm`, minted if it has none.
    pub fn pseudonym(
        &mut self,
        realm: Realm,
        issuer: &str,
        subject: &str,
        rng: &dyn KeyRng,
    ) -> Result<Pseudonym, SubjectsError> {
        let h = self.handle(realm, issuer, subject, rng)?;
        if let Some(e) = self.by_handle.get(&(realm, h)) {
            let p = e.pseudonym;
            self.charge(realm, h, issuer, subject);
            return Ok(p);
        }
        let p = fresh(rng)?;
        self.by_handle.insert(
            (realm, h),
            Entry {
                pseudonym: p,
                issuer: issuer.into(),
                subject: subject.into(),
                segment: UNWRITTEN,
            },
        );
        self.by_pseudonym.insert(p, (realm, h));
        self.store.subjects.insert((realm, h));
        self.changes += 1;
        if let Some(roll) = &self.roll {
            roll.minted(realm, issuer, subject);
        }
        self.charge(realm, h, issuer, subject);
        Ok(p)
    }

    /// The tenants the server noted for `(issuer, subject)`, acting outside
    /// its realms ([`SubjectRoll::acting_outside`]), kept beside its entry
    /// under handle `h` when `realm` is the system realm (L-1615): what a
    /// start counts it against again. An entry on disk whose tenants change
    /// has its segment written again.
    fn charge(&mut self, realm: Realm, h: [u8; 32], issuer: &str, subject: &str) {
        if realm != SYSTEM_REALM {
            return;
        }
        let Some(roll) = &self.roll else {
            return;
        };
        let noted = roll.take_outside(issuer, subject);
        if noted.is_empty() {
            return;
        }
        let tenants = self.charged.entry(h).or_default();
        let before = tenants.len();
        tenants.extend(noted);
        if tenants.len() == before {
            return;
        }
        self.changes += 1;
        if let Some(e) = self.by_handle.get(&(realm, h)).filter(|e| e.segment != UNWRITTEN) {
            self.store.stale.insert(e.segment);
        }
    }

    /// Whether the system realm's entry of `(issuer, subject)` is counted
    /// against `tenant` (L-1615). Asked without minting.
    fn charged_to(&self, tenant: Realm, issuer: &str, subject: &str) -> bool {
        self.looked_up(SYSTEM_REALM, &[issuer.as_bytes(), &[0], subject.as_bytes()].concat())
            .filter(|key| self.by_handle.contains_key(key))
            .is_some_and(|(_, h)| self.charged.get(&h).is_some_and(|t| t.contains(&tenant)))
    }

    /// The entry of `(issuer, subject)` under handle `h` in `realm` was
    /// erased: the roll is told its room is free — in its realm, and for one
    /// of the system realm in each tenant it was counted against — wherever
    /// no other entry the table holds counts it still (L-1615).
    fn released(&mut self, realm: Realm, h: [u8; 32], issuer: &str, subject: &str) {
        let tenants: Vec<Realm> = if realm == SYSTEM_REALM {
            let charged = self.charged.remove(&h).unwrap_or_default();
            charged.into_iter().filter(|t| !self.acts_under(*t, issuer, subject)).collect()
        } else if self.charged_to(realm, issuer, subject) {
            Vec::new()
        } else {
            vec![realm]
        };
        if let Some(roll) = &self.roll {
            for t in tenants {
                roll.erased(t, issuer, subject);
            }
        }
    }

    /// The current pseudonym in `realm` of the source a peer connected from
    /// — its `address` — minted if it has none (remediation plan M31), and
    /// resolved as `(`[`SOURCE_ISSUER`]`, address)`; held as what named it
    /// says. A party: see the module docs.
    pub fn source_pseudonym(
        &mut self,
        realm: Realm,
        address: &str,
        held: Held,
        rng: &dyn KeyRng,
    ) -> Result<Pseudonym, SubjectsError> {
        let h = self.handle_of(realm, &[&[SOURCE_HANDLE], address.as_bytes()].concat(), rng)?;
        self.party(realm, held, h, (SOURCE_ISSUER, address), address, rng)
    }

    /// The current pseudonym in `realm` of a principal a login's credential
    /// claimed, by its `issuer` and `subject`, minted if it has none
    /// (remediation plan M31), and held beside the parties of the source it
    /// was claimed `from`. A party, never the subject's own pseudonym: anyone
    /// can claim any principal, so a claim mints nothing among the subjects.
    pub fn claimed_pseudonym(
        &mut self,
        realm: Realm,
        issuer: &str,
        subject: &str,
        from: &str,
        rng: &dyn KeyRng,
    ) -> Result<Pseudonym, SubjectsError> {
        let h = self.claimed_handle(realm, issuer, subject, rng)?;
        self.party(realm, Held::ByLogin, h, (issuer, subject), from, rng)
    }

    /// The party held under handle `h` in `realm`, named again, or one
    /// minted for `(issuer, subject)` and held as `held` says, in the group
    /// of the source it was `placed` by — the least recently named of its
    /// kind there let go first, if they are at their bound. A party only a
    /// session's opening named is held as a login's once a login names it.
    fn party(
        &mut self,
        realm: Realm,
        held: Held,
        h: [u8; 32],
        (issuer, subject): (&str, &str),
        placed: &str,
        rng: &dyn KeyRng,
    ) -> Result<Pseudonym, SubjectsError> {
        let key = (realm, h);
        if let Some(p) = self.parties.by_handle.get(&key) {
            let (pseudonym, was) = (p.entry.pseudonym, p.pool);
            // Named again, it is the last of its pool to be let go — a
            // place the next write keeps, but not one that asks for a write
            // of its own: a source that is named over and over would have
            // the table written for nothing new.
            let to = if was.held == Held::BySession && held == Held::ByLogin {
                let to = Pool { held: Held::ByLogin, ..was };
                self.room_in(to);
                self.party_changes += 1;
                self.parties.changed(realm, false);
                to
            } else {
                was
            };
            self.parties.named_again(key, to);
            return Ok(pseudonym);
        }
        // Placed only as it is minted: a party named again keeps its group.
        let pool = Pool {
            realm,
            group: self.group(realm, placed, rng)?,
            held,
        };
        let p = fresh(rng)?;
        self.room_in(pool);
        self.parties.insert(
            key,
            Entry {
                pseudonym: p,
                issuer: issuer.into(),
                subject: subject.into(),
                segment: UNWRITTEN,
            },
            pool,
        );
        self.party_changes += 1;
        self.parties.changed(realm, false);
        Ok(p)
    }

    /// Room for one more in `pool`: the least recently named there let go,
    /// and counted, while it is at its bound.
    fn room_in(&mut self, pool: Pool) {
        while self.parties.held(pool) >= pool.bound() {
            let Some(stalest) = self.parties.stalest(pool) else {
                break;
            };
            self.parties.remove(&stalest);
            let counted = self.let_go.entry(pool.realm).or_default();
            match pool.held {
                Held::BySession => counted.sessions += 1,
                Held::ByLogin => counted.logins += 1,
            }
            self.party_changes += 1;
            self.parties.changed(pool.realm, false);
        }
    }

    /// The parties each realm let go for room and no record has yet taken,
    /// for the log to record. A realm that let none go is not among them.
    pub fn take_let_go(&mut self) -> Vec<(Realm, LetGo)> {
        std::mem::take(&mut self.let_go).into_iter().collect()
    }

    /// Whether parties let go for room wait for a record to take them
    /// ([`Subjects::take_let_go`]).
    pub(crate) fn let_go_pending(&self) -> bool {
        !self.let_go.is_empty()
    }

    /// Hand back `n` let go in `realm`, taken but not recorded.
    pub(crate) fn count_let_go(&mut self, realm: Realm, n: LetGo) {
        let counted = self.let_go.entry(realm).or_default();
        counted.sessions = counted.sessions.saturating_add(n.sessions);
        counted.logins = counted.logins.saturating_add(n.logins);
    }

    /// Who a pseudonym is, while its entry exists: `(issuer, subject)` — a
    /// subject's, or a party's.
    pub fn resolve(&self, p: Pseudonym) -> Option<(&str, &str)> {
        if let Some(key) = self.by_pseudonym.get(&p) {
            let e = self.by_handle.get(key)?;
            return Some((&e.issuer, &e.subject));
        }
        let key = self.parties.by_pseudonym.get(&p)?;
        let e = &self.parties.by_handle.get(key)?.entry;
        Some((&e.issuer, &e.subject))
    }

    /// Erase a subject: its pseudonym becomes unresolvable, and returns it.
    /// `None` if the subject had no entry.
    pub fn erase(
        &mut self,
        realm: Realm,
        issuer: &str,
        subject: &str,
        rng: &dyn KeyRng,
    ) -> Result<Option<Pseudonym>, SubjectsError> {
        let h = self.handle(realm, issuer, subject, rng)?;
        let Some(e) = self.by_handle.remove(&(realm, h)) else {
            return Ok(None);
        };
        self.by_pseudonym.remove(&e.pseudonym);
        let size = self.subject_item_len(&(realm, h), &e);
        self.store.forget((realm, h), &e, size);
        self.changes += 1;
        self.released(realm, h, issuer, subject);
        Ok(Some(e.pseudonym))
    }

    /// Erase the principal `(issuer, subject)` as logins claimed it in
    /// `realm` ([`Subjects::claimed_pseudonym`]): its pseudonym becomes
    /// unresolvable, and returns it. `None` if nothing claimed it there, or
    /// its entry was let go.
    ///
    /// A claim keeps only the first [`PARTY_BYTES`](crate::PARTY_BYTES)
    /// bytes of each name ([`Party::claimed`](crate::Party::claimed)), so
    /// the names are looked up cut as it cut them: a claim of a longer name
    /// is erased by that name whole, or by any start of it that is cut as it
    /// was.
    pub fn erase_claimed(
        &mut self,
        realm: Realm,
        issuer: &str,
        subject: &str,
        rng: &dyn KeyRng,
    ) -> Result<Option<Pseudonym>, SubjectsError> {
        let (issuer, subject) = (kept(issuer.to_string()), kept(subject.to_string()));
        let h = self.claimed_handle(realm, &issuer, &subject, rng)?;
        Ok(self.erase_party(&(realm, h)))
    }

    /// Erase the party under `key`: its pseudonym, if it was held.
    fn erase_party(&mut self, key: &(Realm, [u8; 32])) -> Option<Pseudonym> {
        let erased = self.parties.remove(key).map(|p| p.entry.pseudonym);
        if erased.is_some() {
            self.party_changes += 1;
            self.party_erasures += 1;
            self.parties.changed(key.0, true);
        }
        erased
    }

    /// Erase the source a peer connected from, by its `address`, as
    /// [`Subjects::source_pseudonym`] holds it in `realm` — whether a
    /// session's opening or a login named it — and as a [`Party::source`]
    /// names it: an IPv4-mapped IPv6 address as the IPv4 address it maps.
    /// Its pseudonym becomes unresolvable, and is returned. `None` if no
    /// record named it there, or its entry was let go.
    ///
    /// [`Party::source`]: crate::Party::source
    pub fn erase_source(&mut self, realm: Realm, address: &str, rng: &dyn KeyRng) -> Result<Option<Pseudonym>, SubjectsError> {
        let canonical = match address.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_canonical().to_string(),
            Err(_) => kept(address.to_string()),
        };
        let h = self.handle_of(realm, &[&[SOURCE_HANDLE], canonical.as_bytes()].concat(), rng)?;
        Ok(self.erase_party(&(realm, h)))
    }

    /// Erase whoever `p` stands for — a subject's own pseudonym, or a
    /// party's — by the pseudonym alone, which is all an erasure's record
    /// names: for an erasure a start finishes, whose table on disk was
    /// written before it ([`AuditLog::finish_erasures`]). Whether the table
    /// held it.
    ///
    /// [`AuditLog::finish_erasures`]: crate::AuditLog::finish_erasures
    pub fn erase_pseudonym(&mut self, p: Pseudonym) -> bool {
        if let Some(key) = self.by_pseudonym.remove(&p) {
            // A subject's room in its tenant's realm comes back here as in
            // `erase`: the start fills the roll from the table before it
            // finishes an erasure, so one not told stays counted until the
            // next start.
            if let Some(e) = self.by_handle.remove(&key) {
                let size = self.subject_item_len(&key, &e);
                self.store.forget(key, &e, size);
                self.released(key.0, key.1, &e.issuer, &e.subject);
            }
            self.changes += 1;
            return true;
        }
        let Some(key) = self.parties.by_pseudonym.get(&p).copied() else {
            return false;
        };
        self.erase_party(&key).is_some()
    }

    /// Every realm the table holds a key for: each realm anything has been
    /// pseudonymised in, so each one a subject's entry, or a claim of it,
    /// can be held under.
    pub(crate) fn realms(&self) -> Vec<Realm> {
        self.keys.keys().copied().collect()
    }

    /// Whether the table links `(issuer, subject)` to a pseudonym in
    /// `realm`: whether erasing it there would unlink one — its own entry
    /// ([`Subjects::acts_under`]), a claim of it ([`Subjects::erase_claimed`]),
    /// or, for issuer [`SOURCE_ISSUER`], the source of that address
    /// ([`Subjects::erase_source`]) — so whether the realm's records name it.
    /// Asked without minting: a realm the table holds no key for names
    /// nobody.
    pub fn names(&self, realm: Realm, issuer: &str, subject: &str) -> bool {
        !self.naming(realm, issuer, subject).is_empty()
    }

    /// The pseudonyms erasing `(issuer, subject)` in `realm` would unlink,
    /// in the order erasing it there does: its own entry's
    /// ([`Subjects::erase`]), a claim of it ([`Subjects::erase_claimed`]),
    /// and, for issuer [`SOURCE_ISSUER`], the source of that address
    /// ([`Subjects::erase_source`]). Asked without minting or changing
    /// anything, so an erasure can record each before it unlinks it.
    pub(crate) fn naming(&self, realm: Realm, issuer: &str, subject: &str) -> Vec<Pseudonym> {
        let (own, claimed) = self.own_and_claimed(realm, issuer, subject);
        let mut out: Vec<Pseudonym> = own.into_iter().chain(claimed).collect();
        let party = |named: &[u8]| self.looked_up(realm, named).and_then(|h| self.parties.by_handle.get(&h)).map(|p| p.entry.pseudonym);
        if issuer == SOURCE_ISSUER {
            let address = match subject.parse::<std::net::IpAddr>() {
                Ok(ip) => ip.to_canonical().to_string(),
                Err(_) => kept(subject.to_string()),
            };
            out.extend(party(&[&[SOURCE_HANDLE], address.as_bytes()].concat()));
        }
        out
    }

    /// The pseudonym `(issuer, subject)`'s own entry holds in `realm`
    /// ([`Subjects::erase`]), and the one logins claiming it there are
    /// recorded under ([`Subjects::erase_claimed`]), each while the table
    /// holds it. Asked without minting or changing anything, so an erasure
    /// can record each before it unlinks it (L-1822).
    pub(crate) fn own_and_claimed(&self, realm: Realm, issuer: &str, subject: &str) -> (Option<Pseudonym>, Option<Pseudonym>) {
        let own = self.looked_up(realm, &[issuer.as_bytes(), &[0], subject.as_bytes()].concat());
        let own = own.and_then(|h| self.by_handle.get(&h)).map(|e| e.pseudonym);
        let (claimed_issuer, claimed_subject) = (kept(issuer.to_string()), kept(subject.to_string()));
        let claimed = [&[CLAIMED_HANDLE], claimed_issuer.as_bytes(), &[0], claimed_subject.as_bytes()].concat();
        let claimed = self.looked_up(realm, &claimed).and_then(|h| self.parties.by_handle.get(&h)).map(|p| p.entry.pseudonym);
        (own, claimed)
    }

    /// Whether the table holds `(issuer, subject)`'s own entry in `realm`:
    /// the pseudonym its acts are recorded under there, which
    /// [`Subjects::erase`] unlinks. Asked without minting.
    pub fn acts_under(&self, realm: Realm, issuer: &str, subject: &str) -> bool {
        self.looked_up(realm, &[issuer.as_bytes(), &[0], subject.as_bytes()].concat())
            .is_some_and(|h| self.by_handle.contains_key(&h))
    }

    /// The lookup handle of `named` in `realm`, as [`Subjects::handle_of`]
    /// computes it, or `None` for a realm the table holds no key for: one
    /// asked of, never minted.
    fn looked_up(&self, realm: Realm, named: &[u8]) -> Option<(Realm, [u8; 32])> {
        let tag = match self.macs.get(&realm) {
            Some(mac) => hmac::sign(mac, named),
            None => hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, self.keys.get(&realm)?), named),
        };
        let mut h = [0u8; 32];
        h.copy_from_slice(tag.as_ref());
        Some((realm, h))
    }

    /// Subject entries held — the parties apart.
    pub fn len(&self) -> usize {
        self.by_handle.len()
    }

    /// Whether it holds no subject entry.
    pub fn is_empty(&self) -> bool {
        self.by_handle.is_empty()
    }

    /// Party entries held: at most [`PARTIES_HELD`] of the system realm's,
    /// and a bounded number of each other realm's.
    pub fn parties_held(&self) -> usize {
        self.parties.by_handle.len()
    }

    /// A number that moves whenever [`Subjects::encode`]'s bytes may have —
    /// a key, a subject minted, or one erased — so its owner can tell
    /// whether there is anything to persist without encoding it.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// A number that moves whenever [`Subjects::encode_parties`]'s bytes may
    /// have — a party minted, let go, held as a login's or erased. A party
    /// named again moves its place in what is written, and not this.
    pub fn party_changes(&self) -> u64 {
        self.party_changes
    }

    /// A number that moves whenever a party is erased: a change to the
    /// parties that is owed to someone, and not to be put off.
    pub fn party_erasures(&self) -> u64 {
        self.party_erasures
    }

    /// The keys and the subjects as bytes, whole, as every build before
    /// L-1614 wrote the table — the subjects of the system realm without the
    /// tenants they are counted against. The trail writes segments instead
    /// ([`Subjects::unwritten_frame`]); a table written so is read
    /// ([`Subjects::decode`]) and moved into them. The parties are written
    /// apart ([`Subjects::encode_parties`]).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend_from_slice(&(self.keys.len() as u32).to_be_bytes());
        for (r, k) in &self.keys {
            out.extend_from_slice(&r.0.to_be_bytes());
            out.extend_from_slice(k);
        }
        out.extend_from_slice(&(self.by_handle.len() as u32).to_be_bytes());
        for (key, e) in &self.by_handle {
            entry(&mut out, key, e);
        }
        out
    }

    /// Bytes from [`Subjects::encode`]: a table held whole, none of it in a
    /// segment yet, so all of it is what the next write of the table writes
    /// ([`Subjects::unwritten_frame`]).
    pub fn decode(b: &[u8]) -> Result<Subjects, SubjectsError> {
        let bad = SubjectsError::Malformed;
        let mut c = Cursor { b, at: 0 };
        if c.take(1)? != [1] {
            return Err(bad);
        }
        let mut t = Subjects::new();
        let nk = c.u32()? as usize;
        for _ in 0..nk {
            let r = Realm(c.u32()?);
            let k: [u8; 32] = c.take(32)?.try_into().expect("32");
            t.keys.insert(r, k);
            t.store.keys.insert(r);
        }
        let ne = c.u32()? as usize;
        for _ in 0..ne {
            let (key, e) = c.entry()?;
            t.by_pseudonym.insert(e.pseudonym, key);
            t.by_handle.insert(key, e);
            t.store.subjects.insert(key);
        }
        if c.at != b.len() {
            return Err(bad);
        }
        Ok(t)
    }

    /// Whether the table holds anything the segments on disk do not as it
    /// holds it (L-1614): a key or a subject minted since they were written,
    /// or a segment to write again.
    pub fn unwritten(&self) -> bool {
        !self.store.keys.is_empty() || !self.store.subjects.is_empty() || !self.store.stale.is_empty()
    }

    /// The next frame to append to the table's segments on disk: the keys
    /// and subjects none of them holds yet, the keys first — a party's
    /// handle is under its realm's key — as many as about `room` bytes
    /// hold, and always one; and how many it holds. `None` when the
    /// segments hold every one. [`Subjects::appended`] says where it went.
    pub fn unwritten_frame(&self, room: usize) -> Option<(Vec<u8>, usize)> {
        self.frame_of(room, false)
    }

    /// [`Subjects::unwritten_frame`] while erasures are held from the
    /// segments on disk (L-1821) — their records not durable yet, so the
    /// segments that held what they erased are not written again: what was
    /// minted, but a subject minted again under the handle of an entry an
    /// erasure unlinked from a segment whose file still holds it. That one
    /// waits for the segment to be written again, as the erasure does.
    /// [`Subjects::appended_held`] says where it went.
    pub fn unwritten_frame_held(&self, room: usize) -> Option<(Vec<u8>, usize)> {
        self.frame_of(room, true)
    }

    fn frame_of(&self, room: usize, held: bool) -> Option<(Vec<u8>, usize)> {
        let mut subjects = self.store.subjects.iter().filter(|key| self.store.appendable(key, held)).peekable();
        if self.store.keys.is_empty() && subjects.peek().is_none() {
            return None;
        }
        let mut out = vec![FRAME_VERSION, 0, 0, 0, 0];
        let mut n = 0u32;
        for realm in &self.store.keys {
            if n > 0 && out.len() >= room {
                break;
            }
            self.key_item(&mut out, *realm);
            n += 1;
        }
        for key in subjects {
            if n > 0 && out.len() >= room {
                break;
            }
            self.subject_item(&mut out, key);
            n += 1;
        }
        out[1..5].copy_from_slice(&n.to_be_bytes());
        Some((out, n as usize))
    }

    /// The first `items` of [`Subjects::unwritten_frame`]'s, in its order,
    /// are in `segment` on disk now.
    pub fn appended(&mut self, segment: u32, items: usize) {
        self.appended_of(segment, items, false);
    }

    /// The first `items` of [`Subjects::unwritten_frame_held`]'s, in its
    /// order, are in `segment` on disk now.
    pub fn appended_held(&mut self, segment: u32, items: usize) {
        self.appended_of(segment, items, true);
    }

    fn appended_of(&mut self, segment: u32, items: usize, held: bool) {
        // A segment begun: the one before it takes nothing more, and its
        // list is held at its length — grown by doubling, a segment of some
        // 9,000 identities held room for 16,384.
        if !self.store.segments.contains_key(&segment) {
            if let Some((_, before)) = self.store.segments.range_mut(..segment).next_back() {
                before.keys.shrink_to_fit();
                before.subjects.shrink_to_fit();
            }
        }
        let mut left = items;
        let mut keys = Vec::new();
        while left > 0 {
            let Some(realm) = self.store.keys.pop_first() else {
                break;
            };
            keys.push(realm);
            left -= 1;
        }
        let mut subjects = Vec::new();
        let mut bytes = keys.len() * KEY_ITEM_BYTES;
        // In the frame's order: those it left out, held, stay to be written.
        let taken: Vec<(Realm, [u8; 32])> =
            self.store.subjects.iter().filter(|key| self.store.appendable(key, held)).take(left).copied().collect();
        for key in taken {
            self.store.subjects.remove(&key);
            if let Some(e) = self.by_handle.get(&key) {
                bytes += self.subject_item_len(&key, e);
                subjects.push((key, e.pseudonym));
            }
        }
        for (key, _) in &subjects {
            if let Some(e) = self.by_handle.get_mut(key) {
                e.segment = segment;
            }
        }
        let held = self.store.segments.entry(segment).or_default();
        held.keys.extend(keys);
        held.subjects.extend(subjects.into_iter().map(|(_, p)| p));
        held.bytes += bytes;
    }

    /// The segments on disk to write again whole: each holds an entry since
    /// erased, or one whose tenants have changed.
    pub fn stale_segments(&self) -> Vec<u32> {
        self.store.stale.iter().copied().collect()
    }

    /// The segments on disk the table holds anything in, by number: what a
    /// record of the table's segments lists as live (L-1741).
    pub fn segment_numbers(&self) -> Vec<u32> {
        self.store.segments.keys().copied().collect()
    }

    /// About how many bytes of items `segment` holds now (L-1738).
    pub fn segment_bytes(&self, segment: u32) -> usize {
        self.store.segments.get(&segment).map_or(0, |s| s.bytes)
    }

    /// What is to be written again of the segments on disk (L-1738), as the
    /// groups of segments each to be written as one segment of its own
    /// ([`Subjects::merged_frame`]), oldest first: each segment an erasure
    /// or a change of tenants left stale, and, where one of those holds
    /// fewer than `small` bytes now, every other segment holding fewer than
    /// `small` too but `open`, the one a pass appends to — each group
    /// holding no more than `room` bytes, unless one segment alone does. So
    /// a segment that erasures left small is written together with the
    /// others that are, and the segments stay about as many as what they
    /// hold fills, where erasures had them hold less and less. Empty when
    /// nothing is stale. A group whose segments hold nothing now is to go.
    pub fn rewrites(&self, room: usize, small: usize, open: Option<u32>) -> Vec<Vec<u32>> {
        if self.store.stale.is_empty() {
            return Vec::new();
        }
        let mut inputs: Vec<(u32, usize)> = self.store.stale.iter().map(|s| (*s, self.segment_bytes(*s))).collect();
        if inputs.iter().any(|(_, bytes)| *bytes < small) {
            inputs.extend(
                self.store
                    .segments
                    .iter()
                    .filter(|(n, s)| !self.store.stale.contains(n) && Some(**n) != open && s.bytes < small)
                    .map(|(n, s)| (*n, s.bytes)),
            );
            inputs.sort_unstable();
        }
        let mut groups: Vec<(Vec<u32>, usize)> = Vec::new();
        for (n, bytes) in inputs {
            match groups.iter_mut().find(|(_, held)| held + bytes <= room) {
                Some((group, held)) => {
                    group.push(n);
                    *held += bytes;
                }
                None => groups.push((vec![n], bytes)),
            }
        }
        groups.into_iter().map(|(group, _)| group).collect()
    }

    /// The segments `group` as the table holds them now, as one frame of a
    /// segment of their own: led by the segments it takes the place of —
    /// `group`, and `also`, segments it replaced before whose files may not
    /// have gone yet — then every key and subject they hold. `None` when
    /// they hold none, and their files are to go.
    pub fn merged_frame(&self, group: &[u32], also: &[u32]) -> Option<Vec<u8>> {
        let (mut keys, mut subjects) = (Vec::new(), Vec::new());
        for s in group {
            if let Some(held) = self.store.segments.get(s) {
                keys.extend(held.keys.iter().copied());
                subjects.extend(held.subjects.iter().filter_map(|p| self.by_pseudonym.get(p)));
            }
        }
        if keys.is_empty() && subjects.is_empty() {
            return None;
        }
        let replaces: BTreeSet<u32> = group.iter().chain(also).copied().collect();
        let n = u32::try_from(1 + keys.len() + subjects.len()).expect("a segment's items fit a u32");
        let mut out = vec![FRAME_VERSION];
        out.extend_from_slice(&n.to_be_bytes());
        out.push(ITEM_REPLACES);
        out.extend_from_slice(&u32::try_from(replaces.len()).expect("a group fits a u32").to_be_bytes());
        for s in &replaces {
            out.extend_from_slice(&s.to_be_bytes());
        }
        for realm in &keys {
            self.key_item(&mut out, *realm);
        }
        for key in subjects {
            self.subject_item(&mut out, key);
        }
        Some(out)
    }

    /// The segments `group` are on disk as [`Subjects::merged_frame`] had
    /// them: in segment `into`, or gone (`None`).
    pub fn merged(&mut self, group: &[u32], into: Option<u32>) {
        // What erasures unlinked from them is in no segment written from now
        // on: an entry minted again under its handle may be appended. Its
        // owner writes nothing more before a group that holds nothing has
        // gone, its files with it.
        self.store.erased.retain(|_, s| !group.contains(s));
        let (mut keys, mut subjects) = (Vec::new(), Vec::new());
        for s in group {
            self.store.stale.remove(s);
            if let Some(held) = self.store.segments.remove(s) {
                keys.extend(held.keys);
                subjects.extend(held.subjects.into_iter().filter(|p| self.by_pseudonym.contains_key(p)));
            }
        }
        let Some(n) = into else {
            return;
        };
        let mut bytes = keys.len() * KEY_ITEM_BYTES;
        for p in &subjects {
            let Some(key) = self.by_pseudonym.get(p).copied() else {
                continue;
            };
            let size = self.by_handle.get(&key).map_or(0, |e| self.subject_item_len(&key, e));
            bytes += size;
            if let Some(e) = self.by_handle.get_mut(&key) {
                e.segment = n;
            }
        }
        keys.shrink_to_fit();
        subjects.shrink_to_fit();
        self.store.segments.insert(n, Segment { keys, subjects, bytes });
    }

    /// Write `segment` again whole at the next write of the table: its file
    /// may end in part of a frame a failed append left.
    pub fn restale(&mut self, segment: u32) {
        if self.store.segments.contains_key(&segment) {
            self.store.stale.insert(segment);
        }
    }

    /// Put back a frame of `segment` of the table on disk, as a start reads
    /// the segments, each in order: the segments it says it takes the place
    /// of (L-1738), whose keys and subjects read before it are let go here,
    /// since it holds them as they are now. Refused for bytes no build
    /// writes: a key of a realm the table holds one for, an entry or a
    /// pseudonym it holds already, tenants beside a subject of any realm but
    /// the system's, or segments replaced but as the first item of a
    /// segment's first frame, or not older than it — and then the table may
    /// be left part way, as the start that asked is refused.
    pub fn load_frame(&mut self, segment: u32, b: &[u8]) -> Result<Vec<u32>, SubjectsError> {
        let bad = SubjectsError::Malformed;
        if segment == UNWRITTEN {
            return Err(bad);
        }
        let mut c = Cursor { b, at: 0 };
        if c.take(1)? != [FRAME_VERSION] {
            return Err(bad);
        }
        let n = c.u32()?;
        let first = !self.store.segments.contains_key(&segment);
        let mut replaced = Vec::new();
        for i in 0..n {
            match c.take(1)?[0] {
                ITEM_REPLACES if i == 0 && first => {
                    let count = c.u32()?;
                    for _ in 0..count {
                        let s = c.u32()?;
                        if s >= segment || s == UNWRITTEN {
                            return Err(bad);
                        }
                        self.unload(s);
                        replaced.push(s);
                    }
                    if replaced.is_empty() {
                        return Err(bad);
                    }
                }
                ITEM_KEY => {
                    let realm = Realm(c.u32()?);
                    let k: [u8; 32] = c.take(32)?.try_into().expect("32");
                    if self.keys.insert(realm, k).is_some() {
                        return Err(bad);
                    }
                    let held = self.store.segments.entry(segment).or_default();
                    held.keys.push(realm);
                    held.bytes += KEY_ITEM_BYTES;
                }
                ITEM_SUBJECT => {
                    let (key, mut e) = c.entry()?;
                    let tenants = c.u16()?;
                    if tenants > 0 && key.0 != SYSTEM_REALM {
                        return Err(bad);
                    }
                    for _ in 0..tenants {
                        self.charged.entry(key.1).or_default().insert(Realm(c.u32()?));
                    }
                    if self.by_handle.contains_key(&key) || self.by_pseudonym.contains_key(&e.pseudonym) {
                        return Err(bad);
                    }
                    e.segment = segment;
                    let size = self.subject_item_len(&key, &e);
                    let held = self.store.segments.entry(segment).or_default();
                    held.subjects.push(e.pseudonym);
                    held.bytes += size;
                    self.by_pseudonym.insert(e.pseudonym, key);
                    self.by_handle.insert(key, e);
                }
                _ => return Err(bad),
            }
        }
        if c.at != b.len() {
            return Err(bad);
        }
        // A frame of nothing but what it replaces holds nothing: no build
        // writes one.
        if !self.store.segments.contains_key(&segment) {
            return Err(bad);
        }
        Ok(replaced)
    }

    /// The segments a frame says it takes the place of
    /// ([`Subjects::load_frame`]), read without loading it: what a start
    /// asks of a segment written whole since the table's record of its
    /// segments, before it reads the segments that one takes the place of.
    /// Empty for a frame that names none. Refused for bytes no build writes.
    pub fn replaced_by(b: &[u8]) -> Result<Vec<u32>, SubjectsError> {
        let mut c = Cursor { b, at: 0 };
        if c.take(1)? != [FRAME_VERSION] {
            return Err(SubjectsError::Malformed);
        }
        if c.u32()? == 0 || c.take(1)? != [ITEM_REPLACES] {
            return Ok(Vec::new());
        }
        let count = c.u32()?;
        (0..count).map(|_| c.u32()).collect()
    }

    /// Let go of what segment `s` holds, read before a segment that takes
    /// its place ([`Subjects::load_frame`]): its keys and its subjects, with
    /// the tenants beside them, as though it had never been read.
    fn unload(&mut self, s: u32) {
        let Some(held) = self.store.segments.remove(&s) else {
            return;
        };
        self.store.stale.remove(&s);
        for realm in held.keys {
            self.keys.remove(&realm);
            self.macs.remove(&realm);
        }
        for p in held.subjects {
            if let Some(key) = self.by_pseudonym.remove(&p) {
                self.by_handle.remove(&key);
                if key.0 == SYSTEM_REALM {
                    self.charged.remove(&key.1);
                }
            }
        }
    }

    /// Every segment on disk is read ([`Subjects::load_frame`]): each one's
    /// list of what it holds is kept at its length, as a start leaves it.
    /// Filled frame by frame, a list grows by doubling, and a segment of
    /// some 9,000 identities held room for 16,384.
    pub fn loaded(&mut self) {
        for s in self.store.segments.values_mut() {
            s.keys.shrink_to_fit();
            s.subjects.shrink_to_fit();
        }
    }

    /// Whether the table holds every key `other` holds, and every subject's
    /// entry, as `other` holds them: the same key for each realm, and the
    /// same pseudonym, issuer and subject under each handle. What a start
    /// asks of segments it finds beside a table an earlier build wrote whole
    /// before it moves the table into them, over them (L-1614): a move a stop
    /// cut short wrote a part of the table, and nothing else does. The
    /// tenants kept beside an entry, and the parties, are not compared.
    pub fn holds_all_of(&self, other: &Subjects) -> bool {
        other.keys.iter().all(|(r, k)| self.keys.get(r) == Some(k))
            && other.by_handle.iter().all(|(key, e)| {
                self.by_handle
                    .get(key)
                    .is_some_and(|mine| mine.pseudonym == e.pseudonym && mine.issuer == e.issuer && mine.subject == e.subject)
            })
    }

    /// What the item of `key`'s entry `e` takes in a frame
    /// ([`Subjects::subject_item`]), with the tenants kept beside it now.
    fn subject_item_len(&self, key: &(Realm, [u8; 32]), e: &Entry) -> usize {
        let tenants = if key.0 == SYSTEM_REALM { self.charged.get(&key.1).map_or(0, BTreeSet::len) } else { 0 };
        1 + 4 + 32 + 16 + 4 + e.issuer.len() + 4 + e.subject.len() + 2 + 4 * tenants.min(usize::from(u16::MAX))
    }

    /// A key's item in a frame.
    fn key_item(&self, out: &mut Vec<u8>, realm: Realm) {
        out.push(ITEM_KEY);
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&self.keys[&realm]);
    }

    /// A subject's item in a frame: its entry, and the tenants it is
    /// counted against.
    fn subject_item(&self, out: &mut Vec<u8>, key: &(Realm, [u8; 32])) {
        let e = &self.by_handle[key];
        out.push(ITEM_SUBJECT);
        entry(out, key, e);
        // A principal's realms are bounded far below this.
        let tenants = if key.0 == SYSTEM_REALM { self.charged.get(&key.1) } else { None };
        let n = tenants.map_or(0, BTreeSet::len).min(usize::from(u16::MAX));
        out.extend_from_slice(&u16::try_from(n).expect("bounded above").to_be_bytes());
        for t in tenants.into_iter().flatten().take(n) {
            out.extend_from_slice(&t.0.to_be_bytes());
        }
    }

    /// The parties as bytes — for persistence apart from the subjects,
    /// sealed by the caller: each with its group and what named it, the
    /// least recently named first.
    pub fn encode_parties(&self) -> Vec<u8> {
        let mut by_naming: Vec<_> = self.parties.by_handle.iter().collect();
        by_naming.sort_by_key(|(_, p)| p.named);
        let mut out = vec![1u8];
        out.extend_from_slice(&(by_naming.len() as u32).to_be_bytes());
        for (key, p) in by_naming {
            entry(&mut out, key, &p.entry);
            out.extend_from_slice(&p.pool.group.to_be_bytes());
            out.push(match p.pool.held {
                Held::BySession => 0,
                Held::ByLogin => 1,
            });
        }
        out
    }

    /// Put back the parties [`Subjects::encode_parties`] wrote, in place of
    /// any the table holds, every realm's to be written to its own file
    /// ([`Subjects::unwritten_party_files`]): what a table an earlier build
    /// wrote whole is moved into. Refused, the table left as it was, for
    /// bytes no build writes: a party in no group of its realm, past its
    /// pool's bound, or under a pseudonym already taken.
    pub fn restore_parties(&mut self, b: &[u8]) -> Result<(), SubjectsError> {
        let bad = SubjectsError::Malformed;
        let mut parties = Parties::default();
        for (key, e, pool) in parse_parties(b)? {
            if pool.group >= groups(key.0)
                || parties.held(pool) >= pool.bound()
                || parties.by_handle.contains_key(&key)
                || parties.by_pseudonym.contains_key(&e.pseudonym)
                || self.by_pseudonym.contains_key(&e.pseudonym)
            {
                return Err(bad);
            }
            parties.insert(key, e, pool);
        }
        let realms: BTreeSet<Realm> = parties.by_handle.keys().map(|(r, _)| *r).collect();
        for realm in realms {
            parties.changed(realm, false);
        }
        self.parties = parties;
        Ok(())
    }

    /// `realm`'s parties as bytes, for its own file (L-1737), sealed by the
    /// caller, as [`Subjects::encode_parties`] writes every realm's: each
    /// with its group and what named it, the least recently named first.
    /// `None` when the realm holds none, and its file is to go.
    pub fn encode_party_file(&self, realm: Realm) -> Option<Vec<u8>> {
        let held = self.parties.of_realm(realm);
        if held.is_empty() {
            return None;
        }
        let mut out = vec![1u8];
        out.extend_from_slice(&(held.len() as u32).to_be_bytes());
        for (key, p) in held {
            entry(&mut out, key, &p.entry);
            out.extend_from_slice(&p.pool.group.to_be_bytes());
            out.push(match p.pool.held {
                Held::BySession => 0,
                Held::ByLogin => 1,
            });
        }
        Some(out)
    }

    /// Put back `realm`'s parties from its own file
    /// ([`Subjects::encode_party_file`]), beside the other realms' the
    /// table holds, as a start reads each realm's file. Refused, the table
    /// left as it was, for bytes no build writes: a party of another realm,
    /// in no group of its realm, past its pool's bound, under a handle or a
    /// pseudonym already taken, or a realm whose parties the table holds
    /// already, which are in its file alone.
    pub fn restore_party_file(&mut self, realm: Realm, b: &[u8]) -> Result<(), SubjectsError> {
        let bad = SubjectsError::Malformed;
        if !self.parties.of_realm(realm).is_empty() {
            return Err(bad);
        }
        let items = parse_parties(b)?;
        let mut held: BTreeMap<Pool, usize> = BTreeMap::new();
        let (mut handles, mut pseudonyms) = (BTreeSet::new(), BTreeSet::new());
        for (key, e, pool) in &items {
            let n = held.entry(*pool).or_default();
            if key.0 != realm
                || pool.group >= groups(realm)
                || *n >= pool.bound()
                || !handles.insert(*key)
                || !pseudonyms.insert(e.pseudonym)
                || self.by_pseudonym.contains_key(&e.pseudonym)
                || self.parties.by_pseudonym.contains_key(&e.pseudonym)
            {
                return Err(bad);
            }
            *n += 1;
        }
        for (key, e, pool) in items {
            self.parties.insert(key, e, pool);
        }
        Ok(())
    }

    /// The realms whose parties' file does not hold them as the table does
    /// (L-1737), to be written ([`Subjects::encode_party_file`]): those an
    /// erasure changed first, owed at once, said so, and then the rest, the
    /// one that changed first since it was written first.
    pub fn unwritten_party_files(&self) -> Vec<(Realm, bool)> {
        let erased = self.parties.erased.iter().map(|r| (*r, true));
        let rest = self
            .parties
            .by_change
            .iter()
            .filter(|(_, r)| !self.parties.erased.contains(r))
            .map(|(_, r)| (*r, false));
        erased.chain(rest).collect()
    }

    /// Whether an erasure changed parties whose file does not hold them as
    /// the table does yet.
    pub fn party_erasures_unwritten(&self) -> bool {
        !self.parties.erased.is_empty()
    }

    /// `realm`'s parties are on disk as [`Subjects::encode_party_file`] had
    /// them.
    pub fn party_file_written(&mut self, realm: Realm) {
        if let Some(at) = self.parties.changed.remove(&realm) {
            self.parties.by_change.remove(&(at, realm));
        }
        self.parties.erased.remove(&realm);
    }
}

/// The record of the table's files (L-1741), which the server keeps sealed
/// beside them: the segments that are the table's, the number the next
/// segment takes, the segments others took the place of whose files may not
/// have gone yet, the generation each realm's parties' file was last written
/// at by an erasure, and whether the directory was this build's as the record
/// was written. A start reads it before any segment or realm's parties, and
/// refuses a file it does not name or names as older.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableIndex {
    /// The segments that are the table's.
    pub live: BTreeSet<u32>,
    /// The number the next segment takes.
    pub next: u32,
    /// Segments others took the place of, whose files may not have gone.
    pub leaving: BTreeSet<u32>,
    /// The generation each realm's parties' file was last written at by an
    /// erasure.
    pub party_gens: BTreeMap<Realm, u32>,
    /// Whether the directory was this build's as the record was written.
    pub moved: bool,
}

impl TableIndex {
    /// A record of nothing: the files of a trail that never wrote one.
    pub fn none() -> TableIndex {
        TableIndex {
            next: 1,
            ..TableIndex::default()
        }
    }

    /// The record as bytes: its version, `moved`, the next number, and then
    /// the live segments, the leaving ones and the realms' generations, each
    /// a count and its members in order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1u8, u8::from(self.moved)];
        out.extend_from_slice(&self.next.to_be_bytes());
        for set in [&self.live, &self.leaving] {
            out.extend_from_slice(&u32::try_from(set.len()).expect("segments fit a u32").to_be_bytes());
            for n in set {
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        out.extend_from_slice(&u32::try_from(self.party_gens.len()).expect("realms fit a u32").to_be_bytes());
        for (realm, generation) in &self.party_gens {
            out.extend_from_slice(&realm.0.to_be_bytes());
            out.extend_from_slice(&generation.to_be_bytes());
        }
        out
    }

    /// Bytes [`TableIndex::encode`] wrote, or `None` for any it does not
    /// write: a segment or a realm named twice, or out of order, among them,
    /// which a set and a map never write, and a segment named both live and
    /// leaving, which the server never writes (a segment leaves the table
    /// before it is named leaving).
    pub fn decode(b: &[u8]) -> Option<TableIndex> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(at..at.checked_add(n)?)?;
            at += n;
            Some(s)
        };
        let u32_of = |s: &[u8]| u32::from_be_bytes(s.try_into().expect("4"));
        let head = take(2)?;
        if head[0] != 1 || head[1] > 1 {
            return None;
        }
        let mut index = TableIndex {
            moved: head[1] == 1,
            next: u32_of(take(4)?),
            ..TableIndex::default()
        };
        for set in 0..2 {
            let n = u32_of(take(4)?);
            for _ in 0..n {
                let s = u32_of(take(4)?);
                if set == 1 && index.live.contains(&s) {
                    return None;
                }
                let into = if set == 0 { &mut index.live } else { &mut index.leaving };
                if into.last().is_some_and(|last| *last >= s) {
                    return None;
                }
                into.insert(s);
            }
        }
        let n = u32_of(take(4)?);
        for _ in 0..n {
            let realm = Realm(u32_of(take(4)?));
            if index.party_gens.last_key_value().is_some_and(|(last, _)| *last >= realm) {
                return None;
            }
            index.party_gens.insert(realm, u32_of(take(4)?));
        }
        (at == b.len()).then_some(index)
    }
}

/// A party as its bytes hold it: its handle, its entry, and where it is
/// held.
type ParsedParty = ((Realm, [u8; 32]), Entry, Pool);

/// The parties `b` holds, as [`Subjects::encode_parties`] and
/// [`Subjects::encode_party_file`] write them: each one's entry and where
/// it is held, in order. Refused for bytes they do not write.
fn parse_parties(b: &[u8]) -> Result<Vec<ParsedParty>, SubjectsError> {
    let bad = SubjectsError::Malformed;
    let mut c = Cursor { b, at: 0 };
    if c.take(1)? != [1] {
        return Err(bad);
    }
    let n = c.u32()? as usize;
    // Room for what the bytes can hold, not what they claim.
    let mut out = Vec::with_capacity(n.min(b.len() / 64));
    for _ in 0..n {
        let (key, e) = c.entry()?;
        let group = u16::from_be_bytes(c.take(2)?.try_into().expect("2"));
        let held = match c.take(1)?[0] {
            0 => Held::BySession,
            1 => Held::ByLogin,
            _ => return Err(bad),
        };
        let pool = Pool {
            realm: key.0,
            group,
            held,
        };
        out.push((key, e, pool));
    }
    if c.at != b.len() {
        return Err(bad);
    }
    Ok(out)
}

/// A read through table bytes.
struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SubjectsError> {
        let bad = SubjectsError::Malformed;
        let s = self.b.get(self.at..self.at.checked_add(n).ok_or(bad)?).ok_or(bad)?;
        self.at += n;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, SubjectsError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }

    fn u16(&mut self) -> Result<u16, SubjectsError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    /// One entry, as [`entry`] wrote it.
    fn entry(&mut self) -> Result<((Realm, [u8; 32]), Entry), SubjectsError> {
        let r = Realm(self.u32()?);
        let h: [u8; 32] = self.take(32)?.try_into().expect("32");
        let p = Pseudonym(self.take(16)?.try_into().expect("16"));
        let mut strs = Vec::with_capacity(2);
        for _ in 0..2 {
            let n = self.u32()? as usize;
            strs.push(String::from_utf8(self.take(n)?.to_vec()).map_err(|_| SubjectsError::Malformed)?);
        }
        let subject = strs.pop().expect("two");
        let issuer = strs.pop().expect("two");
        Ok((
            (r, h),
            Entry {
                pseudonym: p,
                issuer,
                subject,
                segment: UNWRITTEN,
            },
        ))
    }
}

/// A random pseudonym.
fn fresh(rng: &dyn KeyRng) -> Result<Pseudonym, SubjectsError> {
    let mut p = [0u8; 16];
    rng.fill(&mut p).map_err(|_| SubjectsError::Rng)?;
    Ok(Pseudonym(p))
}

/// One entry's bytes: its realm, handle, pseudonym, issuer and subject.
fn entry(out: &mut Vec<u8>, (r, h): &(Realm, [u8; 32]), e: &Entry) {
    out.extend_from_slice(&r.0.to_be_bytes());
    out.extend_from_slice(h);
    out.extend_from_slice(&e.pseudonym.0);
    for s in [&e.issuer, &e.subject] {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_crypto::SystemKeyRng;

    /// The system realm's parties are held in groups by the source they came
    /// from, so a flood of failed logins from one /64 — each claiming a
    /// principal of its own — lets go its own group's parties and no other
    /// group's: a failed login's source and claim from another group still
    /// resolve. Within its group the flood lets go the least recently named
    /// first, so a party named again through it stays.
    #[test]
    fn a_flood_of_failed_logins_from_one_prefix_lets_go_only_its_own_groups_parties() {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let flooding = "2001:db8::1";
        let flood_group = t.group(SYSTEM_REALM, flooding, &rng).expect("a group");
        let elsewhere = (0..)
            .map(|i| format!("198.51.100.{i}"))
            .find(|a| t.group(SYSTEM_REALM, a, &rng).expect("a group") != flood_group)
            .expect("an address of another group");
        let source = t.source_pseudonym(SYSTEM_REALM, &elsewhere, Held::ByLogin, &rng).expect("a source");
        let claim = t.claimed_pseudonym(SYSTEM_REALM, "local", "mallory", &elsewhere, &rng).expect("a claim");
        let kept = t.source_pseudonym(SYSTEM_REALM, "2001:db8::ffff", Held::ByLogin, &rng).expect("a source");
        let mut flood = 0u64;
        for i in 0..4 * GROUP_LOGIN_PARTIES {
            let address = format!("2001:db8::{:x}", i + 2);
            assert_eq!(t.group(SYSTEM_REALM, &address, &rng).expect("a group"), flood_group, "one /64, two groups");
            t.source_pseudonym(SYSTEM_REALM, &address, Held::ByLogin, &rng).expect("a source");
            t.claimed_pseudonym(SYSTEM_REALM, "local", &format!("user-{i}"), &address, &rng).expect("a claim");
            flood += 2;
            // Named again through the flood, and so never the stalest.
            t.source_pseudonym(SYSTEM_REALM, "2001:db8::ffff", Held::ByLogin, &rng).expect("again");
        }
        assert_eq!(t.resolve(source), Some((SOURCE_ISSUER, elsewhere.as_str())), "a flood let go another group's source");
        assert_eq!(t.resolve(claim), Some(("local", "mallory")), "a flood let go another group's claim");
        assert_eq!(t.resolve(kept), Some((SOURCE_ISSUER, "2001:db8::ffff")), "a party named through the flood was let go");
        assert_eq!(t.parties_held(), 2 + GROUP_LOGIN_PARTIES, "the flood's group grew past its bound");
        let let_go = t.take_let_go();
        assert_eq!(
            let_go,
            [(
                SYSTEM_REALM,
                LetGo {
                    sessions: 0,
                    logins: flood + 1 - GROUP_LOGIN_PARTIES as u64,
                }
            )],
            "every party let go is counted, under its realm"
        );
        assert!(t.take_let_go().is_empty(), "a count taken is taken");
    }

    /// A tenant past its subject limit admits no new identity, and no other
    /// tenant is held back by it, at 10,000 tenants (L-962; the owner's item
    /// 48). Each tenant's realm names identities up to one short of its
    /// limit, through the table as records name them; one tenant then names
    /// a fresh subject after another, as an identity provider minting fresh
    /// subjects does. Past its limit a new identity of its is refused by name,
    /// while one it holds is still admitted, and every other tenant still
    /// admits a new one. The table mints a subject past the limit all the
    /// same — a record keeps its name — and an erasure gives its room back.
    #[test]
    fn a_tenant_past_its_subject_limit_admits_no_new_identity_and_holds_back_no_other_tenant() {
        const TENANTS: u32 = 10_000;
        const LIMIT: usize = 4;
        let rng = SystemKeyRng::new();
        let roll = SubjectRoll::new(LIMIT);
        let mut t = Subjects::new().with_roll(Arc::clone(&roll));
        for r in 1..=TENANTS {
            for i in 0..LIMIT - 1 {
                t.pseudonym(Realm(r), "oidc", &format!("user-{i}"), &rng).expect("a subject");
            }
        }
        let churning = Realm(5_000);
        // The churning tenant admits fresh subjects until refused.
        let mut admitted = 0;
        let refused = loop {
            match roll.admit(churning, "oidc", &format!("fresh-{admitted}")) {
                Ok(()) => {
                    t.pseudonym(churning, "oidc", &format!("fresh-{admitted}"), &rng).expect("its record's subject");
                    admitted += 1;
                    assert!(admitted <= LIMIT, "a tenant admitted {admitted} new identities past a limit of {LIMIT}");
                }
                Err(e) => break e,
            }
        };
        assert_eq!(admitted, 1, "the churning tenant's room before its limit");
        assert_eq!(refused, SubjectsAtLimit { realm: churning, limit: LIMIT });
        assert!(refused.to_string().contains("realm 5000") && refused.to_string().contains("its limit"), "{refused}");
        assert_eq!(roll.admit(churning, "oidc", "user-0"), Ok(()), "an identity the tenant holds was refused");
        // Every other tenant still admits a new identity.
        for r in (1..=TENANTS).filter(|r| *r != churning.0) {
            assert_eq!(roll.admit(Realm(r), "oidc", "another"), Ok(()), "tenant {r} was held back by tenant 5000's limit");
        }
        // The table mints past the limit, and counts it: the record keeps
        // its name.
        t.pseudonym(churning, "oidc", "acting-in-its-second-realm", &rng).expect("a subject past the limit");
        assert_eq!(roll.held(churning), LIMIT + 1);
        // An erasure gives room back once the tenant is under its limit.
        for name in ["acting-in-its-second-realm", "fresh-0"] {
            t.erase(churning, "oidc", name, &rng).expect("the erasure").expect("the subject");
        }
        assert_eq!(roll.admit(churning, "oidc", "after-the-erasure"), Ok(()), "an erasure gave no room back");
        // The system realm is held to no limit.
        for i in 0..2 * LIMIT {
            assert_eq!(roll.admit(SYSTEM_REALM, "local", &format!("admin-{i}")), Ok(()));
        }
        // A table opened afresh tells its roll what it holds.
        let again = SubjectRoll::new(LIMIT);
        let reopened = Subjects::decode(&t.encode()).expect("the table").with_roll(Arc::clone(&again));
        assert_eq!(again.held(churning), LIMIT - 1, "a reopened table's roll lost what it holds");
        assert_eq!(again.held(Realm(1)), LIMIT - 1);
        drop(reopened);
    }

    /// An erasure a start finishes by the pseudonym alone
    /// ([`Subjects::erase_pseudonym`], which `AuditLog::finish_erasures`
    /// asks of the table once the roll is filled from it) gives the
    /// subject's room back in its tenant's realm, as [`Subjects::erase`]
    /// does: a tenant at its limit whose erasure a crash cut short admits a
    /// new identity once the start has finished it, not only after the next
    /// restart rebuilds the roll.
    #[test]
    fn an_erasure_finished_by_its_pseudonym_gives_its_room_back() {
        const LIMIT: usize = 3;
        let rng = SystemKeyRng::new();
        let roll = SubjectRoll::new(LIMIT);
        let mut t = Subjects::new().with_roll(Arc::clone(&roll));
        let tenant = Realm(7);
        let held: Vec<Pseudonym> = (0..LIMIT)
            .map(|i| t.pseudonym(tenant, "oidc", &format!("user-{i}"), &rng).expect("a subject"))
            .collect();
        assert_eq!(
            roll.admit(tenant, "oidc", "newcomer"),
            Err(SubjectsAtLimit { realm: tenant, limit: LIMIT }),
            "the fixture: the tenant is at its limit"
        );
        assert!(t.erase_pseudonym(held[0]), "the table held the subject");
        assert!(t.resolve(held[0]).is_none(), "the erased pseudonym still resolves");
        assert_eq!(roll.held(tenant), LIMIT - 1, "the roll still counts the identity the start erased");
        assert_eq!(
            roll.admit(tenant, "oidc", "newcomer"),
            Ok(()),
            "an erasure finished by its pseudonym gave no room back"
        );
    }

    /// Segments as a store holds them: by number, each one's frames in
    /// order.
    type Disk = BTreeMap<u32, Vec<Vec<u8>>>;

    /// Write what `t` holds that `disk` does not, as the server's files do:
    /// what each group of segments to write again holds, as one segment of
    /// a number past every other, or nothing, the group gone; then what was
    /// minted as a frame of `segment`, which a test appends to only while
    /// no group has taken it.
    fn written(t: &mut Subjects, disk: &mut Disk, segment: u32) {
        for group in t.rewrites(1 << 20, 1 << 19, Some(segment)) {
            let into = disk.keys().next_back().map_or(segment, |n| (*n).max(segment)) + 1;
            match t.merged_frame(&group, &[]) {
                Some(frame) => {
                    disk.insert(into, vec![frame]);
                    t.merged(&group, Some(into));
                }
                None => t.merged(&group, None),
            }
            for s in &group {
                disk.remove(s);
            }
        }
        while let Some((frame, n)) = t.unwritten_frame(1 << 20) {
            t.appended(segment, n);
            disk.entry(segment).or_default().push(frame);
        }
    }

    /// The table `disk` holds, read back as a start reads it.
    fn read_back(disk: &Disk) -> Subjects {
        let mut back = Subjects::new();
        for (s, frames) in disk {
            for f in frames {
                back.load_frame(*s, f).expect("a frame the table wrote");
            }
        }
        back
    }

    /// The table is written as it changes, and reads back as it was
    /// (L-1614): what a pass mints is a frame of what is new alone, and an
    /// erasure leaves only the segment that held what it erased to be
    /// written again. Written whole, a pass that minted one subject wrote
    /// every subject of every tenant.
    #[test]
    fn the_table_written_as_it_changes_reads_back_as_it_was() {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut disk = Disk::new();
        for r in 1..=3 {
            for i in 0..4 {
                t.pseudonym(Realm(r), "oidc", &format!("user-{i}"), &rng).expect("a subject");
            }
        }
        written(&mut t, &mut disk, 1);
        assert!(!t.unwritten(), "a table written still has something to write");
        // A pass that mints one subject.
        let fresh = t.pseudonym(Realm(2), "oidc", "fresh", &rng).expect("a subject");
        let (frame, n) = t.unwritten_frame(1 << 20).expect("what the pass minted");
        assert_eq!(n, 1, "a pass that minted one subject has a frame of {n} items");
        assert!(frame.len() < 128, "a frame of one subject is {} bytes", frame.len());
        written(&mut t, &mut disk, 2);
        // An erasure of one of segment 1's.
        t.erase(Realm(1), "oidc", "user-0", &rng).expect("the erasure").expect("the subject");
        assert_eq!(t.stale_segments(), [1], "an erasure left other segments than its own to write");
        written(&mut t, &mut disk, 2);
        let back = read_back(&disk);
        assert!(!back.unwritten(), "a table read back has something to write");
        assert_eq!(back.encode(), t.encode(), "the table read back is not the table written");
        assert_eq!(back.resolve(fresh), Some(("oidc", "fresh")));
        assert!(!back.acts_under(Realm(1), "oidc", "user-0"), "the erased subject came back");
        // A segment whose every entry and key is gone goes whole.
        let mut t = Subjects::new();
        let mut disk = Disk::new();
        t.pseudonym(Realm(1), "oidc", "only", &rng).expect("a subject");
        written(&mut t, &mut disk, 1);
        t.pseudonym(Realm(1), "oidc", "second", &rng).expect("a subject");
        written(&mut t, &mut disk, 2);
        t.erase(Realm(1), "oidc", "second", &rng).expect("the erasure").expect("the subject");
        written(&mut t, &mut disk, 2);
        assert!(!disk.contains_key(&2), "a segment that holds nothing now was kept");
        // Bytes no build writes are refused: a frame read twice.
        let mut twice = read_back(&disk);
        let (n, frames) = disk.iter().next().expect("a segment");
        assert_eq!(twice.load_frame(n + 100, &frames[0]), Err(SubjectsError::Malformed), "a frame read twice was taken");
    }

    /// While erasures are held from the segments, a frame of what was minted
    /// takes everything new but a subject minted again under the handle of
    /// an entry an erasure unlinked from a segment whose file still holds it
    /// (L-1821): appended beside that entry, the segments would hold one
    /// identity twice, which a start refuses as bytes no build writes. It is
    /// written once that segment is written again.
    #[test]
    fn a_frame_written_while_erasures_are_held_leaves_out_a_subject_minted_again_since_its_erasure() {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut disk = Disk::new();
        let old = t.pseudonym(Realm(1), "oidc", "alice", &rng).expect("a subject");
        written(&mut t, &mut disk, 1);
        t.erase(Realm(1), "oidc", "alice", &rng).expect("the erasure").expect("the subject");
        let new = t.pseudonym(Realm(1), "oidc", "alice", &rng).expect("alice again");
        let carol = t.pseudonym(Realm(1), "oidc", "carol", &rng).expect("a subject");
        // Held: what was minted is appended, and no segment written again.
        while let Some((frame, n)) = t.unwritten_frame_held(1 << 20) {
            t.appended_held(1, n);
            disk.entry(1).or_default().push(frame);
        }
        let mut held = Subjects::new();
        let loaded: Result<Vec<()>, SubjectsError> =
            disk[&1].iter().map(|f| held.load_frame(1, f).map(|_| ())).collect();
        assert_eq!(loaded.map(|l| l.len()), Ok(2), "a frame written while the erasure was held does not read back");
        assert_eq!(
            (held.resolve(old), held.resolve(carol), held.resolve(new)),
            (Some(("oidc", "alice")), Some(("oidc", "carol")), None),
            "while the erasure was held, the segments did not keep alice's erased entry and take carol, and leave alice \
             minted again out: (old, carol, new)"
        );
        assert!(t.unwritten(), "alice minted again was taken as written");
        // Then written as a pass that holds nothing back writes it, in a
        // segment past the one written again.
        written(&mut t, &mut disk, 3);
        let back = read_back(&disk);
        assert!(!t.unwritten(), "the table written still has something to write");
        assert_eq!(
            (back.resolve(old), back.resolve(carol), back.resolve(new)),
            (None, Some(("oidc", "carol")), Some(("oidc", "alice"))),
            "once the erasure was written, the table read back is not without alice's erased entry and with carol and \
             alice minted again: (old, carol, new)"
        );
    }

    /// What a segment holds is listed at its length once nothing more goes
    /// in it: as a table read back from its segments leaves each one, and as
    /// a segment is once the next begins (L-1614). Filled frame by frame, a
    /// list grows by doubling, so a segment of some 9,000 identities held
    /// room for 16,384 pseudonyms, some 29 bytes an identity where one is 16.
    #[test]
    fn a_segments_list_of_what_it_holds_is_kept_at_its_length() {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut disk = Disk::new();
        // Segment 1 of 1,025 subjects, a pass each, and then segment 2.
        for i in 0..1_025 {
            t.pseudonym(Realm(1), "oidc", &format!("user-{i}"), &rng).expect("a subject");
            written(&mut t, &mut disk, 1);
        }
        t.pseudonym(Realm(1), "oidc", "the next segment's", &rng).expect("a subject");
        written(&mut t, &mut disk, 2);
        let listed = |t: &Subjects, s: u32| {
            let held = &t.store.segments[&s];
            (held.subjects.len(), held.subjects.capacity())
        };
        let (len, room) = listed(&t, 1);
        assert_eq!(room, len, "segment 1, which takes nothing more, lists {len} subjects in room for {room}");
        let mut back = read_back(&disk);
        back.loaded();
        let (len, room) = listed(&back, 1);
        assert_eq!(room, len, "segment 1, read back, lists {len} subjects in room for {room}");
    }

    /// A table holds all of another when it holds each key and each entry
    /// the other does, as the other holds them: a part of it written to
    /// segments, read back, is held; a table minted apart, its keys and
    /// pseudonyms its own, is not, though it names the same identity.
    #[test]
    fn a_table_holds_all_of_a_part_of_it_and_none_of_one_minted_apart() {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        for r in 1..=3 {
            t.pseudonym(Realm(r), "oidc", "user-0", &rng).expect("a subject");
        }
        let mut disk = Disk::new();
        // Room for the three keys and one subject.
        let part = Subjects::decode(&t.encode()).expect("the table");
        let (frame, _) = part.unwritten_frame(120).expect("a frame");
        disk.insert(1, vec![frame]);
        let back = read_back(&disk);
        assert!(back.len() < t.len() && !back.is_empty(), "the fixture: the frame is not a part of the table");
        assert!(t.holds_all_of(&back), "a table does not hold all of a part of it");
        assert!(!back.holds_all_of(&t), "a part of a table holds all of it");
        let mut apart = Subjects::new();
        apart.pseudonym(Realm(1), "oidc", "user-0", &rng).expect("a subject");
        assert!(!t.holds_all_of(&apart), "a table holds all of one minted apart");
        assert!(t.holds_all_of(&Subjects::new()), "a table does not hold all of an empty one");
    }

    /// A subject of the system realm keeps the tenants it is counted against
    /// beside its entry, and a table read back counts it against them again
    /// (L-1615). An administrator bound to no graph is counted against its
    /// tenant from its login, and pseudonymised in the system realm; read back
    /// from entries alone, its tenant held none of them after a restart. An
    /// erasure gives the room back once no entry the table holds counts the
    /// identity there.
    #[test]
    fn a_system_realm_subject_is_counted_against_its_tenant_when_the_table_is_read_back() {
        const LIMIT: usize = 2;
        let rng = SystemKeyRng::new();
        let tenant = Realm(7);
        let roll = SubjectRoll::new(LIMIT);
        let mut t = Subjects::new().with_roll(Arc::clone(&roll));
        for admin in ["ann", "abe"] {
            roll.admit(tenant, "local", admin).expect("room in its tenant");
            roll.acting_outside([tenant], "local", admin);
            t.pseudonym(SYSTEM_REALM, "local", admin, &rng).expect("its record's actor");
        }
        // Abe acts in its tenant too, under an entry of its own there.
        t.pseudonym(tenant, "local", "abe", &rng).expect("its record's actor");
        // A server administrator, of no tenant, is counted against none.
        roll.acting_outside([], "local", "root");
        t.pseudonym(SYSTEM_REALM, "local", "root", &rng).expect("its record's actor");
        let mut disk = Disk::new();
        written(&mut t, &mut disk, 1);

        let again = SubjectRoll::new(LIMIT);
        let mut back = read_back(&disk).with_roll(Arc::clone(&again));
        assert_eq!(again.held(tenant), LIMIT, "a table read back does not count its tenant's administrators against it");
        assert_eq!(
            again.admit(tenant, "local", "amy"),
            Err(SubjectsAtLimit { realm: tenant, limit: LIMIT }),
            "a tenant whose administrators fill its limit took a third after the table was read back"
        );
        // Erased from the system realm: ann's room comes back, and abe's,
        // whose entry in its tenant counts it still, does not.
        back.erase(SYSTEM_REALM, "local", "ann", &rng).expect("the erasure").expect("ann");
        back.erase(SYSTEM_REALM, "local", "abe", &rng).expect("the erasure").expect("abe");
        assert_eq!(again.held(tenant), 1, "the room of an erased administrator did not come back, or abe's did");
        back.erase(tenant, "local", "abe", &rng).expect("the erasure").expect("abe in its tenant");
        assert_eq!(again.held(tenant), 0, "abe's room did not come back once no entry counted it");
        // Its tenants are written again with its segment.
        written(&mut back, &mut disk, 1);
        let third = SubjectRoll::new(LIMIT);
        drop(read_back(&disk).with_roll(Arc::clone(&third)));
        assert_eq!(third.held(tenant), 0, "an erased administrator is counted after the table is read back");
    }

    /// A session's source is held apart from what logins name, and is held
    /// as a login's, under the pseudonym it had, once a login names it.
    #[test]
    fn a_sessions_source_a_login_names_is_held_as_the_logins_under_its_pseudonym() {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let opened = t.source_pseudonym(SYSTEM_REALM, "203.0.113.4", Held::BySession, &rng).expect("a source");
        let failed = t.source_pseudonym(SYSTEM_REALM, "203.0.113.4", Held::ByLogin, &rng).expect("the source");
        assert_eq!(opened, failed, "a login named a session's source under a new pseudonym");
        // Sessions' sources from its group, more than they may hold, let go
        // none of it now.
        let group = t.group(SYSTEM_REALM, "203.0.113.4", &rng).expect("a group");
        let mut minted = 0;
        for i in 0u32.. {
            let address = format!("10.{}.{}.{}", i >> 16, (i >> 8) & 0xff, i & 0xff);
            if t.group(SYSTEM_REALM, &address, &rng).expect("a group") == group {
                t.source_pseudonym(SYSTEM_REALM, &address, Held::BySession, &rng).expect("a source");
                minted += 1;
                if minted > 2 * GROUP_SESSION_SOURCES {
                    break;
                }
            }
        }
        assert_eq!(t.resolve(opened), Some((SOURCE_ISSUER, "203.0.113.4")), "sessions' sources let go a login's");
        let parties = t.encode_parties();
        let mut back = Subjects::decode(&t.encode()).expect("the subjects");
        back.restore_parties(&parties).expect("the parties");
        assert_eq!(back.encode_parties(), parties, "the parties do not round-trip");
        assert_eq!(back.resolve(opened), Some((SOURCE_ISSUER, "203.0.113.4")));
        let again = back.source_pseudonym(SYSTEM_REALM, "203.0.113.4", Held::BySession, &rng).expect("again");
        assert_eq!(again, opened, "a restored table minted a source it holds afresh");
    }

    /// The record of the table's files reads back as it was written, and
    /// only bytes it writes are read (ledger L-1824): its segments and its
    /// realms each once and in order, as a set or a map writes them. A
    /// segment or a realm named twice, or out of order, was read as the
    /// record that names it once, so bytes no build writes passed for a
    /// record that does, and the fuzz target's round trip, read and written
    /// again to the same bytes, failed on them. A segment named both live
    /// and leaving is named twice too: the server never writes one, since a
    /// segment leaves the table before it is named leaving, and a start that
    /// read one put the live segment among those leaving, deleted its file
    /// and warned of nothing missing (ledger L-1890).
    #[test]
    fn a_record_of_the_tables_files_naming_a_segment_or_a_realm_twice_or_out_of_order_is_refused() {
        let index = TableIndex {
            live: [2, 5, 9].into_iter().collect(),
            next: 10,
            leaving: [3, 4].into_iter().collect(),
            party_gens: [(Realm(1), 2), (Realm(7), 1)].into_iter().collect(),
            moved: true,
        };
        assert_eq!(TableIndex::decode(&index.encode()), Some(index.clone()), "the control: a record written reads back");
        assert_eq!(TableIndex::decode(&TableIndex::none().encode()), Some(TableIndex::none()));
        // The record's bytes, written by hand: what a set and a map cannot.
        let record = |live: &[u32], leaving: &[u32], gens: &[(u32, u32)]| {
            let mut out = vec![1u8, 1];
            out.extend_from_slice(&10u32.to_be_bytes());
            for set in [live, leaving] {
                out.extend_from_slice(&(set.len() as u32).to_be_bytes());
                set.iter().for_each(|n| out.extend_from_slice(&n.to_be_bytes()));
            }
            out.extend_from_slice(&(gens.len() as u32).to_be_bytes());
            for (realm, generation) in gens {
                out.extend_from_slice(&realm.to_be_bytes());
                out.extend_from_slice(&generation.to_be_bytes());
            }
            out
        };
        let gens = [(1, 2), (7, 1)];
        assert_eq!(record(&[2, 5, 9], &[3, 4], &gens), index.encode(), "the fixture writes what the record writes");
        for (what, bytes) in [
            ("a live segment named twice", record(&[2, 5, 5, 9], &[3, 4], &gens)),
            ("the live segments out of order", record(&[5, 2, 9], &[3, 4], &gens)),
            ("a leaving segment named twice", record(&[2, 5, 9], &[3, 3, 4], &gens)),
            ("the leaving segments out of order", record(&[2, 5, 9], &[4, 3], &gens)),
            ("a realm's generation named twice", record(&[2, 5, 9], &[3, 4], &[(1, 2), (1, 3), (7, 1)])),
            ("the realms out of order", record(&[2, 5, 9], &[3, 4], &[(7, 1), (1, 2)])),
            // Both live and leaving: a start that read it would delete a live
            // segment's file without a word (ledger L-1890).
            ("a segment both live and leaving", record(&[2, 5, 9], &[5], &gens)),
        ] {
            assert_eq!(TableIndex::decode(&bytes), None, "a record holding {what} was read");
        }
    }
}
