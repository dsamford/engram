//! The key ring: tenant keys, their custodian, and their lifecycle (security
//! plan §6.1–§6.2, step 2).
//!
//! # One architecture, custodians interchangeable
//!
//! A tenant key is RANDOM — one per `(realm, epoch)`, and one per namespace
//! (see below) — and persisted only WRAPPED, in a [`KeyTable`]. What wraps it is a [`Custodian`]: the built-in
//! [`LocalCustodian`] (a root key unlocked from the keystore file), or an
//! external key manager such as OpenBao Transit. Everything else — rotation,
//! destruction, epochs, the cache, nonce streams — is this module, common to
//! every custodian, so the self-hosted path is not a reduced-function mode.
//!
//! # Fail closed, and never confuse "cannot answer" with "destroyed"
//!
//! [`KeyError::Destroyed`] is returned only on a POSITIVE record of
//! destruction — a tombstone in the key table. Everything a custodian or a
//! table cannot answer is [`KeyError::Unavailable`]: retryable, and never
//! promoted to `Destroyed`, because a network blip that reads as a shred
//! deletes a tenant. And nothing here ever falls back to plaintext.
//!
//! # What a shred is, stated exactly
//!
//! Destroying an epoch replaces its wrapped row with a tombstone, so no live
//! copy of the key exists. Every value sealed under it becomes unrecoverable
//! from every copy of the DATA — **provided no copy of the key survives
//! elsewhere**: a backup of the key table from before the shred, together with
//! a copy of the custodian's wrapping key from before it, can still unwrap the
//! old row. Under the built-in keystore that means keystore backups older than
//! the shred must expire; under an external custodian, that the custodian's
//! own key version is destroyed and its snapshots older than that expire. A
//! shred is complete when the older key copies are gone, and the operator
//! documentation says so rather than implying it is instant.
//!
//! # A shred is one step (remediation plan NEW-8)
//!
//! A realm has several generations — its data epochs, its column keys, its
//! stable key — and the table writes one row at a time, so tombstoning them
//! one by one would leave a crash halfway with the newer generations live: a
//! half-shredded realm, still readable and writable. So a shred first
//! records, durably, that the realm is being shredded ([`ShredRecord`]), and
//! from that moment every key of the realm is refused — [`KeyRing::key`],
//! [`KeyRing::provision`], [`KeyRing::stable_key`], a rotation, a column key —
//! whatever its row still says. The tombstones and each custodian's own
//! destroy are then completion work, idempotent, which
//! [`KeyRing::resume_destruction`] finishes after a crash. Destroying single
//! generations (a column key's drop) takes the same shape, with each key's
//! destruction recorded before any is destroyed.
//!
//! # Keys per namespace (remediation plan NEW-3)
//!
//! Each namespace of a realm has a key of its own ([`KeyId::namespace`]):
//! random, wrapped by the realm's custodian, kept in the table like every
//! other, made on the namespace's first write. What the namespace's values
//! are sealed under at a generation ([`KeyId::in_namespace`]) is derived
//! from that generation's key and the namespace's own key — HKDF, under
//! labels of its own — and is never stored: it is made on a miss, from the
//! two keys it comes from, and held resident like any key, so a hit is the
//! one read of the cache it always was. So:
//!
//! - two namespaces of one realm seal under two keys, and what one sealed
//!   opens under no other's, whatever binding it is presented with;
//! - `DROP NAMESPACE` destroys the namespace's own key
//!   ([`KeyRing::drop_namespace`]), in the shape of a shred — recorded before
//!   it happens, refused from the record on, completed idempotently — and
//!   nothing the namespace sealed, at any generation, opens again, while
//!   every sibling derives from a key of its own and is untouched;
//! - a rotation of the realm moves every namespace on at once, and the nonce
//!   streams stay the generation's: one stream space for the generation and
//!   every key derived from it, reserved durably as before.
//!
//! The realm's own keys — its generations, its stable key — name no
//! namespace, and a shred of the realm destroys them and every namespace's
//! key together. A namespace's graph's column keys name the namespace
//! ([`KeyId::column`], remediation plan L-864): random, stored and wrapped
//! under the namespace's identity, so a custodian with a key per namespace
//! wraps them under the namespace's, which the namespace's drop destroys.
//! One made as a key of the realm as a whole by an earlier build is moved to
//! its graph's namespace once ([`KeyRing::move_column_key`]), its nonce-stream
//! fence with it.
//!
//! # A remote custodian is asked at a boundary, never under a store latch
//! (remediation plan M26)
//!
//! An unwrap by an external key manager is a network round trip, and in an
//! outage one that waits out its timeout. A statement may hold a store
//! latch — a span read holds every tail shard's — so a key it missed, fetched
//! there, stalled every reader and writer of the store for as long as the
//! custodian took. So:
//!
//! - **A statement's keys are resolved at its start** ([`KeyRing::resolve`]),
//!   with no latch held: a remote realm's live keys for the namespaces the
//!   statement may read are made resident — unwrapped there if they are not —
//!   and carried with the statement ([`Resolved`]), which reads them from its
//!   own copy for its whole length, whatever the cache does meanwhile — but
//!   never past a destruction: from a shred's or a drop's record on,
//!   [`KeyRing::key`] refuses a carried key it dooms as it refuses any other,
//!   and the record takes the key out of every running pass's copy. A
//!   statement's copy is its own and registered nowhere, so its start takes
//!   no ring-wide lock: it keeps a destroyed key's bytes until it ends, and
//!   is refused the key from the record on (remediation plan L-1464, the
//!   owner's option (b)). What a start past the TTL unwraps to verify the realm it
//!   carries, however little of it the cache keeps, so each key is asked for
//!   once a start.
//! - **Inside a statement or a maintenance pass nothing is fetched from a
//!   remote custodian** ([`hold_remote_unwraps`]): a key missed there is
//!   refused as [`KeyError::Pending`], at once, and the statement fails —
//!   transiently — instead of waiting. Its next start resolves the key.
//! - **A pass over every realm resolves its keys at its start too**
//!   ([`KeyRing::resolve_all_existing`]): a replica's batch, the replay of
//!   an in-memory store's log, a spill, a compaction's merge and a
//!   directory's opening carry every existing key of the remote realms
//!   whose rows they may meet, and hold remote unwraps for their length as a
//!   statement does. A pass fetches only what it does not find resident,
//!   evicts no serving tenant's key to hold it, asks the custodian of a realm
//!   it found offline again only once the TTL has passed, and nested in a
//!   statement fetches nothing. A key a remote custodian makes is held
//!   resident from the moment it is made, and put into what every running
//!   pass over its realm carries, so a pass that made it, and one already
//!   running when another thread made it — one re-sealing under a
//!   generation the rotation schedule made meanwhile — is served it,
//!   however full the cache is by the time it asks. A statement's set is
//!   registered nowhere (remediation plan L-1464), so nothing is put into
//!   it: a statement is served a key made while it runs — by it, or by
//!   another thread — from the cache, where its realm is pinned, for as long
//!   as the cache keeps it. Given up by then — its realm holding the most
//!   keys, pinned or not — it is refused to the statement as
//!   [`KeyError::Pending`], and the statement's retry resolves it at its
//!   start.
//! - **A realm with open statements is pinned**, and the cache is shared out
//!   by realm: past the bound, the realm holding the most keys gives one up
//!   — the one asking, when it would hold as many as any other — so a tenant
//!   with many generations, namespaces or column keys evicts its own, never
//!   the key of a tenant holding fewer. Among realms tied for most, one with
//!   no open statement goes first, then one whose keys are a local
//!   custodian's (in-process to unwrap again). Within the realm, a key
//!   derived from two others goes first, being remade with no custodian at
//!   all.
//! - **A realm can be kept resident** ([`KeyRing::keep_resident`]): the
//!   server's own bookmark key, whose generations a client names in every
//!   bookmark it presents — opened on the presenting session's worker, which
//!   must never wait on a network to do it.
//!
//! A local custodian answers in-process, so its keys are unwrapped wherever
//! they are missed, as before: the rule is only about a call to another
//! process. Work under no key view — a tool, a store's own keys as it opens
//! — holds no statement's latch, and resolves remote keys as it meets them.
//!
//! # A key hit takes no lock (security plan P4, remediation plan V5)
//!
//! Every sealed read asks the ring for its key, so a lock on the hit path is
//! a lock on every sealed read, and at a morsel pool's width it is where the
//! readers queue. The resident cache is a snapshot for each shard of the
//! keys, which a hit loads with no lock; its writers — a miss's admission,
//! an eviction, a destruction forgetting its keys — copy the shards they
//! change, change the copies and swap them in, one writer at a time, so a
//! writer never holds up a read of a key the cache already holds. A shard
//! holds about sixteen keys of a full cache, and the writers keep an index
//! beside the shards of what each realm holds and in what order it gives
//! keys up: so an admission copies a shard or two and looks at a few
//! entries of the index, where it copied the whole cache and walked it
//! twice, at every first key use of thousands of tenants (L-1680). The
//! order keys are evicted in is kept without a counter every hit writes:
//! each resident key holds the reading of a use clock that only the cache's
//! writers move, and a hit writes it only when the clock has moved since
//! the key's last use, so a hit on a key in steady use writes nothing
//! another thread reads. Nor does it write the count on the key itself: a
//! read of one value is lent the cache's copy ([`KeyRing::with_key`])
//! instead of handed an `Arc` of it, whose count every such read of the key
//! would write.
//!
//! # Who is told of a key made or unwrapped
//!
//! The ring does no I/O of its own, so the audit trail hears of its keys
//! through a listener ([`KeyRing::tell`], [`KeyEvents`]): each key it makes,
//! and each it unwraps through a custodian because it did not hold it —
//! "who caused this key to be used" is the question after a breach. A
//! rewrap's unwraps are not told: they open nothing, and the root rotation
//! or the binding that asked for them is on the trail as itself. Until a
//! listener is set the ring holds what it would have told, up to
//! [`KEY_EVENTS_HELD`], so a server's start, whose store opens and replays
//! its log before the trail is open, is told too; and it holds them again
//! once its listener says it is gone, for the next one — a store a program
//! hands one database after another outlives the first one's trail.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use engram_key::{Namespace, Realm};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, crash_point, sometimes};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroize;

use crate::{Dek, KeyEpoch, KeyId, KeyRng, OpenError, Sealer, Secret, StreamId};

// ─── Material and errors ────────────────────────────────────────────────────

/// A tenant key's raw bytes in flight between a custodian and a [`Dek`]. Not
/// `Clone`, no `Debug` content, zeroized on drop.
pub struct KeyMaterial([u8; 32]);

impl KeyMaterial {
    /// Wrap raw key bytes — the custodian's return value.
    pub fn new(bytes: [u8; 32]) -> KeyMaterial {
        KeyMaterial(bytes)
    }

    /// Fresh random material.
    pub fn generate(rng: &dyn KeyRng) -> Result<KeyMaterial, KeyError> {
        let mut b = [0u8; 32];
        rng.fill(&mut b).map_err(|_| KeyError::Unavailable {
            detail: "the key-material generator was unavailable".into(),
        })?;
        Ok(KeyMaterial(b))
    }

    /// The bytes, for a custodian to wrap. The single exit, like
    /// [`Secret::expose`].
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether `other` is the same key, compared in a time that does not
    /// depend on where they differ — what proves a backup's row recovers the
    /// live key itself (remediation plan M21), without the bytes leaving
    /// this type.
    pub fn same_as(&self, other: &KeyMaterial) -> bool {
        self.0.iter().zip(&other.0).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<key material>")
    }
}

/// Why a key could not be produced. A fail-closed taxonomy, deliberately in the
/// shape of the object-store seam's: anything unrecognised is `Unavailable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The key existed and was destroyed. TERMINAL: data sealed under it is
    /// shredded. Returned only on a positive record of destruction.
    Destroyed(KeyId),
    /// No key exists for this id, and none was ever destroyed.
    Unprovisioned(KeyId),
    /// The custodian or the key table could not answer. RETRYABLE; never
    /// confused with `Destroyed`.
    Unavailable {
        /// What could not answer, for the operator.
        detail: String,
    },
    /// The custodian answered, and what it returned did not authenticate.
    Refused,
    /// The operation does not exist for this key — a column sealed under a
    /// data generation, a namespace's derived key destroyed on its own, a
    /// generation past the last.
    Unsupported {
        /// Why, in one sentence.
        why: &'static str,
    },
    /// The key belongs to a realm the reading view does not name: a
    /// federated read opens only its own sources' keys.
    OutsideView(KeyId),
    /// The key is not resident, and its custodian is a call to another
    /// process: inside a statement or a maintenance pass, which may hold a
    /// store latch, it is never asked for ([`hold_remote_unwraps`]). RETRYABLE,
    /// as `Unavailable` is: the next statement resolves it at its start
    /// ([`KeyRing::resolve`]).
    Pending(KeyId),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Destroyed(id) => write!(f, "the key for {id} was destroyed"),
            KeyError::Unprovisioned(id) => write!(f, "no key exists for {id}"),
            KeyError::Unavailable { detail } => write!(f, "the key is unavailable: {detail}"),
            KeyError::Refused => write!(f, "the custodian's answer did not authenticate"),
            KeyError::Unsupported { why } => write!(f, "not supported: {why}"),
            KeyError::OutsideView(id) => write!(f, "the key for {id} belongs to a realm this read does not name"),
            KeyError::Pending(id) => write!(
                f,
                "the key for {id} is pending: it is not resident, and its custodian is remote, so it is \
                 fetched at the start of a statement or a pass, never inside one"
            ),
        }
    }
}

impl std::error::Error for KeyError {}

/// The keys a statement carries, as the ring sees them while it holds remote
/// unwraps ([`hold_remote_unwraps_carrying`]): a key the ring does not hold
/// is taken from here before it is refused as pending, so a statement never
/// misses a key it resolved at its start, whichever path asks the ring for
/// it — a write's sealer, a namespace's name hasher, a column's reader. One
/// whose destruction the ring has recorded since is refused instead
/// ([`KeyError::Destroyed`]): a shred reaches a running statement.
pub trait CarriedKeys: Send + Sync {
    /// Key `id`, if the statement resolved it.
    fn carried(&self, id: KeyId) -> Option<Arc<Dek>>;
}

thread_local! {
    /// Whether the work on this thread may hold a store latch, so that a key
    /// the ring does not hold is never fetched from a remote custodian here
    /// ([`hold_remote_unwraps`]).
    static REMOTE_UNWRAPS_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The keys the work on this thread carries, while it holds remote
    /// unwraps.
    static CARRIED: std::cell::RefCell<Option<Arc<dyn CarriedKeys>>> = const { std::cell::RefCell::new(None) };
}

/// Until the returned guard is dropped, on this thread: a key the ring does
/// not hold whose custodian is a call to another process is refused as
/// [`KeyError::Pending`], at once, instead of fetched (remediation plan
/// M26). Held for the length of a statement and of a maintenance pass —
/// work that may hold a store latch, under which a network round trip would
/// stall every reader and writer of the store. A guard puts back what it
/// found, so guards nest.
pub fn hold_remote_unwraps() -> RemoteUnwrapsHeld {
    hold(None)
}

/// [`hold_remote_unwraps`] for work that carries the keys its statement
/// resolved at its start ([`KeyRing::resolve`]): a key the ring misses is
/// taken from `keys` before it is refused.
pub fn hold_remote_unwraps_carrying(keys: Arc<dyn CarriedKeys>) -> RemoteUnwrapsHeld {
    hold(Some(keys))
}

fn hold(keys: Option<Arc<dyn CarriedKeys>>) -> RemoteUnwrapsHeld {
    let outer = REMOTE_UNWRAPS_HELD.with(|held| held.replace(true));
    let outer_keys = CARRIED.with(|c| c.replace(keys));
    RemoteUnwrapsHeld {
        outer,
        outer_keys,
        _thread: std::marker::PhantomData,
    }
}

/// See [`hold_remote_unwraps`]. Not `Send`: it puts back its own thread's
/// state.
pub struct RemoteUnwrapsHeld {
    outer: bool,
    outer_keys: Option<Arc<dyn CarriedKeys>>,
    _thread: std::marker::PhantomData<*const ()>,
}

impl Drop for RemoteUnwrapsHeld {
    fn drop(&mut self) {
        let _ = REMOTE_UNWRAPS_HELD.try_with(|held| held.set(self.outer));
        let outer_keys = self.outer_keys.take();
        let _ = CARRIED.try_with(|c| *c.borrow_mut() = outer_keys);
    }
}

/// Key `id` from what this thread's work carries, while it holds remote
/// unwraps.
fn carried_key(id: KeyId) -> Option<Arc<Dek>> {
    CARRIED
        .try_with(|c| c.borrow().as_ref().and_then(|k| k.carried(id)))
        .ok()
        .flatten()
}

impl std::fmt::Debug for RemoteUnwrapsHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemoteUnwrapsHeld")
    }
}

/// Whether this thread holds remote unwraps ([`hold_remote_unwraps`]).
fn remote_unwraps_held() -> bool {
    REMOTE_UNWRAPS_HELD.try_with(std::cell::Cell::get).unwrap_or(false)
}

// ─── Custodians ─────────────────────────────────────────────────────────────

/// A tenant key as persisted: wrapped by a custodian. Useless without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    /// Which custodian wrapped it — a row wrapped by one custodian is never
    /// handed to another.
    pub custodian: String,
    /// The custodian's own key generation that wrapped it, so a ROOT rotation
    /// can find the rows still wrapped under the previous root.
    pub root_epoch: u32,
    /// The custodian's opaque wrapping.
    pub bytes: Vec<u8>,
}

/// Holds the wrapping key and performs the wrap and the unwrap. The one thing
/// that differs between the built-in keystore and an external key manager.
pub trait Custodian: Send + Sync {
    /// A short, stable, loggable name — recorded in every [`WrappedKey`].
    fn name(&self) -> &str;
    /// The custodian's current root generation.
    fn root_epoch(&self) -> u32;
    /// Wrap `material` for `id`. The id is bound into the wrapping, so a row
    /// moved to another id does not unwrap.
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError>;
    /// Unwrap a row wrapped for `id`.
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError>;
    /// Destroy the custodian's own copy of `id`, where it holds one (an
    /// external key manager): OpenBao's per-realm Transit custodian deletes
    /// the Transit key a namespace's own key alone is wrapped by, which is
    /// what keeps a key-table backup from unwrapping that key after `DROP
    /// NAMESPACE`. Asked before the row becomes a tombstone, so the row still
    /// names the custodian, and never skipped: a row whose custodian is not
    /// configured stays doomed until a start that has it. Every other
    /// custodian configured is asked as well, since one a rewrap moved the
    /// realm off keeps what it held: asked for a key it never held, a
    /// custodian does nothing. The built-in custodian holds none: the table's
    /// tombstone is the destruction. IDEMPOTENT: a destruction a crash
    /// interrupted is asked again, so asking for what is already gone must
    /// succeed.
    fn destroy(&self, _id: KeyId) -> Result<(), KeyError> {
        Ok(())
    }
    /// After every generation of `realm` was destroyed: destroy whatever the
    /// custodian holds for the realm as a whole — an external key manager's
    /// per-realm wrapping key — so a backup of the key table taken before the
    /// shred unwraps nothing afterwards. Asked of every custodian configured,
    /// whether or not one wraps the realm's rows now, as
    /// [`destroy`](Custodian::destroy) is. IDEMPOTENT, as `destroy` is.
    fn destroy_realm(&self, _realm: Realm) -> Result<(), KeyError> {
        Ok(())
    }
    /// Whether an unwrap is a call to another process. A remote custodian's
    /// keys are resolved at statement boundaries ([`KeyRing::prepare`],
    /// [`KeyRing::resolve`]) and never fetched inside a statement
    /// ([`hold_remote_unwraps`]), so no read under a store lock waits on a
    /// network.
    fn is_remote(&self) -> bool {
        false
    }
    /// Add a new root generation, durably, and wrap under it from now on —
    /// for a custodian that holds its root itself, as the built-in keystore
    /// does. Rows wrapped under an older root keep unwrapping until
    /// [`KeyRing::rotate_root`] has rewrapped them and asked
    /// [`retire_roots_below`](Custodian::retire_roots_below). `None` for a
    /// custodian with no root to rotate here — an external key manager
    /// rotates its own.
    fn rotate_root(&self) -> Result<Option<u32>, KeyError> {
        Ok(None)
    }
    /// Forget, durably, every root generation below `epoch` — once no row
    /// is wrapped under one. Never the newest.
    fn retire_roots_below(&self, _epoch: u32) -> Result<(), KeyError> {
        Ok(())
    }
}

/// What [`KeyRing::rotate_root`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootRotated {
    /// The new root generation, now the only one.
    pub root: u32,
    /// Key rows rewrapped under it.
    pub rewrapped: usize,
}

/// What [`KeyRing::change_custodian`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodianChanged {
    /// Live key rows moved from one custodian to the other.
    pub moved: usize,
    /// Realms with a row moved.
    pub realms: usize,
}

/// The built-in custodian: one or more ROOT keys, unlocked from the keystore
/// file, wrapping tenant keys with AES-256-GCM. The newest root wraps; every
/// root it holds can unwrap, which is what makes a root rotation a rewrap of
/// the (few) tenant-key rows rather than of any tenant data.
pub struct LocalCustodian {
    roots: BTreeMap<u32, LessSafeKey>,
    rng: Arc<dyn KeyRng>,
}

/// `root_epoch:u32 ‖ nonce:12 ‖ ct:32 ‖ tag:16`.
const LOCAL_WRAP_LEN: usize = 4 + 12 + 32 + 16;

impl LocalCustodian {
    /// A custodian over `roots` (generation → root key bytes). The highest
    /// generation wraps.
    pub fn new(roots: Vec<(u32, [u8; 32])>, rng: Arc<dyn KeyRng>) -> LocalCustodian {
        let roots = roots
            .into_iter()
            .map(|(epoch, mut bytes)| {
                let k = LessSafeKey::new(
                    UnboundKey::new(&AES_256_GCM, &bytes).expect("valid key length"),
                );
                bytes.zeroize();
                (epoch, k)
            })
            .collect();
        LocalCustodian { roots, rng }
    }

    /// What a wrapping is bound to: the key's identity and the root that
    /// wrapped it. A realm's own key binds `engram-wrap-v1 ‖ realm ‖ epoch ‖
    /// root`, as it always has; a namespace's key binds its namespace too,
    /// under `engram-wrap-v2`, so a namespace's wrapped key moved to another
    /// namespace's row does not unwrap (remediation plan NEW-3).
    fn aad(id: KeyId, root_epoch: u32) -> Vec<u8> {
        let mut a = Vec::with_capacity(30);
        match id.ns {
            None => a.extend_from_slice(b"engram-wrap-v1"),
            Some(_) => a.extend_from_slice(b"engram-wrap-v2"),
        }
        a.extend_from_slice(&id.realm.0.to_be_bytes());
        if let Some(ns) = id.ns {
            a.extend_from_slice(&ns.0.to_be_bytes());
        }
        a.extend_from_slice(&id.epoch.0.to_be_bytes());
        a.extend_from_slice(&root_epoch.to_be_bytes());
        a
    }
}

impl Custodian for LocalCustodian {
    fn name(&self) -> &str {
        "keystore"
    }

    fn root_epoch(&self) -> u32 {
        self.roots.keys().next_back().copied().unwrap_or(0)
    }

    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let Some((&root_epoch, root)) = self.roots.iter().next_back() else {
            return Err(KeyError::Unavailable {
                detail: "the keystore holds no root key".into(),
            });
        };
        // A random nonce: wraps are rare (one per key generation, plus
        // rewraps), far below the 2^32 bound for random GCM nonces per key.
        let mut nonce = [0u8; 12];
        self.rng.fill(&mut nonce).map_err(|_| KeyError::Unavailable {
            detail: "the key-material generator was unavailable".into(),
        })?;
        let mut out = Vec::with_capacity(LOCAL_WRAP_LEN);
        out.extend_from_slice(&root_epoch.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(material.expose());
        let tag = root
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Self::aad(id, root_epoch)),
                &mut out[16..],
            )
            .expect("sealing cannot fail for in-memory buffers");
        out.extend_from_slice(tag.as_ref());
        Ok(WrappedKey {
            custodian: self.name().to_string(),
            root_epoch,
            bytes: out,
        })
    }

    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let b = &wrapped.bytes;
        if b.len() != LOCAL_WRAP_LEN {
            return Err(KeyError::Refused);
        }
        let root_epoch = u32::from_be_bytes(b[..4].try_into().map_err(|_| KeyError::Refused)?);
        let Some(root) = self.roots.get(&root_epoch) else {
            // The row names a root this keystore does not hold: it cannot
            // answer, which is not the same as the key being destroyed.
            return Err(KeyError::Unavailable {
                detail: format!("the keystore does not hold root generation {root_epoch}"),
            });
        };
        let nonce: [u8; 12] = b[4..16].try_into().map_err(|_| KeyError::Refused)?;
        let mut buf = b[16..].to_vec();
        let plain = root
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Self::aad(id, root_epoch)),
                &mut buf,
            )
            .map_err(|_| KeyError::Refused)?;
        if plain.len() != 32 {
            buf.zeroize();
            return Err(KeyError::Refused);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(plain);
        buf.zeroize();
        Ok(KeyMaterial(bytes))
    }
}

// ─── The key table ──────────────────────────────────────────────────────────

/// What the key table records for one `(realm, epoch)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRow {
    /// A live key, wrapped.
    Live {
        /// The wrapped key.
        wrapped: WrappedKey,
        /// When it was created, in the caller's milliseconds — what a
        /// rotation schedule measures.
        created_at_ms: u64,
    },
    /// A destroyed key: the positive record `Destroyed` requires. It carries
    /// no key material.
    Destroyed {
        /// When it was destroyed.
        destroyed_at_ms: u64,
    },
}

impl KeyRow {
    /// The row as bytes, for a durable table. A live row holds only the
    /// custodian's WRAPPING — useless without the custodian — and a tombstone
    /// holds no key material at all.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            KeyRow::Live {
                wrapped,
                created_at_ms,
            } => {
                out.push(1);
                out.extend_from_slice(&created_at_ms.to_be_bytes());
                out.extend_from_slice(&wrapped.root_epoch.to_be_bytes());
                out.extend_from_slice(&(wrapped.custodian.len() as u16).to_be_bytes());
                out.extend_from_slice(wrapped.custodian.as_bytes());
                out.extend_from_slice(&(wrapped.bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(&wrapped.bytes);
            }
            KeyRow::Destroyed { destroyed_at_ms } => {
                out.push(2);
                out.extend_from_slice(&destroyed_at_ms.to_be_bytes());
            }
        }
        out
    }

    /// Bytes from [`KeyRow::encode`]; `None` for anything else, never a
    /// partial row.
    pub fn decode(b: &[u8]) -> Option<KeyRow> {
        let u64_at = |at: usize| Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?));
        match *b.first()? {
            1 => {
                let created_at_ms = u64_at(1)?;
                let root_epoch = u32::from_be_bytes(b.get(9..13)?.try_into().ok()?);
                let cl = u16::from_be_bytes(b.get(13..15)?.try_into().ok()?) as usize;
                let custodian = String::from_utf8(b.get(15..15 + cl)?.to_vec()).ok()?;
                let at = 15 + cl;
                let bl = u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize;
                let bytes = b.get(at + 4..at + 4 + bl)?.to_vec();
                if at + 4 + bl != b.len() {
                    return None;
                }
                Some(KeyRow::Live {
                    wrapped: WrappedKey {
                        custodian,
                        root_epoch,
                        bytes,
                    },
                    created_at_ms,
                })
            }
            2 if b.len() == 9 => Some(KeyRow::Destroyed {
                destroyed_at_ms: u64_at(1)?,
            }),
            _ => None,
        }
    }
}

/// What the key table records of a realm's shred (remediation plan NEW-8),
/// written durably BEFORE any of its keys is destroyed: from then on the
/// realm is shredded, whatever a crash leaves of the work that follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShredRecord {
    /// When the shred began, in the caller's milliseconds.
    pub begun_at_ms: u64,
    /// The custodians that wrapped the realm's keys when it began — and any
    /// its completion found wrapping a live row after the listing, which is
    /// not one step with the record. A tombstone names no custodian, so once
    /// the rows are tombstones this is what says whom to ask to destroy what
    /// it holds for the realm.
    pub custodians: Vec<String>,
    /// Every generation is a tombstone and every custodian has destroyed
    /// what it holds for the realm: nothing is left to finish.
    pub complete: bool,
}

/// Where wrapped tenant keys, their tombstones and their nonce-stream fences
/// live. The store implements this under a protected KIND in the system realm;
/// [`MemoryKeyTable`] implements it for tests and the simulation.
///
/// It also records destruction BEFORE it happens (remediation plan NEW-8): a
/// realm's shred ([`KeyTable::begin_shred`]) and a single key's
/// ([`KeyTable::begin_destroy`]). A key so recorded — `doomed` — is never
/// given a live row again: [`put`](KeyTable::put) and
/// [`put_new`](KeyTable::put_new) of a live row for it are refused as
/// [`KeyError::Destroyed`], under the table's own lock, so no key is made for
/// a realm whose shred has begun; and a tombstone is never replaced by a live
/// row.
pub trait KeyTable: Send + Sync {
    /// The row for `id`, if any.
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError>;
    /// Write the row for `id`. DURABLE before it returns. A tombstone ends
    /// `id`'s recorded destruction ([`KeyTable::begin_destroy`]); a live row
    /// over a tombstone, or for a doomed key, is refused.
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError>;
    /// Write the row for `id` only if the table holds none, the look and the
    /// write one step under the table's own lock: of two callers creating
    /// one id — two first writes to a realm, two rotations — the second
    /// finds the first's row and writes nothing, so a key something was
    /// already sealed under is never replaced (remediation plan M19).
    /// `Ok(true)` when this call wrote it. DURABLE before it returns. A live
    /// row for a doomed key is refused.
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError>;
    /// Write every row of `rows`, each as [`put`](KeyTable::put) writes it
    /// and refused as `put` refuses it. DURABLE before it returns. A table
    /// kept in a file writes them in one durable write, all or none — a root
    /// rotation rewraps every row it holds, and a write per row rewrote the
    /// whole file once for each (the R4 review's F183). This one writes them
    /// in order, one at a time, and stops at the first refused.
    fn put_all(&self, rows: Vec<(KeyId, KeyRow)>) -> Result<(), KeyError> {
        for (id, row) in rows {
            self.put(id, row)?;
        }
        Ok(())
    }
    /// [`put_new`](KeyTable::put_new) of `row` for column key generation
    /// `id`, made for a column statement of the data directory `dir` —
    /// named by its canonical path — and, in the same durable write, the
    /// record that `dir` made it and its catalogue does not name it yet
    /// (L-1795). The statement commits the catalogue row that names the
    /// generation after this returns, outside the table, and settles the
    /// record once that commit has landed
    /// ([`settle_made_for`](KeyTable::settle_made_for)). A record left — the
    /// commit failed, perhaps after it landed, or the process stopped between
    /// the two — is what the next start of `dir` settles by what its own
    /// catalogue names ([`made_for`](KeyTable::made_for)); a start of another
    /// directory served with the same keys, a copy restored from a backup
    /// among them, never reads it. A tombstone for `id` ends its record. A
    /// table that keeps no such record writes the row alone, and a generation
    /// whose commit did not land is then left live, named by nothing.
    fn put_new_made_for(&self, id: KeyId, row: KeyRow, dir: &str) -> Result<bool, KeyError> {
        let _ = dir;
        self.put_new(id, row)
    }
    /// End the record of each of `ids` that it was made for a data directory
    /// whose catalogue did not yet name it
    /// ([`put_new_made_for`](KeyTable::put_new_made_for)): the commit that
    /// names it landed. DURABLE before it returns. One with no record is
    /// passed over.
    fn settle_made_for(&self, ids: &[KeyId]) -> Result<(), KeyError> {
        let _ = ids;
        Ok(())
    }
    /// Every live key, ascending, none of them doomed, whose record says it
    /// was made for the data directory `dir` and is not settled
    /// ([`put_new_made_for`](KeyTable::put_new_made_for)).
    fn made_for(&self, dir: &str) -> Result<Vec<KeyId>, KeyError> {
        let _ = dir;
        Ok(Vec::new())
    }
    /// Record that `realm` is being shredded. DURABLE before it returns, and
    /// called before any of its keys is destroyed. A realm already recorded
    /// keeps its record, with `record`'s custodians added to it.
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError>;
    /// Record `realm`'s shred finished. DURABLE before it returns.
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError>;
    /// Every shred recorded, finished or not.
    fn shreds(&self) -> Result<BTreeMap<Realm, ShredRecord>, KeyError>;
    /// Record that each of `ids` is being destroyed — a column key's drop,
    /// every generation in one write. DURABLE before it returns, and called
    /// before any of them is destroyed; a tombstone for one ends its record.
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError>;
    /// Every key whose destruction is recorded and is not yet a tombstone.
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError>;
    /// Whether `id` is doomed: its realm's shred is recorded, or its own
    /// destruction is. A tombstone is not doomed; it is destroyed.
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError>;
    /// Every epoch recorded for `realm`'s own keys, ascending: its data
    /// generations, its stable key and its column keys of the realm as a
    /// whole — not its namespaces' keys ([`KeyId::namespace`]) nor their
    /// graphs' column keys ([`KeyId::column`]).
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError>;
    /// Every key recorded for `realm`, ascending: its own and its
    /// namespaces'. What a shred destroys, and what a rewrap and a remote
    /// custodian's verification reach.
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError>;
    /// Every realm with any recorded key.
    fn realms(&self) -> Result<Vec<Realm>, KeyError>;
    /// Durably advance the nonce-stream fence for `id` by `n` and return the
    /// streams now reserved. The fence is persisted BEFORE this returns, so no
    /// stream in the range is ever handed out again — by this process after a
    /// crash, or by any other process over the same table.
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError>;
    /// Whether the table was found restored from an older copy, with its
    /// fences rewound, and the restore has not been settled: every live realm
    /// must move to a fresh generation before anything is sealed
    /// ([`KeyRing::settle_restore`]). A table that cannot be restored under
    /// its process — one in memory — never is.
    fn restored(&self) -> bool {
        false
    }
    /// Record that every live realm has been rotated since the restore
    /// [`restored`](KeyTable::restored) reported. DURABLE before it returns.
    fn settle_restore(&self) -> Result<(), KeyError> {
        Ok(())
    }
    /// Whether the nonce-stream fence of `id` was closed when the table was
    /// found restored from an older copy: nothing more is sealed under `id`,
    /// and what was sealed under it keeps opening. It stays closed after the
    /// restore is settled — a data generation is moved past at that boot, a
    /// column key's is left until the key is rotated. A table that cannot be
    /// restored under its process — one in memory — closes none.
    fn fence_closed(&self, id: KeyId) -> Result<bool, KeyError> {
        let _ = id;
        Ok(false)
    }
    /// Give back this process's hold on the table, once nothing that writes
    /// it runs — a database's close — so another may open it. Later writes
    /// are refused. A table that holds nothing does nothing.
    fn release(&self) {}
    /// Record that the data directory `dir` — named by its canonical path —
    /// is encrypted at rest (remediation plan L6). The directory carries a
    /// marker that says so, and anyone who can write the directory can
    /// delete it; this record is kept beside the keys, where a writer to the
    /// directory alone cannot. DURABLE before it returns. Never forgotten:
    /// a directory once encrypted is served only encrypted.
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError>;
    /// Every data directory recorded encrypted at rest.
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError>;
    /// Record that the opt-in of the data directory `dir` — its canonical
    /// path — to encryption at rest has begun (remediation plan L6): its
    /// store is about to adopt what the directory holds, and from then on its
    /// files show what a store sealed at rest writes, before its marker is
    /// written and [`record_sealed_directory`](KeyTable::record_sealed_directory)
    /// records it. The boot after a crash between the two finds the opt-in
    /// begun, and opts the directory in again rather than refuse it as one
    /// whose marker was deleted. DURABLE before it returns. Cleared by the
    /// record that the directory is encrypted. Kept in the table alone: a
    /// table put back from before it has lost it, and the directory is
    /// refused, which is the safe way to be wrong.
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError>;
    /// Every data directory whose opt-in has begun and is not yet recorded
    /// encrypted.
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError>;
    /// The file the table is kept in, when it is kept in one: how a backup's
    /// table is told from the live table it is proven against, so the live
    /// table is never taken for its own backup (remediation plan M21). A
    /// table in memory has none.
    fn file(&self) -> Option<&std::path::Path> {
        None
    }
    /// Whether column generation `id`, which the table holds no row of, was
    /// LOST by a restore — made after the copy the table was put back from —
    /// as against never made (remediation plan L-1406): the table records
    /// what each restore it was found after lost. A table that cannot be
    /// restored under its process — one in memory — lost none.
    fn lost(&self, id: KeyId) -> Result<bool, KeyError> {
        let _ = id;
        Ok(false)
    }
    /// Move the key `from` to the id `to`, in one durable write (remediation
    /// plan L-864): `row` — the same key, wrapped for `to` — becomes `to`'s
    /// row, `to` takes `from`'s nonce-stream fence, and whether it was closed,
    /// so no stream handed out under the key is handed out again under its
    /// new id, and `from`'s row and fence are removed — not tombstoned: the
    /// key is not destroyed, and a ledger that recorded it destroyed would
    /// destroy it in a table put back from before the move. `Ok(false)`,
    /// writing nothing, when `to` holds a row already or `from` holds none.
    /// Refused as [`KeyError::Destroyed`] when `from` is doomed or a
    /// tombstone, or a live row for `to` would be: a key whose destruction
    /// is recorded is not moved, it is destroyed. A table that cannot move a
    /// key refuses it as unsupported.
    fn move_key(&self, from: KeyId, to: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        let _ = (from, to, row);
        Err(KeyError::Unsupported {
            why: "this key table cannot move a key to another identity",
        })
    }
}

/// [`KeyTable::move_key`] over a table's rows, fences and closed fences, as
/// both tables in this tree keep them: what to write, or why not. `Ok(false)`
/// for nothing to move.
#[allow(clippy::too_many_arguments)]
pub fn move_key_in(
    rows: &mut BTreeMap<KeyId, KeyRow>,
    fences: &mut BTreeMap<KeyId, u32>,
    closed: Option<&mut BTreeSet<KeyId>>,
    shreds: &BTreeMap<Realm, ShredRecord>,
    doomed: &BTreeMap<KeyId, u64>,
    from: KeyId,
    to: KeyId,
    row: KeyRow,
) -> Result<bool, KeyError> {
    if rows.contains_key(&to) {
        return Ok(false);
    }
    match rows.get(&from) {
        None => return Ok(false),
        Some(KeyRow::Destroyed { .. }) => return Err(KeyError::Destroyed(from)),
        Some(KeyRow::Live { .. }) => {}
    }
    if doomed.contains_key(&from) || shreds.contains_key(&from.realm) {
        return Err(KeyError::Destroyed(from));
    }
    if matches!(row, KeyRow::Live { .. }) {
        if let Some(e) = live_row_refused(to, None, shreds, doomed) {
            return Err(e);
        }
    }
    rows.remove(&from);
    rows.insert(to, row);
    if let Some(fence) = fences.remove(&from) {
        let at = fences.entry(to).or_insert(0);
        *at = (*at).max(fence);
    }
    if let Some(closed) = closed {
        if closed.remove(&from) {
            closed.insert(to);
        }
    }
    Ok(true)
}

/// An in-memory [`KeyTable`]. Not durable: correct where nothing sealed under
/// its keys outlives it.
#[derive(Default)]
pub struct MemoryKeyTable {
    rows: Mutex<MemoryRows>,
    fences: Mutex<BTreeMap<KeyId, u32>>,
    /// Test seam: when set, every call answers `Unavailable`.
    offline: std::sync::atomic::AtomicBool,
}

/// The rows and the recorded destructions, under one lock: a live row is
/// refused for a doomed key in the same step that would write it.
#[derive(Default)]
struct MemoryRows {
    rows: BTreeMap<KeyId, KeyRow>,
    shreds: BTreeMap<Realm, ShredRecord>,
    doomed: BTreeMap<KeyId, u64>,
    sealed_dirs: BTreeSet<String>,
    opt_ins: BTreeSet<String>,
    /// Each column key generation made for a data directory whose catalogue
    /// does not name it yet, and the directory ([`KeyTable::put_new_made_for`]).
    made_for: BTreeMap<KeyId, String>,
}

/// Whether a live row may be written for `id` over `existing`: never over a
/// tombstone, and never for a key whose destruction is recorded — the one
/// rule every [`KeyTable`] applies, under its own lock.
pub fn live_row_refused(
    id: KeyId,
    existing: Option<&KeyRow>,
    shreds: &BTreeMap<Realm, ShredRecord>,
    doomed: &BTreeMap<KeyId, u64>,
) -> Option<KeyError> {
    let tombstoned = matches!(existing, Some(KeyRow::Destroyed { .. }));
    (tombstoned || shreds.contains_key(&id.realm) || doomed.contains_key(&id)).then_some(KeyError::Destroyed(id))
}

/// [`ShredRecord`] `add` merged into the record `realm` may already hold: its
/// custodians added, nothing else changed.
pub fn merge_shred(shreds: &mut BTreeMap<Realm, ShredRecord>, realm: Realm, add: ShredRecord) {
    match shreds.get_mut(&realm) {
        Some(r) => {
            for c in add.custodians {
                if !r.custodians.contains(&c) {
                    r.custodians.push(c);
                }
            }
        }
        None => {
            shreds.insert(realm, add);
        }
    }
}

impl MemoryKeyTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Make every call answer `Unavailable` (or restore it) — how a test
    /// proves an unanswerable table is never read as a destroyed key.
    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Relaxed);
    }

    fn check(&self) -> Result<(), KeyError> {
        if self.offline.load(Ordering::Relaxed) {
            Err(KeyError::Unavailable {
                detail: "the key table is offline".into(),
            })
        } else {
            Ok(())
        }
    }
}

impl MemoryKeyTable {
    fn rows(&self) -> std::sync::MutexGuard<'_, MemoryRows> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// [`KeyTable::put_new`], and, for a live row made for the data
    /// directory `made_for`, its record ([`KeyTable::put_new_made_for`]) in
    /// the same step.
    fn put_new_recorded(&self, id: KeyId, row: KeyRow, made_for: Option<&str>) -> Result<bool, KeyError> {
        self.check()?;
        let mut m = self.rows();
        let m = &mut *m;
        if m.rows.contains_key(&id) {
            return Ok(false);
        }
        let live = matches!(row, KeyRow::Live { .. });
        if live {
            if let Some(e) = live_row_refused(id, None, &m.shreds, &m.doomed) {
                return Err(e);
            }
        }
        m.rows.insert(id, row);
        if let (true, Some(dir)) = (live, made_for) {
            m.made_for.insert(id, dir.to_string());
        }
        Ok(true)
    }
}

impl KeyTable for MemoryKeyTable {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.check()?;
        Ok(self.rows().rows.get(&id).cloned())
    }

    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.check()?;
        let mut m = self.rows();
        let m = &mut *m;
        if matches!(row, KeyRow::Live { .. }) {
            if let Some(e) = live_row_refused(id, m.rows.get(&id), &m.shreds, &m.doomed) {
                return Err(e);
            }
        } else {
            m.doomed.remove(&id);
            m.made_for.remove(&id);
        }
        m.rows.insert(id, row);
        Ok(())
    }

    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.put_new_recorded(id, row, None)
    }

    fn put_new_made_for(&self, id: KeyId, row: KeyRow, dir: &str) -> Result<bool, KeyError> {
        self.put_new_recorded(id, row, Some(dir))
    }

    fn settle_made_for(&self, ids: &[KeyId]) -> Result<(), KeyError> {
        self.check()?;
        let mut m = self.rows();
        for id in ids {
            m.made_for.remove(id);
        }
        Ok(())
    }

    fn made_for(&self, dir: &str) -> Result<Vec<KeyId>, KeyError> {
        self.check()?;
        let m = self.rows();
        Ok(m.made_for
            .iter()
            .filter(|(id, d)| {
                d.as_str() == dir
                    && matches!(m.rows.get(id), Some(KeyRow::Live { .. }))
                    && live_row_refused(**id, None, &m.shreds, &m.doomed).is_none()
            })
            .map(|(id, _)| *id)
            .collect())
    }

    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.check()?;
        merge_shred(&mut self.rows().shreds, realm, record);
        Ok(())
    }

    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.check()?;
        if let Some(r) = self.rows().shreds.get_mut(&realm) {
            r.complete = true;
        }
        Ok(())
    }

    fn shreds(&self) -> Result<BTreeMap<Realm, ShredRecord>, KeyError> {
        self.check()?;
        Ok(self.rows().shreds.clone())
    }

    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.check()?;
        let mut m = self.rows();
        for id in ids {
            if !matches!(m.rows.get(id), Some(KeyRow::Destroyed { .. })) {
                m.doomed.entry(*id).or_insert(at_ms);
            }
        }
        Ok(())
    }

    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.check()?;
        Ok(self.rows().doomed.keys().copied().collect())
    }

    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.check()?;
        let m = self.rows();
        Ok(m.doomed.contains_key(&id)
            || (m.shreds.contains_key(&id.realm) && !matches!(m.rows.get(&id), Some(KeyRow::Destroyed { .. }))))
    }

    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.check()?;
        Ok(self.rows().rows.range(KeyId::own_keys_of(realm)).map(|(id, _)| id.epoch).collect())
    }

    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.check()?;
        Ok(self.rows().rows.range(KeyId::every_key_of(realm)).map(|(id, _)| *id).collect())
    }

    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.check()?;
        let mut v: Vec<Realm> = self.rows().rows.keys().map(|id| id.realm).collect();
        v.dedup();
        Ok(v)
    }

    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        self.check()?;
        let mut f = self.fences.lock().unwrap_or_else(|e| e.into_inner());
        let start = f.get(&id).copied().unwrap_or(0);
        let end = start.checked_add(n).ok_or(KeyError::Unavailable {
            detail: format!("every nonce stream under {id} has been reserved"),
        })?;
        f.insert(id, end);
        Ok(start..end)
    }

    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.check()?;
        let mut rows = self.rows();
        rows.sealed_dirs.insert(dir.to_string());
        rows.opt_ins.remove(dir);
        Ok(())
    }

    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.check()?;
        Ok(self.rows().sealed_dirs.clone())
    }

    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.check()?;
        self.rows().opt_ins.insert(dir.to_string());
        Ok(())
    }

    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.check()?;
        Ok(self.rows().opt_ins.clone())
    }

    fn move_key(&self, from: KeyId, to: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.check()?;
        // The rows' lock, then the fences': the one order any call takes
        // both in.
        let mut m = self.rows();
        let m = &mut *m;
        let mut f = self.fences.lock().unwrap_or_else(|e| e.into_inner());
        move_key_in(&mut m.rows, &mut f, None, &m.shreds, &m.doomed, from, to, row)
    }
}

// ─── The ring ───────────────────────────────────────────────────────────────

/// Tuning for a [`KeyRing`].
#[derive(Debug, Clone, Copy)]
pub struct KeyRingConfig {
    /// Keys held unwrapped at once; past it, a key of the realm holding the
    /// most is evicted — each realm's share (see the module docs). Bounds
    /// what a memory dump of the process could yield.
    pub max_resident: usize,
    /// Nonce streams reserved per table round trip. Larger costs fewer durable
    /// writes; every unused stream in a block is simply skipped after a crash.
    pub stream_block: u32,
    /// How long a remote custodian's answer is trusted before the next
    /// statement that opens the key asks again — the realm's own keys at
    /// each statement's start, a namespace's own key at the start of a
    /// statement that reads the namespace: the bound on how long a key the
    /// custodian withdrew — a customer revoking this server's access — keeps
    /// serving.
    pub remote_ttl_ms: u64,
}

impl Default for KeyRingConfig {
    fn default() -> Self {
        KeyRingConfig {
            max_resident: 1024,
            stream_block: 64,
            remote_ttl_ms: 300_000,
        }
    }
}

/// What opening an envelope through the ring produced.
#[derive(Debug)]
pub enum OpenOutcome {
    /// The plaintext.
    Opened(Secret),
    /// The key the envelope names was destroyed: the value is shredded. The
    /// INTENDED, operator-visible result of a shred — distinct from a corrupt
    /// envelope, so a shredded tenant does not look like an integrity
    /// incident, and a shred is observable.
    Shredded(KeyId),
    /// The envelope did not authenticate under its key: tampered, truncated,
    /// or not an envelope. The one refusal of [`crate::open`].
    Refused,
}

struct Resident {
    dek: Arc<Dek>,
    /// The use clock's reading at its last use ([`KeyRing::touch`]).
    last_used: AtomicU64,
    /// Unwrapped by a remote custodian — or derived from a key that was: to
    /// have it again is a network round trip at a statement's start, so a
    /// local key of a realm tied for the most goes before it.
    remote: bool,
}

/// One shard of the resident cache: its keys, each with its entry.
type ResidentShard = BTreeMap<KeyId, Arc<Resident>>;

/// About how many keys of a full resident cache one of its shards holds
/// (L-1680): what an admission copies of the cache, beside what its index
/// looks at.
const KEYS_A_SHARD: usize = 16;

/// The most shards the resident cache is split into: 4,096, which holds
/// 65,536 keys at [`KEYS_A_SHARD`] a shard.
const MAX_RESIDENT_SHARDS: usize = 4096;

/// What the resident cache's writers keep beside its shards, under its writer
/// lock (L-1680): every resident key, each realm's keys in the order it gives
/// them up, and the realms by how many keys each holds — so an admission
/// finds the key to give up without walking the cache, where it walked the
/// whole of it twice. Recency is kept as a writer last read it: a lower
/// bound, since a hit only ever raises a key's use ([`KeyRing::touch`]) and
/// the use clock moves only under this lock. So the oldest recorded is read
/// again, and put back where its use now puts it, until the oldest recorded
/// is the oldest there is: the order a walk of every key would find, at the
/// cost of the keys used since they were last looked at.
#[derive(Default)]
struct ResidentIndex {
    keys: BTreeMap<KeyId, Indexed>,
    realms: BTreeMap<Realm, RealmHeld>,
    /// The realms holding each count of resident keys, kept realms aside
    /// ([`KeyRing::keep_resident`]): each realm's share of the cache.
    shares: BTreeMap<usize, Tied>,
}

/// A resident key in the index: its entry, and its place in its realm's
/// order ([`RealmHeld::order`]).
struct Indexed {
    resident: Arc<Resident>,
    /// Not derived, a remote custodian's, and its use as last recorded.
    rank: (bool, bool, u64),
}

/// A realm's resident keys.
struct RealmHeld {
    /// In the order the realm gives them up: a derived key first — remade
    /// from the two it comes from with no custodian at all — then a local
    /// custodian's, then the least recently used, then in key order.
    order: BTreeSet<(bool, bool, u64, KeyId)>,
    /// How many of them a remote custodian's.
    remote: usize,
    /// Its oldest key's use as last recorded, a lower bound: its place among
    /// the realms holding as many keys as it.
    stamp: u64,
    /// Kept resident: counted towards no share.
    kept: bool,
}

/// The realms holding one count of keys, by their oldest key's use as last
/// recorded, then by realm: those whose keys are all a local custodian's
/// apart from those holding a remote custodian's.
#[derive(Default)]
struct Tied {
    local: BTreeSet<(u64, Realm)>,
    remote: BTreeSet<(u64, Realm)>,
}

impl Tied {
    fn set(&mut self, remote: bool) -> &mut BTreeSet<(u64, Realm)> {
        if remote { &mut self.remote } else { &mut self.local }
    }

    fn len(&self) -> usize {
        self.local.len() + self.remote.len()
    }

    fn is_empty(&self) -> bool {
        self.local.is_empty() && self.remote.is_empty()
    }
}

impl ResidentIndex {
    fn len(&self) -> usize {
        self.keys.len()
    }

    /// Take `realm` out of its share, before its count or recency changes.
    fn unshare(&mut self, realm: Realm) {
        let Some(h) = self.realms.get(&realm).filter(|h| !h.kept) else {
            return;
        };
        let count = h.order.len();
        if let Some(t) = self.shares.get_mut(&count) {
            t.set(h.remote > 0).remove(&(h.stamp, realm));
            if t.is_empty() {
                self.shares.remove(&count);
            }
        }
    }

    /// Put `realm` in the share its count and recency now say.
    fn share(&mut self, realm: Realm) {
        let Some(h) = self.realms.get(&realm).filter(|h| !h.kept && !h.order.is_empty()) else {
            return;
        };
        self.shares.entry(h.order.len()).or_default().set(h.remote > 0).insert((h.stamp, realm));
    }

    /// Hold `resident` as key `id`'s entry, in place of any it had: `kept`,
    /// its realm is kept resident.
    fn insert(&mut self, id: KeyId, resident: Arc<Resident>, kept: bool) {
        self.remove(id);
        let used = resident.last_used.load(Ordering::Relaxed);
        let rank = (!id.is_derived(), resident.remote, used);
        self.unshare(id.realm);
        let h = self.realms.entry(id.realm).or_insert_with(|| RealmHeld {
            order: BTreeSet::new(),
            remote: 0,
            stamp: used,
            kept,
        });
        h.order.insert((rank.0, rank.1, rank.2, id));
        h.remote += usize::from(resident.remote);
        h.stamp = h.stamp.min(used);
        self.keys.insert(id, Indexed { resident, rank });
        self.share(id.realm);
    }

    /// Let key `id`'s entry go.
    fn remove(&mut self, id: KeyId) {
        let Some(gone) = self.keys.remove(&id) else {
            return;
        };
        self.unshare(id.realm);
        let Some(h) = self.realms.get_mut(&id.realm) else {
            return;
        };
        h.order.remove(&(gone.rank.0, gone.rank.1, gone.rank.2, id));
        h.remote -= usize::from(gone.resident.remote);
        if h.order.is_empty() {
            self.realms.remove(&id.realm);
        } else {
            self.share(id.realm);
        }
    }

    /// Count `realm` towards no share from now on.
    fn keep(&mut self, realm: Realm) {
        self.unshare(realm);
        if let Some(h) = self.realms.get_mut(&realm) {
            h.kept = true;
        }
    }

    /// The key `realm` gives up: the first of its order, once the first's
    /// recorded use is its use now — each key used since it was recorded put
    /// back where its use now puts it. `walked` counts the keys looked at.
    fn realm_victim(&mut self, realm: Realm, walked: &mut u64) -> Option<KeyId> {
        loop {
            let h = self.realms.get_mut(&realm)?;
            let &(derived, remote, recorded, id) = h.order.first()?;
            *walked += 1;
            let k = self.keys.get_mut(&id)?;
            let used = k.resident.last_used.load(Ordering::Relaxed);
            if used <= recorded {
                return Some(id);
            }
            h.order.remove(&(derived, remote, recorded, id));
            h.order.insert((derived, remote, used, id));
            k.rank.2 = used;
        }
    }

    /// The use of `realm`'s oldest key now. `walked` counts its keys.
    fn oldest_use(&self, realm: Realm, walked: &mut u64) -> u64 {
        let Some(h) = self.realms.get(&realm) else {
            return u64::MAX;
        };
        *walked += h.order.len() as u64;
        h.order
            .iter()
            .filter_map(|(.., id)| self.keys.get(id))
            .map(|k| k.resident.last_used.load(Ordering::Relaxed))
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Of the realms holding `count` keys whose keys are all a local
    /// custodian's — or, `remote`, those holding a remote custodian's — the
    /// one whose oldest key was used longest ago, then the lowest: `asking`
    /// aside, and with `pinned`, every realm with an open statement too. Each
    /// realm whose keys were used since its recency was recorded is put back
    /// where its oldest use now puts it.
    fn oldest_in(
        &mut self,
        count: usize,
        remote: bool,
        asking: Realm,
        pinned: Option<&BTreeMap<Realm, usize>>,
        walked: &mut u64,
    ) -> Option<Realm> {
        use std::ops::Bound;
        let mut from: Bound<(u64, Realm)> = Bound::Unbounded;
        loop {
            let &(recorded, r) = self.shares.get_mut(&count)?.set(remote).range((from, Bound::Unbounded)).next()?;
            *walked += 1;
            if r == asking || pinned.is_some_and(|p| p.contains_key(&r)) {
                from = Bound::Excluded((recorded, r));
                continue;
            }
            let used = self.oldest_use(r, walked);
            if used <= recorded {
                return Some(r);
            }
            let set = self.shares.get_mut(&count)?.set(remote);
            set.remove(&(recorded, r));
            set.insert((used, r));
            if let Some(h) = self.realms.get_mut(&r) {
                h.stamp = used;
            }
        }
    }

    /// The key to give up, the cache being full, for one more of `realm`'s
    /// ([`KeyRing::victim`]), and whether another realm gives it up.
    fn victim(&mut self, realm: Realm, pinned: &BTreeMap<Realm, usize>, walked: &mut u64) -> Option<(KeyId, bool)> {
        let asking = self.realms.get(&realm).filter(|h| !h.kept).map_or(0, |h| h.order.len());
        // The most any other realm holds: the largest share with a realm in
        // it besides `realm`.
        let most = self
            .shares
            .iter()
            .rev()
            .find(|(count, t)| t.len() > usize::from(asking > 0 && **count == asking))
            .map_or(0, |(count, _)| *count);
        let from = if asking > 0 && asking + 1 >= most {
            Some(realm)
        } else if most > 0 {
            // Of those tied for the most: one with no open statement first,
            // then one whose keys are all a local custodian's, then the one
            // whose oldest key was used longest ago, then the lowest realm.
            [true, false]
                .into_iter()
                .flat_map(|unpinned| [(unpinned, false), (unpinned, true)])
                .find_map(|(unpinned, remote)| self.oldest_in(most, remote, realm, unpinned.then_some(pinned), walked))
        } else {
            None
        };
        if let Some(r) = from {
            return self.realm_victim(r, walked).map(|k| (k, r != realm));
        }
        // Only kept realms' keys are resident: the bound holds anyway. The
        // first in every realm's order goes.
        let realms: Vec<Realm> = self.realms.keys().copied().collect();
        let mut first: Option<(bool, bool, u64, KeyId)> = None;
        for r in realms {
            if let Some(k) = self.realm_victim(r, walked) {
                let rank = self.keys.get(&k).map(|i| i.rank)?;
                let at = (rank.0, rank.1, rank.2, k);
                if first.is_none_or(|f| at < f) {
                    first = Some(at);
                }
            }
        }
        first.map(|(.., k)| (k, false))
    }
}

struct StreamPool {
    next: u32,
    end: u32,
}

/// A realm's STABLE key: never rotated, destroyed only with the realm. For
/// what must be recomputed identically across rotations — a store's
/// integrity key (the system realm's), the audit trail's beacons. A rotation
/// moves every data generation on and leaves this one; a shred destroys it
/// with the rest.
///
/// A namespace's own key ([`KeyId::namespace`]) is this generation with the
/// namespace named: stable in the same way, so a keyed schema name, found by
/// recomputing its hash under it, never changes under a rotation; destroyed
/// by `DROP NAMESPACE` or with its realm.
pub const STABLE_EPOCH: KeyEpoch = KeyEpoch(u32::MAX);

/// The generations COLUMN keys take (security plan §6.5): the high half of the
/// space, below [`STABLE_EPOCH`].
///
/// A column key is the ring's key like any other — random, wrapped by the
/// realm's custodian, recorded in the key table, destroyed with the realm —
/// and it is not a data generation: no write seals a row under it, no rotation
/// moves it on, and destroying one shreds one column, not the realm.
///
/// It is wrapped by the CUSTODIAN, not by the tenant key. A key wrapped under
/// the tenant key opens for whoever holds the tenant key, which is exactly who
/// an encrypted column must stay closed to: a replica, backup or
/// change-data-capture consumer handed the tenant key to read the data.
pub const COLUMN_EPOCHS: std::ops::Range<u32> = 0x8000_0000..u32::MAX;

/// Whether `epoch` is a column key's.
pub fn is_column_epoch(epoch: KeyEpoch) -> bool {
    COLUMN_EPOCHS.contains(&epoch.0)
}

/// Tenant keys, their custodians, and their lifecycle. See the module docs.
pub struct KeyRing {
    default_custodian: Arc<dyn Custodian>,
    /// Realms bound to a custodian of their own — customer-held keys.
    bound: RwLock<BTreeMap<Realm, Arc<dyn Custodian>>>,
    /// Every other custodian this server is configured with, by name, so a
    /// row wrapped by one unwraps whether or not a realm is bound to it now.
    registered: RwLock<BTreeMap<String, Arc<dyn Custodian>>>,
    /// Remote realms: when their custodian last answered for the realm's own
    /// keys (`None`) and for each namespace's own key, in the caller's
    /// milliseconds — each asked again apart from the others, at the start
    /// of a statement that reads it ([`KeyRing::resolve`]).
    verified: RwLock<BTreeMap<(Realm, Option<Namespace>), u64>>,
    /// Remote realms whose custodian refused or could not answer at the last
    /// statement boundary, or at a pass's start — for the realm's own keys
    /// (`None`), or for one namespace's own key, keyed as `verified` is: the
    /// scope refused to every statement that reads it until the custodian
    /// answers for it again, the realm's own keys refusing every statement
    /// of the realm. Each with when it was last found so, in the caller's
    /// milliseconds: a pass over every realm asks it again only once the TTL
    /// has passed since ([`KeyRing::resolve_all_existing`]).
    offline: RwLock<BTreeMap<(Realm, Option<Namespace>), u64>>,
    table: Arc<dyn KeyTable>,
    rng: Arc<dyn KeyRng>,
    cfg: KeyRingConfig,
    /// The keys held unwrapped: one snapshot for each shard of the keys
    /// ([`KeyRing::shard_of`]), each a hit loads with no lock and a writer —
    /// [`KeyRing::admit`], an eviction — replaces whole (see the module
    /// docs). A writer copies the shards it changes and no other (L-1680):
    /// about [`KEYS_A_SHARD`] keys each, where one map of the whole cache
    /// would be copied at every admission.
    resident: Box<[ArcSwap<ResidentShard>]>,
    /// How many bits of a key's hash name its shard: `resident` holds two
    /// to this many shards.
    resident_bits: u32,
    /// The cache's index ([`ResidentIndex`]), held by every writer of
    /// `resident` from its load of a snapshot to its swap, so no writer's
    /// change is lost to another's. A reader never takes it.
    resident_writer: Mutex<ResidentIndex>,
    /// What this process has recorded doomed since it opened the table — a
    /// realm or one key — read under the resident cache's writer lock by
    /// [`KeyRing::admit`], so a key unwrapped by a read that raced the record
    /// is never admitted after the record's eviction. Records an earlier
    /// process made are the table's, read on a miss.
    dooming: RwLock<std::collections::BTreeSet<Doomed>>,
    /// Whether `dooming` has ever held anything: set under its writer lock,
    /// so a set of carried keys registered with nothing ever doomed reads no
    /// lock to learn it has nothing to take out ([`KeyRing::carried_set`]).
    anything_doomed: std::sync::atomic::AtomicBool,
    /// Each key's pool of nonce streams, each under a lock of its own: a
    /// reservation is a durable key-table write — over a witnessed table, a
    /// synced write on the data volume too — and holds only its own key's
    /// pool, so a sealer of a key with streams left in its pool waits on no
    /// other key's reservation. One that needs a block of its own still
    /// waits for the key table: a table writes one change at a time, a
    /// [`KeyTable`] in a file across the whole of its durable write.
    streams: Mutex<BTreeMap<KeyId, Arc<Mutex<StreamPool>>>>,
    /// The resident cache's use clock: moved by each admission, under the
    /// writer lock, and only read by a hit ([`KeyRing::touch`]).
    use_clock: AtomicU64,
    /// See [`KeyRing::key_changes`].
    changes: AtomicU64,
    /// Whether any realm's keys can be a remote custodian's — the default
    /// custodian is remote, or a remote one was registered or bound. While
    /// none is, a statement's start resolves nothing: one atomic load.
    any_remote: std::sync::atomic::AtomicBool,
    /// Realms with open statements, and how many ([`KeyRing::resolve`]):
    /// among realms tied for the most resident keys, an unpinned one gives a
    /// key up first.
    pinned: Arc<Mutex<BTreeMap<Realm, usize>>>,
    /// Realms whose keys are never evicted to make room
    /// ([`KeyRing::keep_resident`]).
    kept: RwLock<std::collections::BTreeSet<Realm>>,
    /// Each realm's live keys as last listed from the table: a statement's
    /// start reads the list, and lists again only after a key was made or
    /// destroyed.
    listed: RwLock<BTreeMap<Realm, Listing>>,
    /// Held to read across every wrap and the write of its row, and to write
    /// across a root rotation ([`KeyRing::rotate_root`]): a key wrapped under
    /// the old root and written after the rotation's pass had looked at its
    /// realm would be left under a root that is then forgotten. An unwrap is
    /// not ordered by it: one that finds the root its row named forgotten
    /// reads the row again (`unwrap_row`).
    wrapping: RwLock<()>,
    /// The realms whose keys are being made or moved ([`KeyRing::making`],
    /// [`KeyRing::move_realm`]; L-1708): a key's making reads its realm's
    /// custodian, wraps the key and writes its row under the realm's making
    /// hold, and a move holds the realm from its change of custodian to the
    /// end of its rewrap, or its putting back. So a key made while a realm
    /// moves is made before the move, and rewrapped with the rest, or after
    /// it, by the custodian the realm moved to: read before the move and
    /// written after its rewrap listed the realm's keys, it stayed under the
    /// custodian the move took the realm off. Only realms with work under way
    /// are kept, so it is as small as that work however many tenants there
    /// are.
    moves: Mutex<BTreeMap<Realm, RealmMove>>,
    /// Woken as a key's making, or a move, lets its realm go.
    moved: std::sync::Condvar,
    /// Who is told of each key made or unwrapped ([`KeyRing::tell`]).
    listener: Mutex<Listener>,
    /// The minute keys were last named in, and how many of them
    /// ([`KeyRing::copies_lack`]).
    named: Mutex<(u64, u32)>,
    /// How many live keys no copy known of holds, counted once: at which
    /// [`KeyRing::key_changes`], and of which copy's proof
    /// ([`KeyRing::keys_no_copy_holds`]).
    newer: Mutex<Option<(u64, [u8; 32], u64)>>,
    /// Every set of keys this ring has handed a running pass ([`Resolved`]),
    /// so a destruction takes its keys out of each
    /// ([`KeyRing::forget_carried`]) and a remote custodian's key made
    /// meanwhile goes into each that may open it
    /// ([`KeyRing::carry_made`]). Those dropped since are let go of as the
    /// list grows. A statement's set is not among them (remediation plan
    /// L-1464).
    carrying: Mutex<Carrying>,
    /// Realms a failed move of their keys left with their current generation
    /// under a custodian other than the one they are bound to — its put-back
    /// could not move that generation back (L-1793) — each with what a
    /// statement's start is refused with. A start unwraps each key through
    /// the custodian its row names, so the custodian the realm is bound to
    /// is not asked, and its refusal would not take the realm offline: such
    /// a realm is refused until a move of its keys runs to its end
    /// ([`KeyRing::move_realm`]). Held in memory only: a restart binds the
    /// realm by its current generation ([`KeyRing::adopt_bindings`]).
    moved_off: RwLock<BTreeMap<Realm, String>>,
    /// Whether `moved_off` holds any realm: while it holds none, a
    /// statement's start reads this one load of it.
    any_moved_off: std::sync::atomic::AtomicBool,
}

/// What is under way for one realm's keys ([`KeyRing`]'s `moves`).
#[derive(Default)]
struct RealmMove {
    /// Keys being made for the realm.
    making: usize,
    /// Whether a move holds the realm, or waits for the keys being made to
    /// be done: no key's making begins meanwhile, so makings arriving after
    /// a move do not keep it waiting.
    moving: bool,
}

/// A realm held for the making of one key ([`KeyRing::making`]), let go
/// when dropped.
struct Making<'a> {
    ring: &'a KeyRing,
    realm: Realm,
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        let mut moves = self.ring.moves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = moves.get_mut(&self.realm) {
            m.making -= 1;
            if m.making == 0 && !m.moving {
                moves.remove(&self.realm);
            }
        }
        self.ring.moved.notify_all();
    }
}

/// A realm held for a move of its keys ([`KeyRing::move_realm`]), let go
/// when dropped.
struct Moving<'a> {
    ring: &'a KeyRing,
    realm: Realm,
}

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        let mut moves = self.ring.moves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = moves.get_mut(&self.realm) {
            m.moving = false;
            if m.making == 0 {
                moves.remove(&self.realm);
            }
        }
        self.ring.moved.notify_all();
    }
}

/// Where a rewrap of a realm's rows puts its current generation, by which a
/// restart binds the realm ([`KeyRing::adopt_bindings`]; L-1793).
#[derive(Clone, Copy)]
enum Current {
    /// Before the realm's other rows: a failed move's put-back
    /// ([`KeyRing::move_realm`]).
    First,
    /// After them: a rewrap ([`KeyRing::rewrap_realm`]).
    Last,
}

/// The sets of keys handed out ([`KeyRing::carried_set`]).
#[derive(Default)]
struct Carrying {
    sets: Vec<std::sync::Weak<Carried>>,
    /// The length at which the sets dropped since are let go of.
    prune_at: usize,
}

/// A realm's live keys, as [`KeyRing::resolve`] reads them.
#[derive(Clone)]
struct Listing {
    /// The key-change count they were listed at.
    at: u64,
    ids: Arc<[KeyId]>,
    /// Whether any of them a remote custodian wrapped — a realm bound to the
    /// keystore again whose rewrap was interrupted still has one, and its
    /// statements resolve it as a remote realm's do.
    remote: bool,
}

/// What this process has recorded doomed: a whole realm, or one key — and
/// with a key, every key derived from it ([`takes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Doomed {
    Realm(Realm),
    Key(KeyId),
}

/// Whether destroying `doomed` takes `held` with it: the key itself, and
/// every namespace key derived from it ([`KeyId::in_namespace`]) — from a
/// realm's generation, each namespace's key at that generation; from a
/// namespace's own key, that namespace's key at every generation.
fn takes(doomed: KeyId, held: KeyId) -> bool {
    if held == doomed {
        return true;
    }
    if held.realm != doomed.realm || !held.is_derived() {
        return false;
    }
    match doomed.ns {
        None => held.epoch == doomed.epoch,
        Some(ns) => doomed.epoch == STABLE_EPOCH && held.ns == Some(ns),
    }
}

/// What key `id` is, in words, for the operator: a column key, a namespace's
/// own key or its key at a generation, the realm's stable key, or one of its
/// generations.
fn described(id: KeyId) -> String {
    match (id.ns, id.epoch) {
        (None, e) if is_column_epoch(e) => format!("a column key ({id})"),
        (Some(ns), e) if is_column_epoch(e) => format!("a column key of namespace {}'s graph ({id})", ns.0),
        (None, STABLE_EPOCH) => format!("the realm's stable key ({id})"),
        (None, _) => format!("a generation of the realm's key ({id})"),
        (Some(ns), STABLE_EPOCH) => format!("namespace {}'s own key ({id})", ns.0),
        (Some(ns), _) => format!("namespace {}'s key at a generation ({id})", ns.0),
    }
}

/// Whether `d` dooms `id`: its realm, the key itself, or — for a derived key
/// — either key it was derived from.
fn condemned(d: &std::collections::BTreeSet<Doomed>, id: KeyId) -> bool {
    d.contains(&Doomed::Realm(id.realm))
        || d.contains(&Doomed::Key(id))
        || (id.is_derived()
            && (d.contains(&Doomed::Key(id.of_realm()))
                || id.ns.is_some_and(|ns| d.contains(&Doomed::Key(KeyId::namespace(id.realm, ns))))))
}

/// The keys a statement or a pass resolved at its start
/// ([`KeyRing::resolve`]), held for its length (remediation plan M26): what
/// it opens is read from here, whatever the ring's cache does meanwhile, and
/// a statement's realm stays pinned until this is dropped — but never past a
/// destruction: from a key's destruction, or its realm's shred, the ring
/// refuses a carried key for any use ([`KeyRing::key`]).
///
/// A PASS's set — a spill, a compaction, a replica's batch, a graph's
/// maintenance — is registered with the ring, which takes a key out of it
/// the moment its destruction is recorded, so a long pass's copy does not
/// keep the key in memory past the record (the M26 review's follow-up). A
/// statement's set is its own, registered nowhere (remediation plan L-1464,
/// the owner's option (b)): it keeps a destroyed key's bytes until the
/// statement ends, and its start allocates no shared set and takes no
/// ring-wide lock. Empty for a realm whose custodian is local, and then
/// nothing is allocated: a start that resolves nothing is the one atomic
/// load it was. Its `Debug` names the keys' ids, never their bytes.
#[derive(Default)]
pub struct Resolved {
    keys: Holding,
    _pin: Option<RealmPin>,
}

/// What a [`Resolved`] holds.
#[derive(Default)]
enum Holding {
    /// Nothing: a local custodian's realm carries nothing.
    #[default]
    Nothing,
    /// A statement's keys, ascending by id: its own, read with no lock, and
    /// kept as they were collected — a boxed slice would be one more copy.
    Statement(Vec<(KeyId, Arc<Dek>)>),
    /// A pass's, shared with the ring's registry ([`Carried`]).
    Pass(Arc<Carried>),
}

/// What one pass's [`Resolved`] carries, ascending by id: shared with the
/// ring, which takes a key out of it once the key's destruction is recorded
/// ([`KeyRing::forget_carried`]), and puts in a remote custodian's key made
/// while the pass runs that the pass may open ([`KeyRing::carry_made`]).
/// Read on a pass's key miss, never on a cache hit.
struct Carried {
    keys: RwLock<Vec<(KeyId, Arc<Dek>)>>,
    covers: Covers,
}

impl Carried {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<(KeyId, Arc<Dek>)>> {
        self.keys.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<(KeyId, Arc<Dek>)>> {
        self.keys.write().unwrap_or_else(|e| e.into_inner())
    }
}

/// Which keys made while a pass runs its carried set takes
/// ([`KeyRing::carry_made`]): every key of these realms — of every realm,
/// for `None` — each namespace's included.
struct Covers(Option<Vec<Realm>>);

impl Covers {
    fn takes(&self, id: KeyId) -> bool {
        self.0.as_ref().is_none_or(|realms| realms.contains(&id.realm))
    }
}

impl Resolved {
    /// Key `id`, if it was resolved — and, a pass's, its destruction has not
    /// been recorded since; a statement's keeps it until the statement ends,
    /// and the ring refuses it from the record on ([`KeyRing::key`]).
    pub fn get(&self, id: KeyId) -> Option<Arc<Dek>> {
        let found = |keys: &[(KeyId, Arc<Dek>)]| {
            keys.binary_search_by_key(&id, |(k, _)| *k)
                .ok()
                .map(|i| Arc::clone(&keys[i].1))
        };
        match &self.keys {
            Holding::Nothing => None,
            Holding::Statement(keys) => found(keys),
            Holding::Pass(set) => found(&set.read()),
        }
    }

    /// Whether nothing is carried: a local custodian's realm, or a pass
    /// whose keys were all destroyed since.
    pub fn is_empty(&self) -> bool {
        match &self.keys {
            Holding::Nothing => true,
            Holding::Statement(keys) => keys.is_empty(),
            Holding::Pass(set) => set.read().is_empty(),
        }
    }

    /// The ids carried, ascending.
    pub fn ids(&self) -> impl Iterator<Item = KeyId> + '_ {
        let ids: Vec<KeyId> = match &self.keys {
            Holding::Nothing => Vec::new(),
            Holding::Statement(keys) => keys.iter().map(|(id, _)| *id).collect(),
            Holding::Pass(set) => set.read().iter().map(|(id, _)| *id).collect(),
        };
        ids.into_iter()
    }
}

impl CarriedKeys for Resolved {
    fn carried(&self, id: KeyId) -> Option<Arc<Dek>> {
        self.get(id)
    }
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Resolved").field(&self.ids().collect::<Vec<_>>()).finish()
    }
}

/// A realm's pin for one open statement: released when dropped.
struct RealmPin {
    pins: Arc<Mutex<BTreeMap<Realm, usize>>>,
    realm: Realm,
}

impl Drop for RealmPin {
    fn drop(&mut self) {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = pins.get_mut(&self.realm) {
            *n -= 1;
            if *n == 0 {
                pins.remove(&self.realm);
            }
        }
    }
}

/// What [`KeyRing::settle_restore`] did with each live realm: the fresh
/// generation it moved to, or why it could not be moved.
pub type Settled = Vec<(Realm, Result<KeyEpoch, KeyError>)>;

/// What [`KeyRing::resume_destruction`] finished, or could not.
#[derive(Debug)]
pub struct Resumed {
    /// Each realm whose shred was left unfinished: how many generations it
    /// had, or why finishing it stopped again.
    pub realms: Vec<(Realm, Result<usize, KeyError>)>,
    /// Each single key whose recorded destruction was left unfinished.
    pub keys: Vec<(KeyId, Result<(), KeyError>)>,
}

impl KeyRing {
    /// A ring whose keys `custodian` wraps into `table`.
    pub fn new(
        custodian: Arc<dyn Custodian>,
        table: Arc<dyn KeyTable>,
        rng: Arc<dyn KeyRng>,
        cfg: KeyRingConfig,
    ) -> KeyRing {
        let any_remote = std::sync::atomic::AtomicBool::new(custodian.is_remote());
        // Enough shards that each holds about `KEYS_A_SHARD` keys of a full
        // cache, and never more than `MAX_RESIDENT_SHARDS`.
        let shards = cfg.max_resident.max(1).div_ceil(KEYS_A_SHARD).next_power_of_two().min(MAX_RESIDENT_SHARDS);
        KeyRing {
            default_custodian: custodian,
            bound: RwLock::new(BTreeMap::new()),
            registered: RwLock::new(BTreeMap::new()),
            verified: RwLock::new(BTreeMap::new()),
            offline: RwLock::new(BTreeMap::new()),
            table,
            rng,
            cfg,
            resident: (0..shards).map(|_| ArcSwap::from_pointee(BTreeMap::new())).collect(),
            resident_bits: shards.trailing_zeros(),
            resident_writer: Mutex::new(ResidentIndex::default()),
            dooming: RwLock::new(std::collections::BTreeSet::new()),
            anything_doomed: std::sync::atomic::AtomicBool::new(false),
            streams: Mutex::new(BTreeMap::new()),
            use_clock: AtomicU64::new(0),
            changes: AtomicU64::new(0),
            any_remote,
            pinned: Arc::new(Mutex::new(BTreeMap::new())),
            kept: RwLock::new(std::collections::BTreeSet::new()),
            listed: RwLock::new(BTreeMap::new()),
            wrapping: RwLock::new(()),
            moves: Mutex::new(BTreeMap::new()),
            moved: std::sync::Condvar::new(),
            listener: Mutex::new(Listener::Held(Vec::new(), 0)),
            named: Mutex::new((0, 0)),
            newer: Mutex::new(None),
            carrying: Mutex::new(Carrying::default()),
            moved_off: RwLock::new(BTreeMap::new()),
            any_moved_off: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// A count that moves whenever this ring creates or destroys a key — a
    /// rotation, a provision, a shred — AFTER the key table records it, and
    /// a destruction after the ring has forgotten its copies of the keys. A
    /// caller that keeps a realm's current generation keeps it while this
    /// stands still, so following a rotation costs one atomic load, not a
    /// key-table read, on every use.
    pub fn key_changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    /// Whether this process has recorded `id`'s destruction since it opened
    /// the key table — the key's own, its realm's shred, or that of a key it
    /// is derived from: what a holder of a key it was handed earlier asks
    /// once [`KeyRing::key_changes`] has moved, before it opens anything more
    /// under it (the R4 review's F228). A destruction is recorded here before
    /// the count moves, so a holder that reads the moved count and then asks
    /// is answered. One an earlier process recorded refuses the key when it
    /// is fetched ([`KeyRing::key`]).
    pub fn destruction_recorded(&self, id: KeyId) -> bool {
        condemned(&self.dooming.read().unwrap_or_else(|e| e.into_inner()), id)
    }

    /// Record in the key table that the data directory `dir` — its canonical
    /// path — is encrypted at rest, unless it is already
    /// ([`KeyTable::record_sealed_directory`]; remediation plan L6): the
    /// one-way marker the directory carries, kept beside its keys too.
    pub fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        if self.table.sealed_directories()?.contains(dir) && !self.table.opt_ins()?.contains(dir) {
            return Ok(());
        }
        self.table.record_sealed_directory(dir)
    }

    /// Record in the key table that the opt-in of the data directory `dir` —
    /// its canonical path — to encryption at rest has begun, before its store
    /// adopts what it holds ([`KeyTable::record_opt_in`]; remediation plan
    /// L6): a crash before the directory is recorded encrypted leaves it to
    /// be opted in again, at this path alone.
    pub fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        if self.table.opt_ins()?.contains(dir) {
            return Ok(());
        }
        self.table.record_opt_in(dir)
    }

    /// Whether the key table records the data directory `dir` encrypted at
    /// rest.
    pub fn sealed_directory(&self, dir: &str) -> Result<bool, KeyError> {
        Ok(self.table.sealed_directories()?.contains(dir))
    }

    /// Bind `realm` to a custodian of its own — a customer-held key. New keys
    /// for the realm are wrapped by it; existing rows keep the custodian that
    /// wrapped them, and are rewrapped by [`KeyRing::rewrap_realm`].
    pub fn bind_realm(&self, realm: Realm, custodian: Arc<dyn Custodian>) {
        if custodian.is_remote() {
            self.any_remote.store(true, Ordering::Release);
        }
        self.bound
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(realm, custodian);
        self.evict(realm);
    }

    /// Make `custodian` known by its name: rows it wrapped unwrap through it,
    /// and a realm can be bound to it. Every custodian the server is
    /// configured with is registered before the store opens, because
    /// replaying the log needs every realm's keys.
    pub fn register(&self, custodian: Arc<dyn Custodian>) {
        if custodian.is_remote() {
            self.any_remote.store(true, Ordering::Release);
        }
        self.registered
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(custodian.name().to_string(), custodian);
    }

    /// A registered custodian, or the default, by name.
    pub fn custodian_by_name(&self, name: &str) -> Option<Arc<dyn Custodian>> {
        if self.default_custodian.name() == name {
            return Some(Arc::clone(&self.default_custodian));
        }
        self.registered
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    /// The name of the custodian that wraps `realm`'s new keys.
    pub fn custodian_name(&self, realm: Realm) -> String {
        self.custodian_for_realm(realm).name().to_string()
    }

    /// Bind every realm whose CURRENT key a registered custodian wrapped to
    /// that custodian — how a restart recovers which realms hold their own
    /// keys, from the keys themselves: the binding is not stored anywhere a
    /// replay would need a key to read. Returns the realms bound.
    pub fn adopt_bindings(&self) -> Result<Vec<Realm>, KeyError> {
        let mut bound = Vec::new();
        for realm in self.table.realms()? {
            let Ok(epoch) = self.current_epoch(realm) else {
                continue;
            };
            let Some(KeyRow::Live { wrapped, .. }) = self.table.get(KeyId::new(realm, epoch))? else {
                continue;
            };
            if wrapped.custodian == self.default_custodian.name() {
                continue;
            }
            if let Some(c) = self.custodian_by_name(&wrapped.custodian) {
                if c.is_remote() {
                    self.any_remote.store(true, Ordering::Release);
                }
                self.bound
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(realm, c);
                bound.push(realm);
            }
        }
        Ok(bound)
    }

    /// The realms whose CURRENT key was wrapped by a custodian this ring
    /// neither binds them to nor has registered, each with that custodian's
    /// name: a customer-held key the configuration no longer declares.
    /// [`KeyRing::adopt_bindings`] binds them to nothing, so nothing unwraps
    /// their keys until the custodian is registered again; the caller says
    /// which, by name (remediation plan M11, the R4 review's F184). Meanwhile
    /// no key is made for such a realm — a rotation included — since the
    /// default custodian would wrap it, and [`KeyRing::rewrap`] leaves it as
    /// it is.
    pub fn unregistered_custodians(&self) -> Result<Vec<(Realm, String)>, KeyError> {
        let mut held = Vec::new();
        for realm in self.table.realms()? {
            if let Some(name) = self.held_by_unregistered(realm)? {
                held.push((realm, name));
            }
        }
        Ok(held)
    }

    /// The custodian that wrapped `realm`'s current key, when it is neither
    /// the one the realm is bound to nor a registered one: what
    /// [`KeyRing::unregistered_custodians`] says of one realm. `None` for a
    /// realm with no live current key. A caller that moves a realm's keys
    /// asks it first, since [`KeyRing::rewrap`] leaves such a realm as it is.
    pub fn held_by_unregistered(&self, realm: Realm) -> Result<Option<String>, KeyError> {
        let Ok(epoch) = self.current_epoch(realm) else {
            return Ok(None);
        };
        let Some(KeyRow::Live { wrapped, .. }) = self.table.get(KeyId::new(realm, epoch))? else {
            return Ok(None);
        };
        if wrapped.custodian == self.custodian_for_realm(realm).name()
            || self.custodian_by_name(&wrapped.custodian).is_some()
        {
            return Ok(None);
        }
        Ok(Some(wrapped.custodian))
    }

    /// Return `realm` to the default custodian. Its existing rows keep the
    /// custodian that wrapped them until [`KeyRing::rewrap_realm`].
    pub fn unbind_realm(&self, realm: Realm) {
        self.bound
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&realm);
        self.evict(realm);
    }

    /// Move `realm`'s keys to `to`, a customer-held key, or with `None` back
    /// to the default custodian: the realm is bound to it
    /// ([`KeyRing::bind_realm`], [`KeyRing::unbind_realm`]), and every live
    /// row of the realm is rewrapped by it ([`KeyRing::rewrap_realm`]). A
    /// rewrap that fails puts the realm back on the custodian it was bound
    /// to, and returns why: a realm half moved to a custodian it cannot reach
    /// is worse than one not moved. Returns how many rows were rewrapped.
    ///
    /// What a failed move leaves stays where it was after a restart too
    /// (L-1793), unless the put-back cannot move the current generation
    /// itself back (below). The rows it rewrapped are rewrapped back under the custodian
    /// the realm is put back on, wherever both custodians answer and the key
    /// table takes the write — so a failed `UNBIND` leaves no key of the
    /// realm under the server's own custodian while the tenant's key still
    /// wraps and the table still writes. A restart binds the
    /// realm by the custodian that wraps its current generation
    /// ([`KeyRing::adopt_bindings`]), so the move rewraps that generation
    /// last ([`KeyRing::rewrap_realm`]), and a move that stops before it
    /// leaves it where it was. A write of it that lands and then fails — a
    /// key table whose row is durable before its ledger, its witness or its
    /// anchor fails — has moved it, so the put-back rewraps it back first,
    /// and a put-back that stops at a later row leaves it under the
    /// custodian the realm is put back on. A row the put-back could not move
    /// back keeps the custodian that wrapped it, which still unwraps it, and
    /// the realm is bound where it was. A failed `UNBIND` whose tenant's key
    /// manager could not take a row back, once it took the current
    /// generation back, leaves that row under the server's custodian, and
    /// the tenant's revocation still takes the realm offline: a statement's
    /// start asks the tenant's key manager for the current generation. Such
    /// a row is named by [`KeyRing::row_off_binding`], and a move to the
    /// custodian the realm is bound to moves it back (L-1898).
    ///
    /// A put-back that cannot move the current generation itself back — the
    /// move's write of it landed and failed, and its rewrap back failed too —
    /// stops at that generation, its first row, so every key of the realm is
    /// left under the custodian the move was taking it to while the realm is
    /// bound where it was. A statement's start unwraps each key through the
    /// custodian its row names, so the custodian the realm is bound to is
    /// not asked: after such an `UNBIND`, every key of the realm is under the
    /// server's custodian, and the tenant's revocation would no longer take
    /// the realm offline, from the failure on. So the realm is refused from
    /// then on, by name: the move's error says so, and so does every
    /// statement's start ([`KeyRing::prepare`], [`KeyRing::resolve`]), until
    /// a move of the realm's keys runs to its end — the change run again,
    /// which finds the keys where this one left them, or a move to the
    /// custodian the realm is bound to, which brings them back
    /// ([`KeyRing::refused_after_a_failed_move`]). A restart meanwhile binds
    /// the realm by its current generation ([`KeyRing::adopt_bindings`]) —
    /// to the custodian the move was taking it to, after an `UNBIND` the
    /// server's own — and serves it there.
    ///
    /// No key of the realm is made while it moves (L-1708): the move waits
    /// for the keys being made for the realm — a rotation, a first write's
    /// key, a column key — and each key's making that arrives meanwhile
    /// waits for the move, whose rewrap asks the realm's custodians once for
    /// each of its keys. A key made from a custodian read before the move,
    /// and written after its rewrap had listed the realm's keys, stayed under
    /// the custodian the move took the realm off — the realm's current
    /// generation among them, by which a restart binds the realm again
    /// ([`KeyRing::adopt_bindings`]). Another realm's keys wait on nothing.
    pub fn move_realm(&self, realm: Realm, to: Option<Arc<dyn Custodian>>) -> Result<usize, KeyError> {
        let _moving = self.moving(realm);
        let previous = self.bound.read().unwrap_or_else(|e| e.into_inner()).get(&realm).cloned();
        match to {
            Some(c) => self.bind_realm(realm, c),
            None => self.unbind_realm(realm),
        }
        let e = match self.rewrap_realm_moving(realm, Current::Last) {
            Ok(n) => {
                self.settle_moved_off(realm);
                return Ok(n);
            }
            Err(e) => e,
        };
        match previous {
            Some(p) => self.bind_realm(realm, p),
            None => self.unbind_realm(realm),
        }
        // The rows moved before the failure, back under the custodian the
        // realm is on again, where both answer; one that does not keeps the
        // custodian that wrapped it, which still unwraps it. The current
        // generation first: the failure may be its own write, landed, and a
        // put-back that stops at a row after it then still leaves the realm
        // where a restart finds it bound.
        let Err(back) = self.rewrap_realm_moving(realm, Current::First) else {
            self.settle_moved_off(realm);
            return Err(e);
        };
        counted!("keyring.rows a failed move could not put back");
        // The current generation itself not moved back: the realm is refused
        // until a move of its keys runs to its end. Refused too when where
        // that generation is cannot be read: it may not have moved back.
        let r = realm.0;
        let bound = self.custodian_for_realm(realm);
        let refusal = match self.current_off_binding(realm) {
            Ok(None) => {
                self.settle_moved_off(realm);
                return Err(e);
            }
            Ok(Some(left)) => format!(
                "realm {r}'s current key generation is under the key custodian {left:?}, and the realm is bound to \
                 {bound:?}: a change of its keys failed and could not move that generation back, so the realm is \
                 refused until the change is run again, or a change back to {bound:?} moves its keys back",
                bound = bound.name()
            ),
            Err(read) => format!(
                "where realm {r}'s current key generation is could not be read ({read}) after a change of its keys \
                 failed and could not move it back, so the realm is refused until the change is run again, or a \
                 change back to {:?} moves its keys back",
                bound.name()
            ),
        };
        counted!("keyring.realms a failed move left refused until it is run again");
        let detail = format!("moving realm {r}'s keys failed ({e}), and moving them back failed too ({back}): {refusal}");
        {
            let mut moved_off = self.moved_off.write().unwrap_or_else(|e| e.into_inner());
            moved_off.insert(realm, refusal);
            self.any_moved_off.store(true, Ordering::Release);
        }
        Err(KeyError::Unavailable { detail })
    }

    /// Why a statement's start in `realm` is refused because a failed move
    /// of its keys could not move its current generation back, leaving it
    /// under a custodian other than the one the realm is bound to
    /// ([`KeyRing::move_realm`]; L-1793): until a move of the realm's keys
    /// runs to its end. `None` for a realm no failed move left so.
    pub fn refused_after_a_failed_move(&self, realm: Realm) -> Option<String> {
        if !self.any_moved_off.load(Ordering::Acquire) {
            return None;
        }
        self.moved_off.read().unwrap_or_else(|e| e.into_inner()).get(&realm).cloned()
    }

    /// [`KeyRing::refused_after_a_failed_move`] as the refusal of a
    /// statement's start.
    fn refuse_if_moved_off(&self, realm: Realm) -> Result<(), KeyError> {
        match self.refused_after_a_failed_move(realm) {
            None => Ok(()),
            Some(detail) => {
                counted!("keyring.statements refused in a realm a failed move left refused");
                Err(KeyError::Unavailable { detail })
            }
        }
    }

    /// A move of `realm`'s keys ran to its end, or failed and left its
    /// current generation under the custodian it is bound to: its start is
    /// no longer refused for a move before ([`KeyRing::move_realm`]).
    fn settle_moved_off(&self, realm: Realm) {
        if !self.any_moved_off.load(Ordering::Acquire) {
            return;
        }
        let mut moved_off = self.moved_off.write().unwrap_or_else(|e| e.into_inner());
        moved_off.remove(&realm);
        self.any_moved_off.store(!moved_off.is_empty(), Ordering::Release);
    }

    /// The custodian that wraps `realm`'s current generation, when it is not
    /// the one the realm is bound to; `None` for a realm with no live current
    /// generation.
    fn current_off_binding(&self, realm: Realm) -> Result<Option<String>, KeyError> {
        let epoch = match self.current_epoch(realm) {
            Ok(epoch) => epoch,
            Err(KeyError::Unprovisioned(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(match self.table.get(KeyId::new(realm, epoch))? {
            Some(KeyRow::Live { wrapped, .. }) if wrapped.custodian != self.custodian_for_realm(realm).name() => {
                Some(wrapped.custodian)
            }
            _ => None,
        })
    }

    /// The custodian that wraps a live row of `realm` when it is not the one
    /// the realm is bound to — the server's own for a realm bound to none —
    /// or `None` when every live row of the realm is under its binding. Such
    /// a row is one a failed move's put-back could not move back
    /// ([`KeyRing::move_realm`]) once it had moved the current generation
    /// back: the realm is served where it is bound and not refused, and its
    /// tenant's revocation, or a key-table backup, does not cover that row. A
    /// move of the realm's keys to the custodian it is bound to moves it
    /// back, as a rewrap does ([`KeyRing::rewrap_realm`]), so a caller that
    /// would answer such a move done without running it asks this first
    /// (L-1898). A row whose destruction has begun is not counted, as a
    /// rewrap leaves it. Reads every row of the realm, so it is asked by a
    /// change of who holds the realm's keys, never on a statement's path.
    pub fn row_off_binding(&self, realm: Realm) -> Result<Option<String>, KeyError> {
        let bound = self.custodian_for_realm(realm);
        for id in self.table.keys(realm)? {
            let Some(KeyRow::Live { wrapped, .. }) = self.table.get(id)? else {
                continue;
            };
            if wrapped.custodian == bound.name() || self.table.doomed(id)? {
                continue;
            }
            return Ok(Some(wrapped.custodian));
        }
        Ok(None)
    }

    /// Every custodian that wraps a live row of `realm` other than the one
    /// the realm is bound to: what [`KeyRing::row_off_binding`] names one of.
    /// Failed moves of the realm's keys can leave rows under more than one
    /// custodian while the realm is bound to a third, and a change of who
    /// holds the realm's keys to one of them still takes the others' rows
    /// from them, so a caller deciding who must approve such a change asks
    /// for all of them (L-1944). Empty when every live row of the realm is
    /// under its binding. A row whose destruction has begun is not counted,
    /// as a rewrap leaves it. Reads every row of the realm, as
    /// [`KeyRing::row_off_binding`] does, so it is asked by a change of who
    /// holds the realm's keys, never on a statement's path.
    pub fn custodians_off_binding(&self, realm: Realm) -> Result<BTreeSet<String>, KeyError> {
        let bound = self.custodian_for_realm(realm);
        let mut off = BTreeSet::new();
        for id in self.table.keys(realm)? {
            let Some(KeyRow::Live { wrapped, .. }) = self.table.get(id)? else {
                continue;
            };
            if wrapped.custodian == bound.name() || off.contains(&wrapped.custodian) || self.table.doomed(id)? {
                continue;
            }
            off.insert(wrapped.custodian);
        }
        Ok(off)
    }

    /// Every realm with a live key under a custodian other than the one it is
    /// bound to, each with those custodians ([`KeyRing::custodians_off_binding`]):
    /// what a failed move of a realm's keys left that a restart does not
    /// bring back under the binding (L-1931). A restart binds each realm by
    /// its current generation ([`KeyRing::adopt_bindings`]), so a realm a
    /// failed move left served with a key under another custodian (L-1898)
    /// is served so again, the failure's refusal long gone; a start asks
    /// this, to name each one. A realm whose current generation is under a
    /// custodian this ring has not registered is among them, bound to
    /// nothing ([`KeyRing::unregistered_custodians`] names it). One pass over
    /// the table — every row read once, in memory for a table kept in a
    /// file, the realm's binding asked of this ring — and no custodian
    /// asked, so it is sized for a start at thousands of tenants (the owner's
    /// item 48).
    pub fn realms_off_binding(&self) -> Result<Vec<(Realm, BTreeSet<String>)>, KeyError> {
        let mut off = Vec::new();
        for realm in self.table.realms()? {
            let custodians = self.custodians_off_binding(realm)?;
            if !custodians.is_empty() {
                off.push((realm, custodians));
            }
        }
        Ok(off)
    }

    /// Hold `realm` for the making of one key — from the look at who holds
    /// the realm's keys to the write of the key's row — waiting while a move
    /// of the realm's keys runs or waits its turn ([`KeyRing::move_realm`]).
    fn making(&self, realm: Realm) -> Making<'_> {
        let moves = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        let mut moves = self
            .moved
            .wait_while(moves, |m| m.get(&realm).is_some_and(|r| r.moving))
            .unwrap_or_else(|e| e.into_inner());
        moves.entry(realm).or_default().making += 1;
        Making { ring: self, realm }
    }

    /// Hold `realm` for a move of its keys ([`KeyRing::move_realm`]): once
    /// any other move of it has let it go, no key's making for it begins,
    /// and the makings under way are waited for.
    fn moving(&self, realm: Realm) -> Moving<'_> {
        let moves = self.moves.lock().unwrap_or_else(|e| e.into_inner());
        let mut moves = self
            .moved
            .wait_while(moves, |m| m.get(&realm).is_some_and(|r| r.moving))
            .unwrap_or_else(|e| e.into_inner());
        moves.entry(realm).or_default().moving = true;
        let made = self
            .moved
            .wait_while(moves, |m| m.get(&realm).is_some_and(|r| r.making > 0))
            .unwrap_or_else(|e| e.into_inner());
        drop(made);
        Moving { ring: self, realm }
    }

    /// Resolve `realm`'s keys before a statement touches the store: the
    /// statement-boundary check for a realm whose custodian is remote. A
    /// local custodian's realm returns at once. A remote one is asked again
    /// once its last answer is older than `remote_ttl_ms`: the realm's own
    /// keys — its generations, its stable key, its column keys — are
    /// unwrapped afresh, so a key the custodian has withdrawn stops serving
    /// within that bound. A namespace's own key is asked again the same way
    /// at the start of a statement that reads the namespace
    /// ([`KeyRing::resolve`]), on its own clock: a statement waits on the
    /// keys it may open, never on every namespace of its realm. A refusal or
    /// an outage marks what was refused OFFLINE — `Unavailable`, never
    /// destroyed — until the custodian answers for it again: the realm's own
    /// keys refused, the realm, and one namespace's own key refused, that
    /// namespace alone. The keys already resident stay resident: what the
    /// custodian withdrew is the ability to unwrap them again, and every
    /// statement that reads what was refused is refused meanwhile. A realm a
    /// failed move of its keys left refused is refused here whatever its
    /// custodian, until a move of its keys runs to its end
    /// ([`KeyRing::refused_after_a_failed_move`]).
    pub fn prepare(&self, realm: Realm, now_ms: u64) -> Result<(), KeyError> {
        self.prepare_in(realm, &[], now_ms)
    }

    /// [`KeyRing::prepare`] for a statement that may read `namespaces` of
    /// `realm`: the realm's own keys and each of those namespaces' own key,
    /// each asked again once its last answer is past the TTL, or while it is
    /// offline — every one of them while the realm's own keys are, so a
    /// realm comes back only on its custodian's answer for what the
    /// statement opens. A namespace whose key the custodian withdrew is
    /// refused at its next start, whatever its siblings' statements are
    /// answered, and its refusal sends no sibling to the custodian again
    /// before its own TTL (the review of the R4 review's F175).
    fn prepare_in(&self, realm: Realm, namespaces: &[Namespace], now_ms: u64) -> Result<(), KeyError> {
        self.prepare_scopes(realm, namespaces, now_ms).map(|_| ()).map_err(|(_, e)| e)
    }

    /// [`KeyRing::prepare_in`], saying which scope was refused — the realm's
    /// own keys (`None`), or one namespace's own key — and handing back what
    /// it unwrapped afresh: a statement's start carries those whether or not
    /// the cache could hold them all, so a realm with more keys than the
    /// cache has room for is not unwrapped twice at one start, once to
    /// verify and once more to carry what the verification's admissions
    /// evicted (the M26 review's follow-up).
    fn prepare_scopes(
        &self,
        realm: Realm,
        namespaces: &[Namespace],
        now_ms: u64,
    ) -> Result<BTreeMap<KeyId, Arc<Dek>>, (Option<Namespace>, KeyError)> {
        self.verify_scopes(realm, namespaces, now_ms, None)
    }

    /// [`KeyRing::prepare_scopes`]; with `refused`, a namespace whose own key
    /// was refused is marked offline and pushed there, and the namespaces
    /// after it are asked all the same — what a boot asks of every remote
    /// realm, so it names every namespace that is offline
    /// ([`KeyRing::prepare_all`]). Only a refusal of the realm's own keys
    /// stops it.
    fn verify_scopes(
        &self,
        realm: Realm,
        namespaces: &[Namespace],
        now_ms: u64,
        mut refused: Option<&mut Vec<Namespace>>,
    ) -> Result<BTreeMap<KeyId, Arc<Dek>>, (Option<Namespace>, KeyError)> {
        // Whatever it is bound to: the custodian a failed move left its
        // current generation under would answer for it (L-1793).
        self.refuse_if_moved_off(realm).map_err(|e| (None, e))?;
        let mut fetched = BTreeMap::new();
        if !self.custodian_for_realm(realm).is_remote() {
            return Ok(fetched);
        }
        let due: Vec<Option<Namespace>> = {
            let offline = self.offline.read().unwrap_or_else(|e| e.into_inner());
            let verified = self.verified.read().unwrap_or_else(|e| e.into_inner());
            let realm_offline = offline.contains_key(&(realm, None));
            std::iter::once(None)
                .chain(namespaces.iter().copied().map(Some))
                .filter(|scope| {
                    realm_offline
                        || offline.contains_key(&(realm, *scope))
                        || verified
                            .get(&(realm, *scope))
                            .is_none_or(|t| now_ms.saturating_sub(*t) >= self.cfg.remote_ttl_ms)
                })
                .collect()
        };
        if due.is_empty() {
            return Ok(fetched);
        }
        // A table that cannot list the realm's keys fails the realm's own.
        let mut by_scope: BTreeMap<Option<Namespace>, Vec<KeyId>> = BTreeMap::new();
        let listed = self.table.keys(realm).map_err(|e| {
            self.went_offline(realm, None, now_ms);
            (None, e)
        })?;
        for id in listed {
            by_scope.entry(id.ns).or_default().push(id);
        }
        // Each scope in turn, the realm's own keys first: one answered is
        // stamped and back online whatever a scope after it is answered, and
        // the first refused is marked offline and refuses the statement —
        // the scopes after it are asked at their next start. Asked for every
        // refusal, a namespace's is noted and the next scope asked.
        for scope in due {
            let ids = by_scope.get(&scope).map_or(&[][..], Vec::as_slice);
            if let Err(e) = self.verify(realm, ids, scope, &mut fetched) {
                self.went_offline(realm, scope, now_ms);
                match (scope, refused.as_deref_mut()) {
                    (Some(ns), Some(refused)) => {
                        refused.push(ns);
                        continue;
                    }
                    _ => return Err((scope, e)),
                }
            }
            self.verified
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert((realm, scope), now_ms);
            if self
                .offline
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(realm, scope))
                .is_some()
            {
                sometimes!("keyring.a realm came back online when its custodian answered", true);
            }
        }
        Ok(fetched)
    }

    /// Mark `scope` of `realm` — its own keys, or one namespace's own key —
    /// offline as of `now_ms`: its custodian refused or could not answer.
    fn went_offline(&self, realm: Realm, scope: Option<Namespace>, now_ms: u64) {
        sometimes!("keyring.a realm went offline when its custodian did not answer", true);
        self.offline
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((realm, scope), now_ms);
    }

    /// Unwrap afresh from its custodian every live key of `realm` among
    /// `ids` that is in `scope` — `None` for the realm's own keys, a
    /// namespace for that namespace's own key — each into `fetched` as well
    /// as the cache; what is derived from them is derived when it is next
    /// missed. A doomed one is passed over: it opens nothing whatever its
    /// custodian says.
    fn verify(
        &self,
        realm: Realm,
        ids: &[KeyId],
        scope: Option<Namespace>,
        fetched: &mut BTreeMap<KeyId, Arc<Dek>>,
    ) -> Result<(), KeyError> {
        for &id in ids.iter().filter(|id| id.realm == realm && id.ns == scope) {
            let Some(KeyRow::Live { wrapped, .. }) = self.table.get(id)? else {
                continue;
            };
            if self.table.doomed(id)? {
                continue;
            }
            let custodian = self.custodian_named(realm, &wrapped.custodian)?;
            // Told only for a key not held: asking again for one held is the
            // TTL's check that the custodian still answers, not a miss.
            let held = self.resident[self.shard_of(id)].load().contains_key(&id);
            let material = self.unwrap_row(custodian.as_ref(), id, &wrapped)?;
            if !held {
                self.note(KeyEvent::Unwrapped(id));
            }
            let dek = Arc::new(Dek::from_bytes(id, *material.expose()));
            // Doomed meanwhile: neither held nor carried.
            if self.admit(id, Arc::clone(&dek), true) {
                fetched.insert(id, dek);
            }
        }
        Ok(())
    }

    /// [`KeyRing::prepare`] for every realm the key table knows, and every
    /// namespace of it with a key of its own: at boot, so every remote
    /// realm's keys are resident before anything reads. Returns what was
    /// left offline: a realm whose own keys its custodian refused (`None`),
    /// or each namespace of it whose own key was, in order — the rest of that
    /// realm is served. A refused namespace's siblings are asked all the same.
    pub fn prepare_all(&self, now_ms: u64) -> Result<Vec<(Realm, Option<Namespace>)>, KeyError> {
        let mut offline = Vec::new();
        for realm in self.table.realms()? {
            if !self.custodian_for_realm(realm).is_remote() {
                continue;
            }
            let namespaces: Vec<Namespace> = self
                .listed(realm)?
                .ids
                .iter()
                .filter(|id| id.epoch == STABLE_EPOCH)
                .filter_map(|id| id.ns)
                .collect();
            let mut refused = Vec::new();
            match self.verify_scopes(realm, &namespaces, now_ms, Some(&mut refused)) {
                Ok(_) => offline.extend(refused.into_iter().map(|ns| (realm, Some(ns)))),
                Err((scope, _)) => offline.push((realm, scope)),
            }
        }
        Ok(offline)
    }

    /// Resolve the keys a statement in `realm` may open, at its start, with
    /// no store latch held (remediation plan M26): the realm's own keys and
    /// those of `namespaces` — the namespaces of the realm the statement may
    /// read — with each namespace's key at every live generation. For a
    /// realm whose custodian is remote every one is made resident, unwrapped
    /// here if it is not — the one place in a statement's life its custodian
    /// is waited on — and carried with the statement in what this returns,
    /// which pins the realm until it is dropped. The realm's first key and
    /// each namespace's own key are made here too, as a first write would
    /// otherwise make them, under the store's sealer latch.
    ///
    /// A local custodian's realm resolves nothing: a key it misses is
    /// unwrapped in-process, wherever it is missed. Asked again past the TTL
    /// as [`KeyRing::prepare`] is — the realm's own keys, and the own key of
    /// each of `namespaces` alone, each on its clock; an error is the
    /// statement's, refused before it touches the store. A key destroyed meanwhile is passed over — what
    /// it sealed reads as shredded. Called outside [`hold_remote_unwraps`]:
    /// inside it, a key not resident is refused as pending here too.
    pub fn resolve(&self, realm: Realm, namespaces: &[Namespace], now_ms: u64) -> Result<Resolved, KeyError> {
        // While no realm's keys can be remote, a statement's start is this
        // one atomic load.
        if !self.any_remote.load(Ordering::Acquire) {
            return Ok(Resolved::default());
        }
        self.resolve_keys(realm, namespaces, now_ms, true)
    }

    /// [`KeyRing::resolve`] as a statement's start was before its set was
    /// registered nowhere (remediation plan L-1464): the same keys, carried
    /// in a set registered with the ring as a pass's is, under the ring-wide
    /// lock — with no list of realms, so nothing is allocated beyond the set
    /// itself. Kept for the same-binary measurement of what that registry
    /// cost a statement's start (`what_a_statements_start_and_a_key_miss_cost_beside_the_cache_hit`);
    /// nothing serves a statement through it.
    #[doc(hidden)]
    pub fn resolve_registered_for_measurement(&self, realm: Realm, namespaces: &[Namespace], now_ms: u64) -> Result<Resolved, KeyError> {
        if !self.any_remote.load(Ordering::Acquire) {
            return Ok(Resolved::default());
        }
        let Resolved { keys, _pin } = self.resolve_keys(realm, namespaces, now_ms, true)?;
        let keys = match keys {
            Holding::Statement(keys) => Holding::Pass(self.carried_set(keys, Covers(None))),
            other => other,
        };
        Ok(Resolved { keys, _pin })
    }

    /// Whether any realm's keys can be a remote custodian's: the default
    /// custodian is remote, or a remote one was registered or bound. While
    /// none is, [`KeyRing::resolve`] resolves nothing, and a caller that
    /// would read a clock or list namespaces to ask it can return first.
    pub fn any_remote(&self) -> bool {
        self.any_remote.load(Ordering::Acquire)
    }

    /// [`KeyRing::resolve`] for a graph's maintenance pass: the keys that
    /// exist, and none made. A pass works over what statements wrote, under
    /// keys those statements' starts made; a realm's first key and a
    /// namespace's own key are made by a statement's start only, so opening a
    /// tenant's graph — a reader logging on, the server starting — makes no
    /// key at its key manager, and a refusal to make one is met by the
    /// statement that needed it.
    pub fn resolve_existing(&self, realm: Realm, namespaces: &[Namespace], now_ms: u64) -> Result<Resolved, KeyError> {
        if !self.any_remote.load(Ordering::Acquire) {
            return Ok(Resolved::default());
        }
        self.resolve_keys(realm, namespaces, now_ms, false)
    }

    /// [`KeyRing::resolve_existing`] for a pass over every realm — a
    /// replica's batch, the replay of an in-memory store's log, a spill, a
    /// compaction's merge, a directory's opening (remediation plan M26):
    /// every existing key of every realm in `realms` whose custodian is
    /// remote — of every realm the
    /// key table knows, for `None` — each namespace's included, resolved at
    /// the pass's start with no store latch held, and carried for its length
    /// in what this returns. The pass holds remote unwraps
    /// ([`hold_remote_unwraps_carrying`]), so a key it misses is taken from
    /// here or refused as pending: never fetched in the middle of it, under
    /// whatever it holds. A caller names the realms the pass may meet, so a
    /// pass resolves no tenant whose rows it does not touch.
    ///
    /// A pass asks a custodian only for the keys it does not find resident,
    /// and never verifies a realm afresh past the TTL: a statement's start
    /// does that ([`KeyRing::prepare`]). What it unwraps or derives is held
    /// resident only where the cache has room, so a pass gives up no serving
    /// tenant's key to make room for its own. A realm whose custodian does
    /// not answer here is left offline, as [`KeyRing::prepare`] leaves it, and
    /// a pass asks an offline realm's custodian again only once the TTL has
    /// passed since it was found so — its own statements' starts ask it
    /// meanwhile — so a key manager that is down holds up only the pass that
    /// finds it so, once a TTL. A namespace whose own key was refused is left
    /// out the same way, and the rest of its realm is fetched: a pass waits
    /// on one refusal at most, and on each refused key once a TTL. Run inside a statement, which holds remote
    /// unwraps already — a checkpoint's spill — it asks no custodian at all.
    /// Each of those realms is carried with what of it is resident, and the
    /// pass is refused the rest as pending if it meets them. Nothing is made
    /// and nothing pinned: a pass is no statement. An error only when the key
    /// table cannot list its realms.
    pub fn resolve_all_existing(&self, realms: Option<&[Realm]>, now_ms: u64) -> Result<Resolved, KeyError> {
        if !self.any_remote.load(Ordering::Acquire) {
            return Ok(Resolved::default());
        }
        let every;
        let every_realm = realms.is_none();
        let realms = match realms {
            Some(r) => r,
            None => {
                every = self.table.realms()?;
                &every
            }
        };
        let fetch = !remote_unwraps_held();
        let mut keys: Vec<(KeyId, Arc<Dek>)> = Vec::new();
        for &realm in realms {
            match self.pass_keys(realm, fetch, now_ms, &mut keys) {
                Ok(true) => {}
                Ok(false) | Err(_) => counted!("keyring.realms an every-realm pass left unresolved at its start"),
            }
        }
        keys.sort_unstable_by_key(|(id, _)| *id);
        keys.dedup_by_key(|(id, _)| *id);
        counted!("keyring.keys resolved at an every-realm pass's start", keys.len() as u64);
        // A pass over every realm takes a key of a realm made after it began.
        let covers = Covers((!every_realm).then(|| realms.to_vec()));
        Ok(Resolved {
            keys: Holding::Pass(self.carried_set(keys, covers)),
            _pin: None,
        })
    }

    /// The realms the key table knows whose keys are a remote custodian's —
    /// bound to one, or holding a row one wrapped: those a pass over every
    /// realm may have to resolve at its start
    /// ([`KeyRing::resolve_all_existing`]). Nothing, and no read of the
    /// table, while no realm's keys can be remote.
    pub fn remote_realms(&self) -> Result<Vec<Realm>, KeyError> {
        if !self.any_remote.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for realm in self.table.realms()? {
            if self.custodian_for_realm(realm).is_remote() || self.listed(realm)?.remote {
                out.push(realm);
            }
        }
        Ok(out)
    }

    /// `realm`'s existing keys for a pass over every realm, appended to
    /// `keys` ([`KeyRing::resolve_all_existing`]): what is resident, and —
    /// with `fetch`, the realm's own keys not found offline within the TTL —
    /// what is not, unwrapped or derived here, but of a namespace whose own
    /// key was found so. `Ok(false)` when a key was left out.
    fn pass_keys(&self, realm: Realm, fetch: bool, now_ms: u64, keys: &mut Vec<(KeyId, Arc<Dek>)>) -> Result<bool, KeyError> {
        let bound_remote = self.custodian_for_realm(realm).is_remote();
        let listing = self.listed(realm)?;
        if !bound_remote && !listing.remote {
            return Ok(true);
        }
        // What of the realm was found offline within the TTL: its own keys,
        // and the pass fetches nothing of it; or a namespace's own key, and
        // the pass fetches nothing of that namespace.
        let lately: BTreeSet<Option<Namespace>> = self
            .offline
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((r, _), since)| *r == realm && now_ms.saturating_sub(**since) < self.cfg.remote_ttl_ms)
            .map(|((_, scope), _)| *scope)
            .collect();
        let offline_lately = lately.contains(&None);
        let generation = |id: &KeyId| id.ns.is_none() && id.epoch != STABLE_EPOCH && !is_column_epoch(id.epoch);
        // Every namespace with a key of its own, at every generation: what
        // the pass may open of the realm, whichever graph it belongs to.
        let derived: Vec<KeyId> = listing
            .ids
            .iter()
            .filter(|id| id.epoch == STABLE_EPOCH)
            .filter_map(|id| id.ns)
            .flat_map(|ns| {
                listing
                    .ids
                    .iter()
                    .filter(|id| generation(id))
                    .map(move |g| KeyId::in_namespace(realm, ns, g.epoch))
            })
            .collect();
        let mut held: BTreeMap<KeyId, Arc<Dek>> = BTreeMap::new();
        let mut missed: Vec<KeyId> = Vec::new();
        {
            // Its own keys first, then the keys derived from them: a derived
            // key missed is made from the two it comes from, held by then.
            for id in listing.ids.iter().copied().chain(derived) {
                match self.resident[self.shard_of(id)].load().get(&id) {
                    Some(r) => {
                        self.touch(r);
                        held.insert(id, Arc::clone(&r.dek));
                    }
                    None => missed.push(id),
                }
            }
        }
        let mut whole = missed.is_empty();
        if fetch && !offline_lately {
            whole = true;
            for id in missed {
                // A namespace refused lately is asked by its own statements'
                // starts; its siblings' keys are fetched all the same.
                if lately.contains(&id.ns) {
                    whole = false;
                    continue;
                }
                match self.fetch_for_pass(id, &held) {
                    Ok(dek) => {
                        held.insert(id, dek);
                    }
                    // Destroyed meanwhile: what it sealed reads as shredded.
                    Err(KeyError::Destroyed(_) | KeyError::Unprovisioned(_)) => {}
                    // The key's own scope offline — the realm's, or its
                    // namespace's — and the pass waits on no other key.
                    Err(_) => {
                        self.went_offline(realm, id.ns, now_ms);
                        whole = false;
                        break;
                    }
                }
            }
        }
        keys.extend(held);
        Ok(whole)
    }

    /// Key `id` of a remote realm, not resident, for a pass over every
    /// realm: unwrapped as [`KeyRing::key`] unwraps it — a doomed or
    /// destroyed key refused — or, a derived key, made from the two keys it
    /// comes from among `held`, what the pass already has of the realm. Held
    /// resident where the cache has room ([`KeyRing::admit_spare`]).
    fn fetch_for_pass(&self, id: KeyId, held: &BTreeMap<KeyId, Arc<Dek>>) -> Result<Arc<Dek>, KeyError> {
        let (dek, remote) = match id.ns.filter(|_| id.is_derived()) {
            Some(ns) => {
                let (Some(generation), Some(namespace)) =
                    (held.get(&id.of_realm()), held.get(&KeyId::namespace(id.realm, ns)))
                else {
                    // A key it comes from was destroyed meanwhile.
                    return Err(KeyError::Destroyed(id));
                };
                counted!("keyring.namespace keys derived");
                (Arc::new(generation.namespace_subkey(ns, namespace)), true)
            }
            None => {
                if self.table.doomed(id)? {
                    return Err(KeyError::Destroyed(id));
                }
                let wrapped = match self.table.get(id)? {
                    Some(KeyRow::Live { wrapped, .. }) => wrapped,
                    Some(KeyRow::Destroyed { .. }) => return Err(KeyError::Destroyed(id)),
                    None => return Err(KeyError::Unprovisioned(id)),
                };
                let custodian = self.custodian_named(id.realm, &wrapped.custodian)?;
                let material = self.unwrap_row(custodian.as_ref(), id, &wrapped)?;
                counted!("keyring.keys unwrapped");
                // Unwrapped through its custodian because it was not held,
                // as a statement's miss is: told, whoever asked.
                self.note(KeyEvent::Unwrapped(id));
                (Arc::new(Dek::from_bytes(id, *material.expose())), custodian.is_remote())
            }
        };
        if !self.admit_spare(id, Arc::clone(&dek), remote) {
            counted!("keyring.keys of a doomed realm or generation refused");
            return Err(KeyError::Destroyed(id));
        }
        Ok(dek)
    }

    /// See [`KeyRing::resolve`]: with `make`, the realm's first key and the
    /// namespaces' own keys are made when they do not exist.
    fn resolve_keys(&self, realm: Realm, namespaces: &[Namespace], now_ms: u64, make: bool) -> Result<Resolved, KeyError> {
        // Before a local custodian's realm returns: a failed move may have
        // left its keys under a remote one (L-1793).
        self.refuse_if_moved_off(realm)?;
        let bound_remote = self.custodian_for_realm(realm).is_remote();
        let listing = self.listed(realm)?;
        if !bound_remote && !listing.remote {
            return Ok(Resolved::default());
        }
        let fetched = self.prepare_scopes(realm, namespaces, now_ms).map_err(|(_, e)| e)?;
        let pin = self.pin(realm);
        let generation = |id: &KeyId| id.ns.is_none() && id.epoch != STABLE_EPOCH && !is_column_epoch(id.epoch);
        let mut ids = listing.ids;
        let mut made = false;
        let statement = make;
        // Made with the custodian the realm is bound to: a local one makes
        // them in-process wherever a first write needs them.
        let make = make && bound_remote;
        if make && !ids.iter().any(generation) {
            match self.provision(realm, now_ms) {
                Ok(_) => made = true,
                Err(KeyError::Destroyed(_)) => {}
                Err(e) => return Err(e),
            }
        }
        for &ns in namespaces.iter().filter(|_| make) {
            if !ids.contains(&KeyId::namespace(realm, ns)) {
                match self.namespace_key(realm, ns, now_ms) {
                    Ok(_) => made = true,
                    Err(KeyError::Destroyed(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if made {
            ids = self.listed(realm)?.ids;
        }
        // Its own keys first, then the keys derived from them: a derived key
        // missed is remade from the two it comes from, resident by then.
        let own = ids.iter().copied().filter(|id| id.ns.is_none_or(|ns| namespaces.contains(&ns)));
        let derived = namespaces
            .iter()
            .filter(|ns| ids.contains(&KeyId::namespace(realm, **ns)))
            .flat_map(|ns| {
                ids.iter()
                    .filter(|id| generation(id))
                    .map(move |g| KeyId::in_namespace(realm, *ns, g.epoch))
            });
        let mut keys: Vec<(KeyId, Arc<Dek>)> = Vec::with_capacity(ids.len());
        let mut missed: Vec<KeyId> = Vec::new();
        {
            for id in own.chain(derived) {
                match self.resident[self.shard_of(id)].load().get(&id) {
                    Some(r) => {
                        self.touch(r);
                        keys.push((id, Arc::clone(&r.dek)));
                    }
                    None => missed.push(id),
                }
            }
        }
        // What the verification above unwrapped is the start's own, and so
        // is a key derived from two it has: a cache smaller than the realm's
        // keys gave each up for the next as it was admitted, and the lookup
        // above missed it — fetched again, it was a second round trip at one
        // start (the M26 review's follow-up). Gathered only for a start that
        // missed a key: one that found every key resident does no more work
        // than it did, and shares no count of its keys' with other starts.
        let mut have: BTreeMap<KeyId, Arc<Dek>> = BTreeMap::new();
        if !missed.is_empty() {
            have.extend(keys.iter().map(|(id, k)| (*id, Arc::clone(k))));
            have.extend(fetched);
        }
        for id in missed {
            let got = match have.get(&id) {
                Some(k) => Ok(Arc::clone(k)),
                None => self.derived_from(id, &have).unwrap_or_else(|| self.key(id)),
            };
            match got {
                Ok(k) => {
                    have.insert(id, Arc::clone(&k));
                    keys.push((id, k));
                }
                Err(KeyError::Destroyed(_)) => {}
                // Which key, for the operator's line: the custodian's answer
                // alone does not say what the statement needed it for.
                Err(KeyError::Unavailable { detail }) => {
                    return Err(KeyError::Unavailable {
                        detail: format!("{}: {detail}", described(id)),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        keys.sort_unstable_by_key(|(id, _)| *id);
        keys.dedup_by_key(|(id, _)| *id);
        counted!("keyring.keys resolved at a statement's start", keys.len() as u64);
        // A statement's set is its own (remediation plan L-1464, the owner's
        // option (b)): registered nowhere, so its start allocates no shared
        // set and takes no ring-wide lock. A key destroyed while it runs is
        // refused to it by the ring, from the record on, and its bytes go
        // when the statement ends. A key its custodian makes meanwhile is
        // held resident from its making. What was recorded doomed while its
        // keys were being collected is left out now: nothing reaches the set
        // after this.
        if statement {
            if self.anything_doomed.load(Ordering::Acquire) {
                let dooming = self.dooming.read().unwrap_or_else(|e| e.into_inner());
                keys.retain(|(id, _)| !condemned(&dooming, *id));
            }
            return Ok(Resolved {
                keys: Holding::Statement(keys),
                _pin: Some(pin),
            });
        }
        // A graph's maintenance pass, which makes no key, takes every key of
        // its realm made while it runs — a namespace's first write may make
        // one under it — and is registered as every pass is.
        Ok(Resolved {
            keys: Holding::Pass(self.carried_set(keys, Covers(Some(vec![realm])))),
            _pin: Some(pin),
        })
    }

    /// Pin `realm` for an open statement: see [`KeyRing::resolve`].
    fn pin(&self, realm: Realm) -> RealmPin {
        *self
            .pinned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(realm)
            .or_insert(0) += 1;
        RealmPin {
            pins: Arc::clone(&self.pinned),
            realm,
        }
    }

    /// The realms pinned by open statements now ([`KeyRing::resolve`]).
    pub fn pinned_realms(&self) -> Vec<Realm> {
        self.pinned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// `realm`'s live keys — its own and its namespaces' — as the table
    /// lists them, kept until a key is next made or destroyed: a statement's
    /// start reads this list rather than the table.
    fn listed(&self, realm: Realm) -> Result<Listing, KeyError> {
        let stamp = self.changes.load(Ordering::Acquire);
        if let Some(l) = self.listed.read().unwrap_or_else(|e| e.into_inner()).get(&realm) {
            if l.at == stamp {
                return Ok(l.clone());
            }
        }
        let mut ids = Vec::new();
        let mut remote = false;
        for id in self.table.keys(realm)? {
            if let Some(KeyRow::Live { wrapped, .. }) = self.table.get(id)? {
                if !self.table.doomed(id)? {
                    remote |= self.custodian_by_name(&wrapped.custodian).is_some_and(|c| c.is_remote());
                    ids.push(id);
                }
            }
        }
        // Listed at the count read BEFORE the table was: a change landing
        // meanwhile makes the next start list again. A rewrap moves rows
        // without a change; it only ever moves them to the custodian the
        // realm is bound to, which the start asks about first.
        let listing = Listing {
            at: stamp,
            ids: ids.into(),
            remote,
        };
        self.listed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(realm, listing.clone());
        Ok(listing)
    }

    /// Never evict `realm`'s keys to make room for others — the server's
    /// own bookmark realm (remediation plan M26, the H6 follow-up). A client
    /// names one of its generations in every bookmark it presents, and the
    /// bookmark is opened on the presenting session's worker, which must not
    /// wait on a custodian to do it: so its live generations stay resident
    /// from their first use. A kept realm's key goes only when the cache
    /// holds nothing else; [`KeyRing::evict`] and a destruction still take
    /// them.
    pub fn keep_resident(&self, realm: Realm) {
        // Under the cache's writer lock, as every change of what counts
        // towards a share is: the index takes the realm out of its share.
        let mut index = self.resident_writer.lock().unwrap_or_else(|e| e.into_inner());
        self.kept.write().unwrap_or_else(|e| e.into_inner()).insert(realm);
        index.keep(realm);
    }

    /// Whether `realm` is offline, wholly or in one of its namespaces: its
    /// remote custodian refused or could not answer, at the last statement
    /// boundary that asked it, for the realm's own keys or for a namespace's
    /// own key — or a failed move of its keys left it refused until it is
    /// run again ([`KeyRing::refused_after_a_failed_move`]).
    pub fn is_offline(&self, realm: Realm) -> bool {
        self.refused_after_a_failed_move(realm).is_some()
            || self
                .offline
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .any(|(r, _)| *r == realm)
    }

    fn custodian_for_realm(&self, realm: Realm) -> Arc<dyn Custodian> {
        self.bound
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&realm)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.default_custodian))
    }

    /// Every custodian this ring has: the default, each registered and each a
    /// realm is bound to, once each by name — whom a destruction asks for
    /// what each may hold of a key or a realm, whichever wraps its rows now.
    fn configured(&self) -> Vec<Arc<dyn Custodian>> {
        let mut all: BTreeMap<String, Arc<dyn Custodian>> = BTreeMap::new();
        all.insert(self.default_custodian.name().to_string(), Arc::clone(&self.default_custodian));
        for c in self.registered.read().unwrap_or_else(|e| e.into_inner()).values() {
            all.entry(c.name().to_string()).or_insert_with(|| Arc::clone(c));
        }
        for c in self.bound.read().unwrap_or_else(|e| e.into_inner()).values() {
            all.entry(c.name().to_string()).or_insert_with(|| Arc::clone(c));
        }
        all.into_values().collect()
    }

    /// The custodian that can unwrap a row wrapped by `name` for `realm`.
    fn custodian_named(&self, realm: Realm, name: &str) -> Result<Arc<dyn Custodian>, KeyError> {
        let bound = self.custodian_for_realm(realm);
        if bound.name() == name {
            return Ok(bound);
        }
        if let Some(c) = self.custodian_by_name(name) {
            return Ok(c);
        }
        Err(KeyError::Unavailable {
            detail: format!("no custodian named {name:?} is configured"),
        })
    }

    /// Unwrap `wrapped`, the row of `id` as it was read, through `custodian`
    /// — or, when the custodian no longer holds the root that row names, the
    /// row the table holds now. A root rotation ([`KeyRing::rotate_root`])
    /// that ran between the read and the unwrap wrote the row under its new
    /// root before it forgot the old one, so the row read again unwraps and
    /// the rotation goes unseen. Wraps are ordered against a rotation by
    /// `wrapping`; unwraps are not, since holding it from the read to the
    /// unwrap would hold every key miss for the rotation's whole pass.
    fn unwrap_row(&self, custodian: &dyn Custodian, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let first = custodian.unwrap(id, wrapped);
        if !matches!(first, Err(KeyError::Unavailable { .. })) || wrapped.root_epoch >= custodian.root_epoch() {
            return first;
        }
        match self.table.get(id)? {
            Some(KeyRow::Live { wrapped: now, .. }) if now.custodian == wrapped.custodian && now != *wrapped => {
                custodian.unwrap(id, &now)
            }
            _ => first,
        }
    }

    /// `realm`'s DATA generations, oldest first — every epoch but the stable
    /// one and the column keys'.
    fn data_epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        let mut e = self.table.epochs(realm)?;
        e.retain(|x| *x != STABLE_EPOCH && !is_column_epoch(*x));
        Ok(e)
    }

    /// Create a column key of `realm` as a whole: a fresh random key in the
    /// next unused column generation, wrapped by the realm's custodian under
    /// the realm's own identity. Refused for a shredded realm, which has
    /// nothing left to encrypt. A graph's column keys are made with
    /// [`KeyRing::create_column_key_in`], under its namespace's identity.
    pub fn create_column_key(&self, realm: Realm, now_ms: u64) -> Result<KeyId, KeyError> {
        self.create_column_key_past(realm, None, now_ms)
    }

    /// [`KeyRing::create_column_key`] in a generation past `past` as well as
    /// past every one the table holds. A key table restored from a copy older
    /// than a column generation does not hold it, and would make it again: a
    /// second key under an id values were sealed under, or, when another
    /// column key of the realm took it, one id in two keys, so a drop of one
    /// destroyed the other's. The server passes the newest generation its
    /// catalogue names in the realm (remediation plan M19).
    pub fn create_column_key_past(&self, realm: Realm, past: Option<KeyEpoch>, now_ms: u64) -> Result<KeyId, KeyError> {
        self.create_column(realm, None, past, now_ms, None)
    }

    /// A column key of the graph in namespace `ns` of `realm`
    /// ([`KeyId::column`]; remediation plan L-864): a fresh random key in the
    /// next column generation unused in the realm — past `past` too, as
    /// [`KeyRing::create_column_key_past`] — wrapped by the realm's custodian
    /// under the namespace's identity. A custodian with a key per namespace —
    /// OpenBao's per-realm Transit custodian — wraps it under the
    /// namespace's, which `DROP NAMESPACE` destroys, so a key-table backup
    /// from before the drop no longer unwraps it. Refused for a shredded
    /// realm, and for a dropped namespace: neither encrypts anything again.
    ///
    /// A drop recorded while the key is being made — after the look above,
    /// before the wrap — may have had the namespace's own copy at its
    /// custodian destroyed before the wrap, and a custodian that makes its
    /// key at a first wrap — OpenBao's Transit — made it again for this one,
    /// which nothing then destroys: the drop's own destruction is done. So
    /// the namespace is looked at again once the key is made, and a drop
    /// found then is finished here: the new key is destroyed, every
    /// custodian is asked again to destroy its copy of the namespace's own
    /// key ([`KeyRing::destroy_dropped_namespace_again`]), and the making is
    /// refused. A drop recorded after that second look destroys the
    /// custodian's copy after this wrap made it, as a drop always does.
    pub fn create_column_key_in(
        &self,
        realm: Realm,
        ns: Namespace,
        past: Option<KeyEpoch>,
        now_ms: u64,
    ) -> Result<KeyId, KeyError> {
        self.create_column_key_recorded(realm, ns, past, now_ms, None)
    }

    /// [`KeyRing::create_column_key_in`] for a column statement of the data
    /// directory `directory` — named by its canonical path — whose catalogue
    /// commit names the generation once this returns (L-1795): the key table
    /// records, in the write that makes the generation, that `directory`
    /// made it and does not name it yet. The statement settles the record
    /// once its commit lands ([`KeyRing::settle_column_keys_made`]); a
    /// record left is settled by the next start of `directory`, which keeps
    /// the generation its catalogue names and destroys one it does not
    /// ([`KeyRing::column_keys_made_for`]). No other directory's start reads
    /// it: one key table serves every directory booted with the same keys,
    /// a copy restored from a backup among them, and a generation one
    /// directory's catalogue does not name may be one another's names.
    pub fn create_column_key_for(
        &self,
        realm: Realm,
        ns: Namespace,
        past: Option<KeyEpoch>,
        now_ms: u64,
        directory: &str,
    ) -> Result<KeyId, KeyError> {
        self.create_column_key_recorded(realm, ns, past, now_ms, Some(directory))
    }

    /// End the record that each of `ids`, generations
    /// [`KeyRing::create_column_key_for`] made, is named by no catalogue of
    /// the directory it was made for: the commit that names it landed. One
    /// with no record is passed over.
    pub fn settle_column_keys_made(&self, ids: &[KeyId]) -> Result<(), KeyError> {
        self.table.settle_made_for(ids)
    }

    /// Every live column key generation, ascending, that
    /// [`KeyRing::create_column_key_for`] made for a statement of the data
    /// directory `directory` and whose record is not settled: one whose
    /// catalogue commit may not have landed. What a start of `directory`
    /// compares with the column keys its catalogue names (L-1795).
    pub fn column_keys_made_for(&self, directory: &str) -> Result<Vec<KeyId>, KeyError> {
        self.table.made_for(directory)
    }

    /// [`KeyRing::create_column_key_in`], the generation recorded as made
    /// for the data directory `made_for` where there is one.
    fn create_column_key_recorded(
        &self,
        realm: Realm,
        ns: Namespace,
        past: Option<KeyEpoch>,
        now_ms: u64,
        made_for: Option<&str>,
    ) -> Result<KeyId, KeyError> {
        let own = KeyId::namespace(realm, ns);
        if self.is_namespace_dropped(realm, ns)? {
            return Err(KeyError::Destroyed(own));
        }
        // The namespace's own key first, made here if it never wrote: what a
        // drop of the namespace or a shred of its realm destroys is that
        // key, and a custodian with a key per namespace destroys its own
        // with it — the one that wraps this column key too.
        self.namespace_key(realm, ns, now_ms)?;
        let made = self.create_column(realm, Some(ns), past, now_ms, made_for);
        if !self.is_namespace_dropped(realm, ns)? {
            return made;
        }
        counted!("keyring.column keys made while their namespace was dropped destroyed with it");
        if let Ok(id) = made {
            self.destroy_ids(&[id], now_ms)?;
        }
        self.destroy_dropped_namespace_again(realm, ns)?;
        Err(KeyError::Destroyed(own))
    }

    /// Ask every custodian again to destroy its copy of the own key of
    /// namespace `ns` of `realm`, which the key table holds destroyed or
    /// recorded doomed (remediation plan L-864): a custodian that makes its
    /// key at a first wrap — OpenBao's Transit, whose key of the namespace
    /// wraps its own key and its graph's column keys — makes it again for
    /// a column key wrapped for the namespace after the drop destroyed it,
    /// and nothing else destroys that one. Idempotent: a custodian that holds
    /// no copy, or none any more, has nothing to do. Refused for a namespace
    /// that is not dropped, whose key is live.
    pub fn destroy_dropped_namespace_again(&self, realm: Realm, ns: Namespace) -> Result<(), KeyError> {
        let own = KeyId::namespace(realm, ns);
        if !self.is_destroyed(own)? {
            return Err(KeyError::Unsupported {
                why: "a namespace's own key is destroyed again only once its drop is recorded",
            });
        }
        let mut failed = None;
        for c in self.configured() {
            if let Err(e) = c.destroy(own) {
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// A column key in the next column generation unused in `realm` — by a
    /// key of the realm as a whole or of any of its namespaces' graphs, so a
    /// generation names one key in the realm whatever its shape — past
    /// `past`, of namespace `ns`'s graph or of the realm as a whole —
    /// recorded as made for the data directory `made_for` where there is
    /// one ([`KeyRing::create_column_key_for`]).
    fn create_column(
        &self,
        realm: Realm,
        ns: Option<Namespace>,
        past: Option<KeyEpoch>,
        now_ms: u64,
        made_for: Option<&str>,
    ) -> Result<KeyId, KeyError> {
        if self.is_shredded(realm)? {
            return Err(KeyError::Destroyed(KeyId::new(realm, KeyEpoch(COLUMN_EPOCHS.start))));
        }
        // Each caller gets a column key of its own: a generation another
        // caller took between the look and the write is passed over.
        loop {
            let last = self
                .table
                .keys(realm)?
                .into_iter()
                .map(|id| id.epoch)
                .chain(past)
                .filter(|e| is_column_epoch(*e))
                .max()
                .map(|e| e.0);
            let next = match last {
                None => COLUMN_EPOCHS.start,
                Some(e) if e + 1 < COLUMN_EPOCHS.end => e + 1,
                Some(_) => {
                    return Err(KeyError::Unsupported {
                        why: "a realm has used every column key generation",
                    });
                }
            };
            let id = match ns {
                Some(ns) => KeyId::column(realm, ns, KeyEpoch(next)),
                None => KeyId::new(realm, KeyEpoch(next)),
            };
            if self.create_recorded(id, now_ms, made_for)? {
                sometimes!("keyring.created a column key", true);
                return Ok(id);
            }
        }
    }

    /// A sealer for column key `id`, on a stream reserved durably for it.
    /// Refused for anything that is not a live column key: a data generation
    /// seals rows, never a column.
    pub fn column_sealer(&self, id: KeyId) -> Result<Sealer, KeyError> {
        if !is_column_epoch(id.epoch) {
            return Err(KeyError::Unsupported {
                why: "a column is sealed only under a column key",
            });
        }
        let dek = self.key(id)?;
        // Served under the id it was made with, inside a statement, a column
        // key not moved yet seals nothing (L-1565): its nonce streams are
        // fenced under that id until the move takes the fence with it, and a
        // stream reserved under the new id before would be one the old id
        // handed out.
        if let (Some(ns), Some(_)) = (id.ns, self.unmoved(id)?) {
            return Err(KeyError::Unavailable {
                detail: format!(
                    "{} has not been moved under namespace {}'s own key yet, which is done outside a statement, so \
                     nothing is sealed under it until then: the server moves it once its key manager answers",
                    described(id),
                    ns.0
                ),
            });
        }
        let start = self.nonce_start()?;
        let stream = self.next_stream(id)?;
        Ok(Sealer::over(dek, stream, start))
    }

    /// `realm`'s stable key (see [`STABLE_EPOCH`]), created on first use.
    /// `Destroyed` once the realm was shredded.
    pub fn stable_key(&self, realm: Realm, now_ms: u64) -> Result<Arc<Dek>, KeyError> {
        let id = KeyId::new(realm, STABLE_EPOCH);
        match self.table.get(id)? {
            Some(_) => self.key(id),
            // A shredded realm — every data generation destroyed, or its
            // shred recorded — does not get a fresh stable key by asking.
            None if self.is_shredded(realm)? => Err(KeyError::Destroyed(id)),
            // Made here, or by another caller between the look and the
            // write: either way the row in the table is the realm's key.
            None => {
                self.create(id, now_ms)?;
                self.key(id)
            }
        }
    }

    /// Namespace `ns`'s own key, of `realm` ([`KeyId::namespace`];
    /// remediation plan NEW-3), created on first use: random, wrapped by the
    /// realm's custodian, never rotated. What a namespace's values are sealed
    /// under is derived from it and the realm's generation
    /// ([`KeyRing::sealer_in`]), and its schema names are keyed by it, so
    /// equal names in two namespaces of one realm hash apart. `Destroyed`
    /// once the namespace was dropped ([`KeyRing::drop_namespace`]) or its
    /// realm shredded: neither gets a fresh key by asking.
    pub fn namespace_key(&self, realm: Realm, ns: Namespace, now_ms: u64) -> Result<Arc<Dek>, KeyError> {
        let id = KeyId::namespace(realm, ns);
        if let Some(dek) = self.resident_hit(id) {
            return Ok(dek);
        }
        match self.table.get(id)? {
            Some(_) => self.key(id),
            None if self.is_shredded(realm)? => Err(KeyError::Destroyed(id)),
            // Made here, or by another first write between the look and the
            // write: either way the row in the table is the namespace's key.
            None => {
                self.create(id, now_ms)?;
                self.key(id)
            }
        }
    }

    /// The highest LIVE epoch of `realm`. A realm whose shred is recorded has
    /// none, whatever its rows still say.
    pub fn current_epoch(&self, realm: Realm) -> Result<KeyEpoch, KeyError> {
        if self.shred_recorded(realm)? {
            return Err(KeyError::Unprovisioned(KeyId::new(realm, KeyEpoch(1))));
        }
        let mut epochs = self.data_epochs(realm)?;
        epochs.reverse();
        for epoch in epochs {
            let id = KeyId::new(realm, epoch);
            if let Some(KeyRow::Live { .. }) = self.table.get(id)? {
                return Ok(epoch);
            }
        }
        Err(KeyError::Unprovisioned(KeyId::new(realm, KeyEpoch(1))))
    }

    /// Whether `realm`'s shred is recorded ([`KeyTable::begin_shred`]),
    /// finished or not.
    fn shred_recorded(&self, realm: Realm) -> Result<bool, KeyError> {
        Ok(self.table.shreds()?.contains_key(&realm))
    }

    /// Whether `realm` was shredded: its shred is recorded, or it has had
    /// data generations and none is live.
    pub fn is_shredded(&self, realm: Realm) -> Result<bool, KeyError> {
        if self.shred_recorded(realm)? {
            return Ok(true);
        }
        if self.data_epochs(realm)?.is_empty() {
            return Ok(false);
        }
        match self.current_epoch(realm) {
            Ok(_) => Ok(false),
            Err(KeyError::Unprovisioned(_)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Every shredded realm the key table knows — how a restarted server
    /// learns which tenants it must refuse, from the keys themselves. A shred
    /// a crash interrupted is among them: it is a shred from the moment it is
    /// recorded.
    pub fn shredded_realms(&self) -> Result<Vec<Realm>, KeyError> {
        let mut out: std::collections::BTreeSet<Realm> = self.table.shreds()?.into_keys().collect();
        for realm in self.table.realms()? {
            if !out.contains(&realm) && self.is_shredded(realm)? {
                out.insert(realm);
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Make sure `realm` has a live key, creating epoch 1 if it has none.
    /// Idempotent. A realm whose every epoch was destroyed is NOT
    /// re-provisioned silently — that is a shredded tenant. One shredded by
    /// [`KeyRing::destroy_realm`] is never keyed again, by this or by a
    /// rotation: its shred is recorded, and its id is retired.
    pub fn provision(&self, realm: Realm, now_ms: u64) -> Result<KeyId, KeyError> {
        match self.current_epoch(realm) {
            Ok(epoch) => Ok(KeyId::new(realm, epoch)),
            Err(KeyError::Unprovisioned(_)) => {
                // Listed once, after the look for a live generation: another
                // first write may have made the realm's key between the two.
                let epochs = self.data_epochs(realm)?;
                if !epochs.is_empty() {
                    // A generation where the look found none live: made by
                    // another first write since — it stands, and is the
                    // realm's — or every one the realm had is destroyed. Told
                    // apart by a second look; the first write was refused as
                    // a shredded realm's (found by L-1579's measurement).
                    return match self.current_epoch(realm) {
                        Ok(epoch) => {
                            counted!("keyring.a first write found the key another had made");
                            Ok(KeyId::new(realm, epoch))
                        }
                        Err(KeyError::Unprovisioned(_)) => {
                            Err(KeyError::Destroyed(KeyId::new(realm, epochs.last().copied().unwrap_or(KeyEpoch(1)))))
                        }
                        Err(e) => Err(e),
                    };
                }
                let id = KeyId::new(realm, KeyEpoch(1));
                if self.create(id, now_ms)? {
                    return Ok(id);
                }
                // Another first write made it between this one's look and its
                // write: that key stands, and is the realm's.
                counted!("keyring.a first write found the key another had made");
                match self.table.get(id)? {
                    Some(KeyRow::Live { .. }) => Ok(id),
                    _ => Err(KeyError::Destroyed(id)),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Make the key `id`, unless the table already holds a row for it —
    /// another caller made it between this one's look and its write — when
    /// that row stands and nothing is written. `Ok(true)` when this made it.
    fn create(&self, id: KeyId, now_ms: u64) -> Result<bool, KeyError> {
        self.create_recorded(id, now_ms, None)
    }

    /// [`KeyRing::create`], the key recorded, in the write that makes it, as
    /// made for a column statement of the data directory `made_for`
    /// ([`KeyTable::put_new_made_for`]; L-1795).
    fn create_recorded(&self, id: KeyId, now_ms: u64, made_for: Option<&str>) -> Result<bool, KeyError> {
        // Nothing is made for a key whose destruction is recorded — a realm
        // whose shred has begun. Asked here so no custodian wraps it; a shred
        // recorded between this look and the write below is refused by the
        // table, under its own lock.
        if self.table.doomed(id)? {
            counted!("keyring.keys of a doomed realm or generation refused");
            return Err(KeyError::Destroyed(id));
        }
        // From the look at who holds the realm's keys to the row's write, no
        // move of them (L-1708): the key is made before a move, and moved
        // with the rest, or after it, by the custodian the realm moved to.
        let making = self.making(id.realm);
        // Nor for a realm whose current key was wrapped by a custodian
        // nothing registers — a customer-held key the configuration no
        // longer declares. The realm is bound to nothing, so the default
        // would wrap this key: a rotation would move the realm off its
        // tenant's key without the second key administrator an unbind waits
        // for, and the next start would find nothing to report (the R4
        // review's F184).
        if let Some(name) = self.held_by_unregistered(id.realm)? {
            counted!("keyring.keys refused for a realm held by a custodian not registered");
            return Err(KeyError::Unavailable {
                detail: format!(
                    "realm {}'s keys are held by the custodian {name:?}, which is not configured, and a new key \
                     would move the realm off it",
                    id.realm.0
                ),
            });
        }
        let material = KeyMaterial::generate(self.rng.as_ref())?;
        let custodian = self.custodian_for_realm(id.realm);
        let wrapping = self.wrapping.read().unwrap_or_else(|e| e.into_inner());
        let wrapped = custodian.wrap(id, &material)?;
        crash_point("keyring.between_wrap_and_persist");
        let row = KeyRow::Live {
            wrapped,
            created_at_ms: now_ms,
        };
        let made = match made_for {
            Some(dir) => self.table.put_new_made_for(id, row, dir)?,
            None => self.table.put_new(id, row)?,
        };
        drop(wrapping);
        drop(making);
        if made {
            self.changes.fetch_add(1, Ordering::Release);
            counted!("keyring.keys created");
            self.copies_lack(id, now_ms);
            // A kept realm's key is held from here, as an unwrap would hold
            // it: it is opened outside any statement — a bookmark, on a
            // session's worker — where nothing resolves it at a start, so a
            // rotation's new generation under a remote custodian would
            // otherwise never become resident. So is every key a remote
            // custodian makes (remediation plan M26): what made it inside a
            // statement or a pass — a first write's sealer, an opt-in's
            // rewrite of a realm with no keys yet, the store's integrity key
            // on first use — asks for it next, and a pass already running
            // when another thread made it — a rotation by the schedule while
            // a spill or a compaction re-seals — asks for it as the realm's
            // current generation; either was refused it as pending, its
            // start having resolved only the keys that existed then. The
            // material is here, so holding it costs no round trip, and saves
            // the next statement's. And since a full cache may give it up
            // again before they ask, a remote custodian's key goes into what
            // each running pass that may open it carries too.
            // A local custodian's key is unwrapped in-process wherever it is
            // missed. Refused if it was doomed meanwhile, as an unwrap's
            // would be.
            let remote = custodian.is_remote();
            if remote || self.kept.read().unwrap_or_else(|e| e.into_inner()).contains(&id.realm) {
                let dek = Arc::new(Dek::from_bytes(id, *material.expose()));
                if self.admit(id, Arc::clone(&dek), remote) && remote {
                    self.carry_made(id, &dek);
                }
            }
            self.note(KeyEvent::Created(id));
        }
        Ok(made)
    }

    /// Say that every copy of the keys made before now lacks `id`, a key just
    /// made: by name, [`NAMED_A_MINUTE`] a minute, and that there are more past
    /// that. Nothing of a table kept in memory, which has no copies.
    fn copies_lack(&self, id: KeyId, now_ms: u64) {
        if self.table.file().is_none() {
            return;
        }
        let nth = {
            let mut named = self.named.lock().unwrap_or_else(|e| e.into_inner());
            let minute = now_ms / 60_000;
            if named.0 != minute {
                *named = (minute, 0);
            }
            named.1 = named.1.saturating_add(1);
            named.1
        };
        if nth <= NAMED_A_MINUTE {
            engram_observe::log_warn!(
                "[engram-keys] a new key was made: {}. What is written under it opens with no copy of the keystore and \
                 its key table made before now: make a new copy",
                described(id)
            );
        } else if nth == NAMED_A_MINUTE + 1 {
            engram_observe::log_warn!(
                "[engram-keys] more new keys were made this minute than are named here, and no copy of the keystore and \
                 its key table made before now holds them: make a new copy"
            );
        }
    }

    /// How many live keys a copy of the key table lacks: those `held`, asked with
    /// each key's id and when its row says it was made, says no of. A key whose
    /// destruction has begun is not asked for, as a proof of a copy does not ask
    /// for it. `copy` names the proof `held` answers from: the table is walked
    /// once for each, and again once this ring made or destroyed a key.
    pub fn keys_no_copy_holds(&self, copy: [u8; 32], held: &dyn Fn(KeyId, u64) -> bool) -> Result<u64, KeyError> {
        let changes = self.key_changes();
        let mut counted = self.newer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, of, lacking)) = *counted {
            if at == changes && of == copy {
                return Ok(lacking);
            }
        }
        let mut lacking = 0;
        for realm in self.table.realms()? {
            for id in self.table.keys(realm)? {
                if let Some(KeyRow::Live { created_at_ms, .. }) = self.table.get(id)? {
                    lacking += u64::from(!held(id, created_at_ms) && !self.table.doomed(id)?);
                }
            }
        }
        *counted = Some((changes, copy, lacking));
        Ok(lacking)
    }

    /// The file the ring's key table is kept in, where it is kept in one.
    pub fn table_file(&self) -> Option<&std::path::Path> {
        self.table.file()
    }

    /// Start a new generation for `realm`: new writes seal under it, and every
    /// older live generation keeps opening what it sealed. Rotation never
    /// invalidates a ciphertext; compaction re-seals old values in passing.
    pub fn rotate(&self, realm: Realm, now_ms: u64) -> Result<KeyEpoch, KeyError> {
        let last = self.data_epochs(realm)?.last().copied().unwrap_or(KeyEpoch(0));
        let next = KeyEpoch(last.0.checked_add(1).ok_or(KeyError::Unsupported {
            why: "a realm has used every key generation",
        })?);
        // A rotation that raced another to `next` finds the realm rotated:
        // the other's key stands, and is the realm's new generation.
        if self.create(KeyId::new(realm, next), now_ms)? {
            counted!("keyring.rotations");
        }
        Ok(next)
    }

    /// After the key table was found restored from an older copy
    /// ([`KeyTable::restored`]): rotate every live realm to a fresh
    /// generation, then settle the restore. A restored table's fences are
    /// rewound, so its keys' streams past them may already have sealed values;
    /// it closes those fences itself, and this moves every live realm onto a
    /// key with streams no one has used, before anything is sealed (remediation
    /// plan M19). Called once the custodians are registered and the bindings
    /// adopted, so each rotation is wrapped by its realm's own custodian.
    /// Returns each live realm and its new generation, or why it could not
    /// be moved; nothing when the table was not restored.
    ///
    /// A realm that could not be moved — its custodian, a tenant's own key in
    /// an OpenBao that does not answer, refused the wrap — stops no other:
    /// its fence is closed, so nothing is sealed under its rewound key and
    /// its writes are refused by name until it moves, while every other realm
    /// is served. The restore is settled only once every realm has moved, so
    /// the next call (the next start) moves what this one left, and moves
    /// again a realm moved already, which costs a generation and nothing
    /// else.
    pub fn settle_restore(&self, now_ms: u64) -> Result<Settled, KeyError> {
        if !self.table.restored() {
            return Ok(Vec::new());
        }
        let mut moved = Vec::new();
        for realm in self.table.realms()? {
            match self.current_epoch(realm) {
                Ok(_) => moved.push((realm, self.rotate(realm, now_ms))),
                // Shredded, or holding no data generation: nothing seals.
                Err(KeyError::Unprovisioned(_)) => {}
                Err(e) => moved.push((realm, Err(e))),
            }
        }
        let rotated = moved.iter().filter(|(_, m)| m.is_ok()).count();
        counted!("keyring.realms rotated after a restore", rotated as u64);
        if rotated == moved.len() {
            self.table.settle_restore()?;
        } else {
            counted!("keyring.realms left on a restored fence", (moved.len() - rotated) as u64);
        }
        Ok(moved)
    }

    /// Whether nothing more is sealed under `id` because its fence was closed
    /// when the key table was found restored from an older copy
    /// ([`KeyTable::fence_closed`]). [`KeyRing::settle_restore`] moves every
    /// realm's data off such a key; a column key's generation is left closed
    /// until the column key is rotated, and a write it would seal is refused
    /// by name meanwhile — so the server names each such column key at its
    /// boot and in its listing of encrypted properties.
    pub fn fence_closed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.table.fence_closed(self.unmoved(id)?.unwrap_or(id))
    }

    /// Whether the key table holds a row for `id`, live or a tombstone, read
    /// from the table alone — for a namespace's column key not moved yet,
    /// its row in the realm's shape ([`KeyRing::move_column_key`]). A column
    /// generation the server's catalogue names and the table does not hold
    /// was made after the copy a restored table was taken from (remediation
    /// plan M19): nothing is sealed under it again, and nothing sealed under
    /// it opens.
    pub fn in_table(&self, id: KeyId) -> Result<bool, KeyError> {
        Ok(self.table.get(id)?.is_some() || self.unmoved(id)?.is_some())
    }

    /// Whether column generation `id`, which the key table does not hold, was
    /// lost by a restore of the table — made after the copy it was put back
    /// from — rather than never made (remediation plan L-1406;
    /// [`KeyTable::lost`]). A lost generation opens nothing and seals
    /// nothing, as a destroyed one; a catalogue that names a generation never
    /// made was altered or damaged, and a statement that needs it is refused
    /// by name.
    pub fn lost_in_restore(&self, id: KeyId) -> Result<bool, KeyError> {
        if self.in_table(id)? {
            return Ok(false);
        }
        self.table.lost(id)
    }

    /// Give back the key table's hold for this process ([`KeyTable::release`]),
    /// once nothing that writes it runs: a database's close.
    pub fn release_table(&self) {
        self.table.release();
    }

    /// Destroy one key: [`KeyRing::destroy_ids`] of it alone — a generation,
    /// or a namespace's own key ([`KeyId::namespace`]), which is that
    /// namespace's drop. The whole id is destroyed, its namespace with it:
    /// the realm and epoch alone would name the realm's own key at that
    /// epoch, and a namespace's id carries the stable key's. See the module
    /// docs for when a shred is complete.
    pub fn destroy(&self, id: KeyId, now_ms: u64) -> Result<(), KeyError> {
        match self.table.get(self.unmoved(id)?.unwrap_or(id))? {
            Some(KeyRow::Live { .. }) => self.destroy_ids(&[id], now_ms),
            Some(KeyRow::Destroyed { .. }) => Ok(()),
            None => Err(KeyError::Unprovisioned(id)),
        }
    }

    /// Destroy generations `epochs` of `realm` together — every generation of
    /// a column key, at its drop (remediation plan NEW-8). Their destruction
    /// is recorded first, in one durable write, and from then on none of them
    /// opens; then each custodian destroys its own copy where it holds one,
    /// each row becomes a tombstone, and the process forgets the unwrapped
    /// keys. A crash after the record leaves completion work, which
    /// [`KeyRing::resume_destruction`] finishes.
    pub fn destroy_keys(&self, realm: Realm, epochs: &[KeyEpoch], now_ms: u64) -> Result<(), KeyError> {
        let ids: Vec<KeyId> = epochs.iter().map(|&epoch| KeyId::new(realm, epoch)).collect();
        self.destroy_ids(&ids, now_ms)
    }

    /// Destroy the keys `ids` together, in the shape of
    /// [`KeyRing::destroy_keys`]: their destruction recorded first, in one
    /// durable write, then each one's completion work. A key derived from one
    /// of them ([`KeyId::in_namespace`]) goes with it; a derived key is never
    /// in the table, so it is never named here. Each key's completion is
    /// tried before the first failure is returned: one whose custodian could
    /// not destroy its own copy — a namespace's Transit key, under OpenBao —
    /// keeps no other key's row live meanwhile.
    pub fn destroy_ids(&self, ids: &[KeyId], now_ms: u64) -> Result<(), KeyError> {
        if ids.iter().any(|id| id.is_derived()) {
            return Err(KeyError::Unsupported {
                why: "a namespace's key at one generation is derived: it goes with its namespace's key, or with its realm's generation",
            });
        }
        // A namespace's column key not moved yet from the realm's shape is
        // destroyed where it is as well (remediation plan L-864). A table
        // that does not answer for one is no reason not to record the rest:
        // the record comes first.
        let mut every = ids.to_vec();
        for &id in ids {
            if let Ok(Some(realms)) = self.unmoved(id) {
                if !every.contains(&realms) {
                    every.push(realms);
                }
            }
        }
        let ids = &every[..];
        if let Err(e) = self.table.begin_destroy(ids, now_ms) {
            if self.destruction_stands(ids) {
                counted!("keyring.destructions recorded by a table write that failed after it");
                self.condemn_keys(ids);
            }
            return Err(e);
        }
        self.condemn_keys(ids);
        crash_point("keyring.after_destroy_recorded");
        let mut failed: Option<KeyError> = None;
        for &id in ids {
            if let Err(e) = self.finish_destroy(id, now_ms) {
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Drop namespace `ns` of `realm` — `DROP NAMESPACE` as a crypto-shred
    /// (remediation plan NEW-3): its own key ([`KeyId::namespace`]) is
    /// destroyed, so every key derived from it, at every generation of the
    /// realm, can never be made again, and nothing the namespace sealed
    /// opens; `also` — the namespace's column keys — go in the same record.
    /// The realm's other namespaces derive from keys of their own and are
    /// untouched.
    ///
    /// The shape of NEW-8: the destruction is recorded, durably, in one write
    /// before any key is destroyed, and from the record on nothing of the
    /// namespace opens and no key is made for it — a namespace that never
    /// sealed anything is recorded too, so it is never keyed afterwards. The
    /// tombstones and each custodian's destroy are completion work, which
    /// [`KeyRing::resume_destruction`] finishes after a crash.
    pub fn drop_namespace(&self, realm: Realm, ns: Namespace, also: &[KeyId], now_ms: u64) -> Result<(), KeyError> {
        let id = KeyId::namespace(realm, ns);
        let mut ids = vec![id];
        ids.extend(also.iter().copied().filter(|k| k.realm == realm && *k != id));
        self.destroy_ids(&ids, now_ms)?;
        counted!("keyring.namespaces dropped");
        Ok(())
    }

    /// Whether namespace `ns` of `realm` holds a live key of its own: it has
    /// sealed something, or keyed its schema names. Read from the table
    /// alone.
    pub fn namespace_keyed(&self, realm: Realm, ns: Namespace) -> Result<bool, KeyError> {
        Ok(matches!(self.table.get(KeyId::namespace(realm, ns))?, Some(KeyRow::Live { .. })))
    }

    /// Whether namespace `ns` of `realm` was dropped
    /// ([`KeyRing::drop_namespace`]), or its realm shredded: its key is a
    /// tombstone or its destruction is recorded. Read from the table alone.
    pub fn is_namespace_dropped(&self, realm: Realm, ns: Namespace) -> Result<bool, KeyError> {
        self.is_destroyed(KeyId::namespace(realm, ns))
    }

    /// Every namespace whose key the table holds destroyed, or recorded
    /// doomed — how a restarted server learns which namespaces it must
    /// refuse, and whose rows compaction drops, from the keys themselves. A
    /// shredded realm's namespaces are not listed: the realm's shred covers
    /// them ([`KeyRing::shredded_realms`]).
    pub fn dropped_namespaces(&self) -> Result<Vec<(Realm, Namespace)>, KeyError> {
        let shredded = self.table.shreds()?;
        let mut out = std::collections::BTreeSet::new();
        let namespace_key = |id: KeyId| {
            id.ns
                .filter(|_| id.epoch == STABLE_EPOCH && !shredded.contains_key(&id.realm))
                .map(|ns| (id.realm, ns))
        };
        for realm in self.table.realms()? {
            for id in self.table.keys(realm)? {
                if let Some(c) = namespace_key(id) {
                    if self.is_destroyed(id)? {
                        out.insert(c);
                    }
                }
            }
        }
        // A namespace recorded doomed before it ever had a key has no row.
        out.extend(self.table.pending_destroys()?.into_iter().filter_map(namespace_key));
        Ok(out.into_iter().collect())
    }

    /// Record in this process that `realm` is doomed — after the table has
    /// it durably — and forget what it holds unwrapped of it. A holder of
    /// one of its keys must look again. The key-change count moves last
    /// (the review of the R4 review's F228): a holder that reads the moved
    /// count and then fetches a key of the realm misses the cache and is
    /// refused, so none holds a doomed key at a count that covers its doom.
    fn condemn_realm(&self, realm: Realm) {
        {
            let mut dooming = self.dooming.write().unwrap_or_else(|e| e.into_inner());
            dooming.insert(Doomed::Realm(realm));
            self.anything_doomed.store(true, Ordering::Release);
        }
        self.forget_resident(realm, |_| true);
        self.forget_carried();
        self.changes.fetch_add(1, Ordering::Release);
    }

    /// [`KeyRing::condemn_realm`] for the keys `ids` — and every key derived
    /// from one of them ([`takes`]).
    fn condemn_keys(&self, ids: &[KeyId]) {
        {
            let mut dooming = self.dooming.write().unwrap_or_else(|e| e.into_inner());
            dooming.extend(ids.iter().map(|id| Doomed::Key(*id)));
            self.anything_doomed.store(true, Ordering::Release);
        }
        // A key takes only keys of its own realm with it.
        let realms: BTreeSet<Realm> = ids.iter().map(|id| id.realm).collect();
        for realm in realms {
            self.forget_resident(realm, |held| ids.iter().any(|d| takes(*d, *held)));
        }
        self.forget_carried();
        self.changes.fetch_add(1, Ordering::Release);
    }

    /// `keys`, as a set a pass carries ([`Resolved`]), registered so a
    /// destruction recorded while it runs takes its keys out
    /// ([`KeyRing::forget_carried`]), and a remote custodian's key made
    /// meanwhile that `covers` takes goes in ([`KeyRing::carry_made`]).
    ///
    /// A destruction recorded while `keys` were being collected — a start
    /// waits out a custodian's round trip for each key it misses — took its
    /// keys out of every set registered then, and this one was not yet (the
    /// M26 review's follow-up, reviewed): so once it is registered, what this
    /// process has recorded doomed is taken out of it here. A destruction
    /// recorded after that finds it registered — `condemn_realm` and
    /// `condemn_keys` record before they take the registry — so none is
    /// missed either way. With nothing ever recorded doomed, the check is
    /// one atomic load.
    fn carried_set(&self, keys: Vec<(KeyId, Arc<Dek>)>, covers: Covers) -> Arc<Carried> {
        let set = Arc::new(Carried {
            keys: RwLock::new(keys),
            covers,
        });
        {
            let mut c = self.carrying.lock().unwrap_or_else(|e| e.into_inner());
            if c.sets.len() >= c.prune_at {
                c.sets.retain(|w| w.strong_count() > 0);
                c.prune_at = (c.sets.len() * 2).max(64);
            }
            c.sets.push(Arc::downgrade(&set));
        }
        counted!("keyring.carried key sets registered");
        if self.anything_doomed.load(Ordering::Acquire) {
            let dooming = self.dooming.read().unwrap_or_else(|e| e.into_inner());
            let mut keys = set.write();
            let before = keys.len();
            keys.retain(|(id, _)| !condemned(&dooming, *id));
            if keys.len() < before {
                counted!("keyring.keys a destruction took out of running work", (before - keys.len()) as u64);
            }
        }
        set
    }

    /// Put `id`, a remote custodian's key just made, into every set a
    /// running pass carries that takes it ([`Covers`]): a pass
    /// re-sealing under a generation the rotation schedule made after it
    /// began asks for it as the realm's current one, and the cache, which
    /// holds it from its making, may have given it up to other tenants'
    /// keys by then (the M26 review's follow-up, reviewed). A destruction of
    /// it recorded meanwhile takes it out again: recorded before the check
    /// below, the check sees it; after, its own pass over the sets does.
    fn carry_made(&self, id: KeyId, dek: &Arc<Dek>) {
        let mut took = false;
        {
            let c = self.carrying.lock().unwrap_or_else(|e| e.into_inner());
            for set in c.sets.iter().filter_map(std::sync::Weak::upgrade) {
                if !set.covers.takes(id) {
                    continue;
                }
                let mut keys = set.write();
                if let Err(at) = keys.binary_search_by_key(&id, |(k, _)| *k) {
                    keys.insert(at, (id, Arc::clone(dek)));
                    took = true;
                }
            }
        }
        if took {
            counted!("keyring.keys made while work ran put into what it carries");
            if self.destruction_recorded(id) {
                self.forget_carried();
            }
        }
    }

    /// Take every key this process has recorded doomed out of every set a
    /// running pass carries (the M26 review's follow-up): from the record on
    /// [`KeyRing::key`] refuses such a key, and here the pass's own copy of it
    /// is let go of, so the key is freed once no value is being opened under
    /// it, not when a long pass ends. A statement keeps its copy until it
    /// ends (remediation plan L-1464).
    fn forget_carried(&self) {
        let dooming = self.dooming.read().unwrap_or_else(|e| e.into_inner());
        let mut c = self.carrying.lock().unwrap_or_else(|e| e.into_inner());
        c.sets.retain(|w| {
            let Some(set) = w.upgrade() else {
                return false;
            };
            let mut keys = set.write();
            let before = keys.len();
            keys.retain(|(id, _)| !condemned(&dooming, *id));
            if keys.len() < before {
                counted!("keyring.keys a destruction took out of running work", (before - keys.len()) as u64);
            }
            true
        });
    }

    /// Whether the key table records the destruction of `ids` — one of
    /// them doomed or a tombstone — after a write of the record that
    /// returned an error: the table's own rewrite landed, and its ledger,
    /// its directory's sync or its witness did not. The record stands, and
    /// the next start finishes it; from it on nothing under it opens, in
    /// this process too (remediation plan NEW-8). A table that cannot say
    /// is taken as holding none.
    fn destruction_stands(&self, ids: &[KeyId]) -> bool {
        ids.iter().any(|id| self.is_destroyed(*id).unwrap_or(false))
    }

    /// The completion work of one doomed generation, idempotent: the
    /// custodian destroys its own copy, then the row becomes a tombstone. In
    /// that order, so the row still names the custodian when it is asked, and
    /// a crash between finds the row live and asks again. `Ok(true)` when
    /// this wrote the tombstone; `false` when one was there already.
    ///
    /// A live row whose custodian this process does not have configured is
    /// left live, and doomed, with an error naming the custodian: its copy —
    /// under OpenBao, a namespace's own Transit key — is what a key-table
    /// backup unwraps the key through, so a tombstone written without asking
    /// it would report a destruction that did not reach the backup. A start
    /// with the custodian configured finishes it, as it finishes a realm's
    /// shred that refused the same case.
    ///
    /// Every other custodian this process has configured is asked too, for a
    /// key the table held live (remediation plan NEW-3's follow-up): a rewrap
    /// moves a realm's rows to another custodian — `BIND REALM … KEYS` — and
    /// leaves what the one before holds of them, the server's own Transit key
    /// for a namespace's key among it, through which a key-table backup from
    /// before the move still unwraps the key. A destroy is idempotent, and
    /// asks nothing of a custodian that never held the key.
    fn finish_destroy(&self, id: KeyId, now_ms: u64) -> Result<bool, KeyError> {
        let custodian = match self.table.get(id)? {
            Some(KeyRow::Destroyed { .. }) => return Ok(false),
            Some(KeyRow::Live { wrapped, .. }) => {
                Some(self.custodian_named(id.realm, &wrapped.custodian).map_err(|_| KeyError::Unavailable {
                    detail: format!(
                        "no custodian named {:?} is configured, so its copy of {id} is not destroyed",
                        wrapped.custodian
                    ),
                })?)
            }
            None => None,
        };
        if let Some(c) = custodian {
            c.destroy(id)?;
            for other in self.configured().into_iter().filter(|o| o.name() != c.name()) {
                other.destroy(id)?;
            }
        }
        self.table.put(
            id,
            KeyRow::Destroyed {
                destroyed_at_ms: now_ms,
            },
        )?;
        self.changes.fetch_add(1, Ordering::Release);
        self.forget_resident(id.realm, |held| takes(id, *held));
        counted!("keyring.keys destroyed");
        Ok(true)
    }

    /// Whether the key table holds generation `id` destroyed — a tombstone,
    /// or a destruction recorded and not yet finished, which opens nothing
    /// already — read from the table alone, so no custodian is asked to
    /// unwrap a key only to learn whether it is gone.
    pub fn is_destroyed(&self, id: KeyId) -> Result<bool, KeyError> {
        // A namespace's column key not moved yet is read where it is.
        let at = self.unmoved(id)?.unwrap_or(id);
        Ok(matches!(self.table.get(at)?, Some(KeyRow::Destroyed { .. })) || self.table.doomed(at)?)
    }

    /// Destroy every generation of `realm` — the tenant shred — and then
    /// whatever each custodian that wrapped them holds for the realm.
    ///
    /// One step (remediation plan NEW-8): the shred is recorded, durably,
    /// before any generation is destroyed, naming the custodians that wrapped
    /// the realm's keys, and from then on nothing of the realm opens and no
    /// key is made for it. The tombstones and the custodians' destroys are
    /// completion work: an error, or a crash, leaves the realm shredded with
    /// the work unfinished, and asking again — or
    /// [`KeyRing::resume_destruction`] at the next start — finishes it.
    /// Returns how many keys the realm had — its generations and its
    /// namespaces' keys.
    pub fn destroy_realm(&self, realm: Realm, now_ms: u64) -> Result<usize, KeyError> {
        let mut custodians = std::collections::BTreeSet::new();
        for id in self.table.keys(realm)? {
            if let Some(KeyRow::Live { wrapped, .. }) = self.table.get(id)? {
                custodians.insert(wrapped.custodian);
            }
        }
        let recorded = self.table.begin_shred(
            realm,
            ShredRecord {
                begun_at_ms: now_ms,
                custodians: custodians.into_iter().collect(),
                complete: false,
            },
        );
        if let Err(e) = recorded {
            // As a key's destruction whose record stands though its write
            // failed after it ([`KeyRing::destroy_ids`]).
            if self.table.shreds().is_ok_and(|s| s.contains_key(&realm)) {
                counted!("keyring.destructions recorded by a table write that failed after it");
                self.condemn_realm(realm);
            }
            return Err(e);
        }
        sometimes!("keyring.a shred was recorded before any of its keys was destroyed", true);
        self.condemn_realm(realm);
        crash_point("keyring.after_shred_recorded");
        self.complete_shred(realm, now_ms)
    }

    /// The completion work of `realm`'s recorded shred, idempotent: every
    /// key still live — a generation, a namespace's key — becomes a
    /// tombstone, each custodian the record names destroys what it holds for
    /// the realm, and the record is marked finished. Returns how many keys
    /// the realm had.
    ///
    /// The custodians are listed again from the realm's live rows before any
    /// is destroyed (the R3 review of NEW-8+L10): [`KeyRing::destroy_realm`]
    /// lists them before its record, with no lock across the two, so a row a
    /// rewrap moved — or a first namespace key wrapped — in between names a
    /// custodian the record does not. From the record on no live row can be
    /// written, so this listing is whole, and what it adds is recorded,
    /// durably, before the tombstones take the rows that name it. A shred an
    /// older build left part-done is covered the same way. Every custodian is
    /// asked before the first failure is returned, so one that cannot answer
    /// keeps no other's key alive.
    fn complete_shred(&self, realm: Realm, now_ms: u64) -> Result<usize, KeyError> {
        let keys = self.table.keys(realm)?;
        let Some(mut record) = self.table.shreds()?.remove(&realm) else {
            return Ok(0);
        };
        if record.complete {
            return Ok(keys.len());
        }
        let mut missed: Vec<String> = Vec::new();
        for &id in &keys {
            if let Some(KeyRow::Live { wrapped, .. }) = self.table.get(id)? {
                if !record.custodians.contains(&wrapped.custodian) && !missed.contains(&wrapped.custodian) {
                    missed.push(wrapped.custodian);
                }
            }
        }
        if !missed.is_empty() {
            self.table.begin_shred(
                realm,
                ShredRecord {
                    begun_at_ms: record.begun_at_ms,
                    custodians: missed.clone(),
                    complete: false,
                },
            )?;
            counted!("keyring.custodians a shred's record missed, added before its keys were destroyed");
            record.custodians.extend(missed);
        }
        // A key whose custodian could not destroy its own copy — a
        // namespace's Transit key, under OpenBao — keeps its row for the next
        // attempt; every other key is still destroyed, and every custodian
        // still asked, before the first failure is returned.
        let mut failed: Option<KeyError> = None;
        for &id in &keys {
            match self.finish_destroy(id, now_ms) {
                Ok(true) => crash_point("keyring.between_shred_tombstones"),
                Ok(false) => {}
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
        self.evict(realm);
        for name in &record.custodians {
            let done = match self.custodian_by_name(name) {
                Some(c) => c.destroy_realm(realm),
                None => Err(KeyError::Unavailable {
                    detail: format!(
                        "no custodian named {name:?} is configured, so what it holds for realm {} is not destroyed",
                        realm.0
                    ),
                }),
            };
            if let Err(e) = done {
                failed.get_or_insert(e);
            }
        }
        // And every other custodian configured (remediation plan NEW-3's
        // follow-up): one that wrapped the realm before a rewrap moved its
        // rows away — the server's own key manager, before `BIND REALM …
        // KEYS` — names no live row, so neither the record nor the listing
        // above has it, and it keeps its Transit key for the realm, which a
        // key-table backup from before the move unwraps the realm's keys
        // through. Idempotent: one that never held the realm holds nothing.
        for c in self.configured() {
            if record.custodians.iter().any(|n| n == c.name()) {
                continue;
            }
            if let Err(e) = c.destroy_realm(realm) {
                failed.get_or_insert(e);
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        self.table.finish_shred(realm)?;
        counted!("keyring.shreds finished");
        Ok(keys.len())
    }

    /// Finish every destruction a crash or an error left unfinished — a
    /// realm's shred whose tombstones or custodian destroys did not all land,
    /// a column key's generations recorded doomed — before anything is
    /// served (remediation plan NEW-8). Meanwhile they open nothing already:
    /// this is completion, not the shred. Each one is reported, finished or
    /// not; one that stops again is left for the next start.
    pub fn resume_destruction(&self, now_ms: u64) -> Result<Resumed, KeyError> {
        let mut out = Resumed {
            realms: Vec::new(),
            keys: Vec::new(),
        };
        for (realm, record) in self.table.shreds()? {
            if record.complete {
                continue;
            }
            self.condemn_realm(realm);
            let done = self.complete_shred(realm, now_ms);
            if done.is_ok() {
                counted!("keyring.destructions finished after a restart");
            }
            out.realms.push((realm, done));
        }
        for id in self.table.pending_destroys()? {
            self.condemn_keys(&[id]);
            let done = self.finish_destroy(id, now_ms).map(|_| ());
            if done.is_ok() {
                counted!("keyring.destructions finished after a restart");
            }
            out.keys.push((id, done));
        }
        Ok(out)
    }

    /// [`key`](Self::key) for a read whose view names `sources`: a key of any
    /// other realm is refused before the ring is consulted. This is the
    /// federated read's opener (security milestone §7) — without it, a read
    /// of another namespace would open whatever realm's key it could name.
    pub fn key_for(&self, sources: &[Realm], id: KeyId) -> Result<Arc<Dek>, KeyError> {
        if !sources.contains(&id.realm) {
            sometimes!("keyring.a key outside the reading view was refused", true);
            return Err(KeyError::OutsideView(id));
        }
        self.key(id)
    }

    /// [`KeyRing::key`], LENT: `f` is handed key `id` for the length of the
    /// call instead of an `Arc` of it (remediation plan V5). A hit lends the
    /// cache's own copy and takes no count on it. Every `Arc` of a key shares
    /// one count, which a read handed one writes twice, so a read of one value
    /// per key — a point read — would write a cache line every other read of
    /// the key writes too, and at a morsel pool's width that line is where the
    /// readers queue, lock or none. A miss is [`KeyRing::key`]'s, and lends
    /// what it fetched.
    pub fn with_key<R>(&self, id: KeyId, f: impl FnOnce(&Dek) -> R) -> Result<R, KeyError> {
        {
            let resident = self.resident[self.shard_of(id)].load();
            if let Some(r) = self.hit(&resident, id) {
                return Ok(f(&r.dek));
            }
        }
        let dek = self.key(id)?;
        Ok(f(&dek))
    }

    /// [`KeyRing::key_for`], lent ([`KeyRing::with_key`]).
    pub fn with_key_for<R>(&self, sources: &[Realm], id: KeyId, f: impl FnOnce(&Dek) -> R) -> Result<R, KeyError> {
        if !sources.contains(&id.realm) {
            sometimes!("keyring.a key outside the reading view was refused", true);
            return Err(KeyError::OutsideView(id));
        }
        self.with_key(id, f)
    }

    /// `id` if it is resident: the hit path of [`KeyRing::key`].
    fn resident_hit(&self, id: KeyId) -> Option<Arc<Dek>> {
        let resident = self.resident[self.shard_of(id)].load();
        self.hit(&resident, id).map(|r| Arc::clone(&r.dek))
    }

    /// The shard of the resident cache key `id` is held in: the top bits of
    /// a multiplicative hash of its realm, generation and namespace, so a
    /// realm's keys, and realms numbered one after another, spread across
    /// the shards.
    #[inline]
    fn shard_of(&self, id: KeyId) -> usize {
        if self.resident_bits == 0 {
            return 0;
        }
        let h = id.realm.0.wrapping_mul(0x9E37_79B9)
            ^ id.epoch.0.wrapping_mul(0x85EB_CA6B)
            ^ id.ns.map_or(0, |ns| ns.0.wrapping_add(1).wrapping_mul(0xC2B2_AE35));
        (h.wrapping_mul(0x27D4_EB2F) >> (32 - self.resident_bits)) as usize
    }

    /// `id`'s entry in `resident`, the cache's snapshot, marked used: the hit
    /// path of [`KeyRing::key`] and [`KeyRing::with_key`] alike — one load of
    /// the snapshot and nothing else, no lock, and no write another thread
    /// reads while the key is in steady use (see the module docs).
    fn hit<'m>(&self, resident: &'m BTreeMap<KeyId, Arc<Resident>>, id: KeyId) -> Option<&'m Resident> {
        let r = resident.get(&id)?;
        self.touch(r);
        counted!("keyring.cache hits");
        Some(r)
    }

    /// Mark `r` used now, for the choice of what to evict
    /// ([`KeyRing::victim`]): it takes the use clock's reading, written only
    /// when the clock has moved since its last use. The clock moves only at
    /// an admission, so a key used since the last one ranks with it, above
    /// every key that was not; a hit that finds its key already stamped
    /// writes nothing. The write raises the reading and never lowers it: a
    /// hit that read the clock before an admission moved it, and wrote after
    /// one that read it since, would otherwise put the key's use back, and
    /// the cache's index ([`ResidentIndex`]) takes a key's recorded use as a
    /// lower bound of its use.
    fn touch(&self, r: &Resident) {
        let now = self.use_clock.load(Ordering::Relaxed);
        if r.last_used.load(Ordering::Relaxed) < now {
            r.last_used.fetch_max(now, Ordering::Relaxed);
        }
    }

    /// Forget every resident key of `realm` that `gone` names — an
    /// eviction, a destruction's — as a writer of the cache: under its
    /// writer lock, a new map without them replaces each shard that held one,
    /// so a hit loads the old one or the new one and waits for neither.
    /// Nothing is swapped when the cache holds none of them.
    fn forget_resident(&self, realm: Realm, gone: impl Fn(&KeyId) -> bool) {
        let mut index = self.resident_writer.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<KeyId> = index
            .realms
            .get(&realm)
            .map(|h| h.order.iter().map(|(.., id)| *id).filter(|id| gone(id)).collect())
            .unwrap_or_default();
        for id in &ids {
            index.remove(*id);
        }
        self.swap_resident(&ids, None);
    }

    /// Replace each shard of the resident cache that `gone` or `put` changes
    /// with a copy changed so — `gone` taken out, then `put` put in — under
    /// the writer lock: the shards `gone` empties of a key swapped before the
    /// one `put` adds one to, so the cache never holds more than its bound.
    /// Returns how many entries were copied.
    fn swap_resident(&self, gone: &[KeyId], put: Option<(KeyId, Arc<Resident>)>) -> u64 {
        let into = put.as_ref().map(|(id, _)| self.shard_of(*id));
        let mut shards: Vec<usize> = gone.iter().map(|id| self.shard_of(*id)).filter(|s| Some(*s) != into).collect();
        shards.sort_unstable();
        shards.dedup();
        shards.extend(into);
        let mut put = put;
        let mut copied = 0u64;
        for shard in shards {
            let mut next = BTreeMap::clone(&self.resident[shard].load());
            copied += next.len() as u64;
            for id in gone.iter().filter(|id| self.shard_of(**id) == shard) {
                next.remove(id);
            }
            if Some(shard) == into {
                if let Some((id, r)) = put.take() {
                    next.insert(id, r);
                }
            }
            self.resident[shard].store(Arc::new(next));
        }
        copied
    }

    /// The unwrapped key for exactly `id`: the cache, else the table and the
    /// custodian — or, for a namespace's key at one generation
    /// ([`KeyId::in_namespace`]), derived from the two keys it comes from and
    /// then held like any other, so the hit path is the same one read of the
    /// cache for every key. `Destroyed` only on a tombstone (of the key, or
    /// of either key a derived one comes from); everything unanswerable is
    /// `Unavailable`.
    pub fn key(&self, id: KeyId) -> Result<Arc<Dek>, KeyError> {
        if let Some(dek) = self.resident_hit(id) {
            return Ok(dek);
        }
        // Inside a statement, a key it resolved at its start is its own
        // copy's, whatever the cache gave up since (remediation plan M26) —
        // unless its destruction was recorded since: a shred, a namespace's
        // drop or a column key's drop refuses it from the record on, to a
        // statement already running as to the next (NEW-8). Recording it
        // evicted the cache's copy, so a doomed key is always a miss and
        // reaches this check; what the statement carries is not evicted.
        if let Some(dek) = carried_key(id) {
            if condemned(&self.dooming.read().unwrap_or_else(|e| e.into_inner()), id) {
                counted!("keyring.keys of a doomed realm or generation refused");
                return Err(KeyError::Destroyed(id));
            }
            counted!("keyring.keys a statement missed served from what it resolved at its start");
            return Ok(dek);
        }
        if id.is_derived() {
            return self.derive(id);
        }
        // A key whose destruction is recorded opens nothing, whatever its row
        // still says: a shred is a shred from its record on (NEW-8). Asked on
        // the miss path only — recording it evicted every copy held here, and
        // `admit` refuses to hold one again.
        match self.table.doomed(id) {
            Ok(false) => {}
            Ok(true) => {
                counted!("keyring.keys of a doomed realm or generation refused");
                return Err(KeyError::Destroyed(id));
            }
            Err(e) => {
                sometimes!("keyring.key table or custodian unavailable", true);
                return Err(e);
            }
        }
        let row = match self.table.get(id) {
            Ok(row) => row,
            Err(e) => {
                sometimes!("keyring.key table or custodian unavailable", true);
                return Err(e);
            }
        };
        let wrapped = match row {
            Some(KeyRow::Live { wrapped, .. }) => wrapped,
            Some(KeyRow::Destroyed { .. }) => {
                sometimes!("keyring.found a destroyed key", true);
                return Err(KeyError::Destroyed(id));
            }
            // A namespace's column key not moved yet from the realm's shape
            // is moved, where it may be; any other key is unprovisioned.
            None => return self.unmoved_key(id),
        };
        let custodian = match self.custodian_named(id.realm, &wrapped.custodian) {
            Ok(c) => c,
            Err(e) => {
                sometimes!("keyring.key table or custodian unavailable", true);
                return Err(e);
            }
        };
        let remote = custodian.is_remote();
        // A round trip to another process is never made where a store latch
        // may be held (remediation plan M26): the statement fails at once,
        // transiently, and its next start resolves the key.
        if remote && remote_unwraps_held() {
            counted!("keyring.remote keys missed inside a statement refused as pending");
            sometimes!("keyring.a remote key missed inside a statement was refused as pending, not fetched", true);
            return Err(KeyError::Pending(id));
        }
        let material = match self.unwrap_row(custodian.as_ref(), id, &wrapped) {
            Ok(m) => m,
            Err(e) => {
                if matches!(e, KeyError::Unavailable { .. }) {
                    sometimes!("keyring.key table or custodian unavailable", true);
                }
                return Err(e);
            }
        };
        counted!("keyring.keys unwrapped");
        self.note(KeyEvent::Unwrapped(id));
        let dek = Arc::new(Dek::from_bytes(id, *material.expose()));
        if !self.admit(id, Arc::clone(&dek), remote) {
            // Doomed while it was being unwrapped: never handed out.
            counted!("keyring.keys of a doomed realm or generation refused");
            return Err(KeyError::Destroyed(id));
        }
        Ok(dek)
    }

    /// The miss path of a namespace's key at one generation
    /// ([`KeyId::in_namespace`], remediation plan NEW-3): derived from the
    /// realm's generation and the namespace's own key, each fetched as any
    /// key is — so a shred of either refuses it as `Destroyed`, and a
    /// namespace with no key of its own never sealed anything — and held
    /// resident beside them. A remote custodian's keys are resolved at the
    /// statement boundary ([`KeyRing::resolve`]), so the two it comes from
    /// are resident already and deriving it waits on no network. A column
    /// generation is the realm's own and seals no namespace's rows.
    fn derive(&self, id: KeyId) -> Result<Arc<Dek>, KeyError> {
        let Some(ns) = id.ns else {
            return Err(KeyError::Unprovisioned(id));
        };
        if is_column_epoch(id.epoch) {
            return Err(KeyError::Unprovisioned(id));
        }
        // A key it comes from destroyed takes it with it, and the refusal
        // names the key asked for, as one carried and refused names it.
        let theirs = |e| match e {
            KeyError::Destroyed(_) => KeyError::Destroyed(id),
            e => e,
        };
        let generation = self.key(id.of_realm()).map_err(theirs)?;
        let own = KeyId::namespace(id.realm, ns);
        let namespace = self.key(own).map_err(theirs)?;
        let remote = [id.of_realm(), own]
            .iter()
            .any(|k| self.resident[self.shard_of(*k)].load().get(k).is_some_and(|r| r.remote));
        self.hold_derived(id, ns, &generation, &namespace, remote)
    }

    /// Key `id` — a namespace's key at one generation — derived from the two
    /// keys it comes from when `held` has both, and held like any key: what a
    /// statement's start makes of the keys it already has. `None` for any
    /// other key, or for one whose two keys `held` lacks.
    fn derived_from(&self, id: KeyId, held: &BTreeMap<KeyId, Arc<Dek>>) -> Option<Result<Arc<Dek>, KeyError>> {
        let ns = id.ns.filter(|_| id.is_derived() && !is_column_epoch(id.epoch))?;
        let generation = held.get(&id.of_realm())?;
        let namespace = held.get(&KeyId::namespace(id.realm, ns))?;
        Some(self.hold_derived(id, ns, generation, namespace, true))
    }

    /// Namespace `ns`'s key at `generation`'s generation, `id`, made from
    /// the two keys it comes from and held resident beside them — `remote`
    /// when either was a remote custodian's. `Destroyed` for a key this
    /// process has recorded doomed since.
    fn hold_derived(&self, id: KeyId, ns: Namespace, generation: &Dek, namespace: &Dek, remote: bool) -> Result<Arc<Dek>, KeyError> {
        let dek = Arc::new(generation.namespace_subkey(ns, namespace));
        if !self.admit(id, Arc::clone(&dek), remote) {
            counted!("keyring.keys of a doomed realm or generation refused");
            return Err(KeyError::Destroyed(id));
        }
        counted!("keyring.namespace keys derived");
        Ok(dek)
    }

    /// Hold `dek` resident. Past the bound a key goes, chosen by
    /// [`KeyRing::victim`]: the realm's share of the cache. `false`, holding
    /// nothing, for a key this process has recorded doomed: asked under the
    /// cache's writer lock, which recording it takes to evict, so a read that
    /// unwrapped the key before the record cannot put it back after the
    /// eviction. A writer of the cache: a copy of the key's shard — and of
    /// the victim's, when that is another — replaces each snapshot, which a
    /// hit loads with no lock, and the index finds the victim without walking
    /// the cache (L-1680). The use clock moves here, and the key takes its
    /// new reading.
    fn admit(&self, id: KeyId, dek: Arc<Dek>, remote: bool) -> bool {
        let mut index = self.resident_writer.lock().unwrap_or_else(|e| e.into_inner());
        if condemned(&self.dooming.read().unwrap_or_else(|e| e.into_inner()), id) {
            return false;
        }
        let mut walked = 0u64;
        let mut gone = Vec::new();
        if !index.keys.contains_key(&id) && index.len() >= self.cfg.max_resident.max(1) {
            if let Some(victim) = self.victim(&mut index, id.realm, &mut walked) {
                index.remove(victim);
                gone.push(victim);
                counted!("keyring.resident keys evicted");
                sometimes!("keyring.evicted a resident key", true);
            }
        }
        let fresh = self.resident_now(dek, remote);
        let kept = self.kept.read().unwrap_or_else(|e| e.into_inner()).contains(&id.realm);
        index.insert(id, Arc::clone(&fresh), kept);
        let copied = self.swap_resident(&gone, Some((id, fresh)));
        counted!("keyring.resident entries an admission copied or walked", copied + walked);
        true
    }

    /// `dek`, as a resident key used now: the use clock moved on, so it ranks
    /// above every key not used since. Called by a writer of the cache,
    /// under its lock.
    fn resident_now(&self, dek: Arc<Dek>, remote: bool) -> Arc<Resident> {
        let now = self.use_clock.fetch_add(1, Ordering::Relaxed) + 1;
        Arc::new(Resident {
            dek,
            last_used: AtomicU64::new(now),
            remote,
        })
    }

    /// [`KeyRing::admit`] for what a pass over every realm fetched at its
    /// start ([`KeyRing::resolve_all_existing`]): held only where the cache
    /// has room, and no key evicted for it — the pass carries its own copy,
    /// and the cache's room is the serving tenants'. `false`, as `admit`'s,
    /// for a key this process has recorded doomed.
    fn admit_spare(&self, id: KeyId, dek: Arc<Dek>, remote: bool) -> bool {
        let mut index = self.resident_writer.lock().unwrap_or_else(|e| e.into_inner());
        if condemned(&self.dooming.read().unwrap_or_else(|e| e.into_inner()), id) {
            return false;
        }
        if index.keys.contains_key(&id) {
            return true;
        }
        if index.len() >= self.cfg.max_resident.max(1) {
            counted!("keyring.keys a pass carried without room to hold them resident");
            return true;
        }
        let fresh = self.resident_now(dek, remote);
        let kept = self.kept.read().unwrap_or_else(|e| e.into_inner()).contains(&id.realm);
        index.insert(id, Arc::clone(&fresh), kept);
        let copied = self.swap_resident(&[], Some((id, fresh)));
        counted!("keyring.resident entries an admission copied or walked", copied);
        true
    }

    /// The key to give up, the cache being full, for one more of `realm`'s:
    /// each realm's share of the cache (remediation plan M26). The realm
    /// holding the most keys gives one up — `realm` itself when, with the
    /// key it is adding, it would hold as many as any other — so no realm
    /// grows by evicting a realm that holds fewer: a tenant with many
    /// generations, namespaces or column keys evicts its own. Among realms
    /// tied for most, one with no open statement goes first, then one whose
    /// keys are all a local custodian's, then the one least recently used.
    /// Within the realm, a derived key goes first — remade from the two it
    /// comes from with no custodian at all — then a local custodian's, then
    /// the least recently used. A kept realm's keys
    /// ([`KeyRing::keep_resident`]) count towards no share and go only when
    /// nothing else is resident. Recency is the use clock's: keys used since
    /// the same admission rank equal, and the first of them in key order
    /// goes. Found through the cache's index ([`ResidentIndex`]), which
    /// holds the realms by how many keys each holds and in the order each
    /// gives them up: at thousands of tenants of one key each, every realm
    /// is tied for the most, and the one used longest ago is the first the
    /// index records whose keys were not used since (L-1680). `walked`
    /// counts what the index looked at.
    fn victim(&self, index: &mut ResidentIndex, realm: Realm, walked: &mut u64) -> Option<KeyId> {
        let pinned = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
        let (victim, another) = index.victim(realm, &pinned, walked)?;
        if another {
            sometimes!("keyring.a realm holding the most keys gave one up to another", true);
        }
        Some(victim)
    }

    /// A sealer for `realm`'s CURRENT generation, on a stream reserved durably
    /// for it. Call once per writer, not once per value.
    pub fn sealer(&self, realm: Realm) -> Result<Sealer, KeyError> {
        let epoch = self.current_epoch(realm)?;
        let id = KeyId::new(realm, epoch);
        let dek = self.key(id)?;
        let start = self.nonce_start()?;
        let stream = self.next_stream(id)?;
        Ok(Sealer::over(dek, stream, start))
    }

    /// A sealer for namespace `ns` of `realm` at the realm's CURRENT
    /// generation (remediation plan NEW-3): under the key derived from that
    /// generation and the namespace's own key, which is made on the
    /// namespace's first write. Its stream is the generation's, reserved
    /// durably as [`KeyRing::sealer`]'s are: one stream space for the
    /// generation and every namespace's key derived from it, so no stream is
    /// handed out twice under any of them. `Destroyed` for a dropped
    /// namespace or a shredded realm: nothing is written to either again.
    pub fn sealer_in(&self, realm: Realm, ns: Namespace, now_ms: u64) -> Result<Sealer, KeyError> {
        self.namespace_key(realm, ns, now_ms)?;
        let epoch = self.current_epoch(realm)?;
        let id = KeyId::in_namespace(realm, ns, epoch);
        let dek = self.key(id)?;
        let start = self.nonce_start()?;
        let stream = self.next_stream(id.of_realm())?;
        Ok(Sealer::over(dek, stream, start))
    }

    /// Where a new sealer's counter starts on its stream (L-2613): drawn for
    /// that sealer by the ring's [`KeyRng`] — in a serving build, from the
    /// operating system — so two sealers a key table that went back hands
    /// one stream repeat no nonce but by a chance of at most `(a + b) / 2^63`
    /// for windows of `a` and `b` seals (the crate's documentation, "A
    /// counter starts where the operating system says"). Drawn before the
    /// stream is taken, so a generator that does not answer takes none; and
    /// never 0 in its place: a sealer without its start is refused.
    fn nonce_start(&self) -> Result<u64, KeyError> {
        self.rng.nonce_start().map_err(|_| KeyError::Unavailable {
            detail: "the random generator a sealer's nonce counter starts from did not answer, so nothing is sealed"
                .into(),
        })
    }

    fn next_stream(&self, id: KeyId) -> Result<StreamId, KeyError> {
        let pool = {
            let mut pools = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(pools.entry(id).or_insert_with(|| Arc::new(Mutex::new(StreamPool { next: 0, end: 0 }))))
        };
        let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.next == pool.end {
            let block = self.table.reserve_streams(id, self.cfg.stream_block.max(1))?;
            crash_point("keyring.between_reserve_and_use");
            sometimes!("keyring.reserved a block of nonce streams", true);
            pool.next = block.start;
            pool.end = block.end;
        }
        let s = pool.next;
        pool.next += 1;
        // The one shared counter a sealer takes, once, when it is made: a
        // steady-state seal must never come here (security milestone §8.1, P5).
        counted!("keyring.nonce streams handed out");
        Ok(StreamId(s))
    }

    /// Open an envelope from `realm`'s rows, fetching the key it names.
    /// `Err` only for `Unavailable`/`Unprovisioned`/`Unsupported` — a key that
    /// cannot be produced right now; a destroyed key is an [`OpenOutcome`].
    pub fn open(
        &self,
        realm: Realm,
        envelope: &[u8],
        binding: &[u8],
    ) -> Result<OpenOutcome, KeyError> {
        let Some(epoch) = crate::envelope_key_epoch(envelope) else {
            return Ok(OpenOutcome::Refused);
        };
        let id = KeyId::new(realm, epoch);
        match self.with_key(id, |dek| crate::open_bound(dek, envelope, binding)) {
            Ok(Ok(s)) => Ok(OpenOutcome::Opened(s)),
            Ok(Err(OpenError)) => Ok(OpenOutcome::Refused),
            Err(KeyError::Destroyed(id)) => Ok(OpenOutcome::Shredded(id)),
            Err(KeyError::Refused) => Ok(OpenOutcome::Refused),
            Err(e) => Err(e),
        }
    }

    /// Forget every unwrapped key of `realm`. After this returns, no key for
    /// the realm is held by this process until it is asked for again.
    pub fn evict(&self, realm: Realm) {
        self.forget_resident(realm, |_| true);
    }

    /// The keys held unwrapped right now — the answer to "what would a memory
    /// dump of this process expose".
    pub fn resident(&self) -> Vec<KeyId> {
        let mut ids: Vec<KeyId> = self.resident.iter().flat_map(|shard| shard.load().keys().copied().collect::<Vec<_>>()).collect();
        ids.sort_unstable();
        ids
    }

    /// Hold the resident cache as its writers hold it — an admission, an
    /// eviction, a destruction's forgetting — until the guard is dropped.
    #[cfg(test)]
    fn cache_held_for_write(&self) -> std::sync::MutexGuard<'_, ResidentIndex> {
        self.resident_writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Realms whose current key is older than `period_ms` at `now_ms` — the
    /// rotation schedule's worklist. The clock is the caller's.
    pub fn rotation_due(&self, now_ms: u64, period_ms: u64) -> Result<Vec<Realm>, KeyError> {
        let mut due = Vec::new();
        for realm in self.table.realms()? {
            let Ok(epoch) = self.current_epoch(realm) else {
                continue;
            };
            if let Some(KeyRow::Live { created_at_ms, .. }) =
                self.table.get(KeyId::new(realm, epoch))?
            {
                if now_ms.saturating_sub(created_at_ms) >= period_ms {
                    due.push(realm);
                }
            }
        }
        Ok(due)
    }

    /// When the first of the realms' current keys comes to be `period_ms` old
    /// ([`KeyRing::rotation_due`]), in unix milliseconds; `None` with none live.
    pub fn next_rotation(&self, period_ms: u64) -> Result<Option<u64>, KeyError> {
        let mut next: Option<u64> = None;
        for realm in self.table.realms()? {
            let Ok(epoch) = self.current_epoch(realm) else {
                continue;
            };
            if let Some(KeyRow::Live { created_at_ms, .. }) = self.table.get(KeyId::new(realm, epoch))? {
                let due = created_at_ms.saturating_add(period_ms);
                next = Some(next.map_or(due, |n| n.min(due)));
            }
        }
        Ok(next)
    }

    /// When live key `id` was made, as its row records it (unix
    /// milliseconds), or `None` for a key the table holds no live row of:
    /// what a schedule measures a key's age from. A realm's data generations
    /// are measured by [`KeyRing::rotation_due`]; a column key's, which only
    /// the server's catalogue knows by name, by the server.
    pub fn created_at(&self, id: KeyId) -> Result<Option<u64>, KeyError> {
        Ok(match self.table.get(self.unmoved(id)?.unwrap_or(id))? {
            Some(KeyRow::Live { created_at_ms, .. }) => Some(created_at_ms),
            _ => None,
        })
    }

    /// Rewrap every live row not already wrapped by its realm's custodian at
    /// its current root generation, realm by realm ([`KeyRing::rewrap_realm`]).
    /// Touches key rows only, never tenant data. A realm bound to nothing
    /// that a custodian not registered holds
    /// ([`KeyRing::unregistered_custodians`]) is left as it is. Returns how
    /// many rows were rewrapped.
    pub fn rewrap(&self) -> Result<usize, KeyError> {
        let mut n = 0;
        for realm in self.table.realms()? {
            n += self.rewrap_realm(realm)?;
        }
        Ok(n)
    }

    /// Rewrap every live row of `realm` not already wrapped by the realm's
    /// custodian at its current root generation — after binding the realm
    /// to a customer-held key, or returning it to the server's own. Touches
    /// key rows only, never tenant data, and no other realm's: one realm's
    /// row that nothing unwraps — left under a customer-held key the
    /// configuration no longer declares, by a rewrap a stop interrupted —
    /// holds up no other realm's binding (the R4 review's F184, and its
    /// follow-up). A realm bound to nothing whose current key such a key
    /// wraps is left as it is; one bound since is moved, and refused while
    /// its old rows do not unwrap. Returns how many rows were rewrapped.
    ///
    /// The rows rewrapped are written in one durable write
    /// ([`KeyTable::put_all`]): a table kept in a file is written whole for a
    /// rewrap, and a write per row rewrote it once for each row moved
    /// (L-1853).
    ///
    /// The realm's current generation is rewrapped last (L-1793): a restart
    /// binds the realm by the custodian that wraps it
    /// ([`KeyRing::adopt_bindings`]), so a rewrap that stops before that
    /// generation — a row that does not unwrap, a key manager that stops
    /// answering — writes the rows before the one it stopped at and leaves
    /// the realm where it was bound before the rewrap began, as does a crash
    /// before the write. A write that lands and then fails has moved it;
    /// [`KeyRing::move_realm`], whose rewrap that is, moves it back first.
    pub fn rewrap_realm(&self, realm: Realm) -> Result<usize, KeyError> {
        self.rewrap_realm_moving(realm, Current::Last)
    }

    /// [`KeyRing::rewrap_realm`], the realm's current generation rewrapped
    /// `current` — last, as a rewrap moves it, or first, as a failed move's
    /// put-back moves it back ([`KeyRing::move_realm`]).
    fn rewrap_realm_moving(&self, realm: Realm, current: Current) -> Result<usize, KeyError> {
        let target = self.custodian_for_realm(realm);
        let unbound = !self.bound.read().unwrap_or_else(|e| e.into_inner()).contains_key(&realm);
        if unbound && self.held_by_unregistered(realm)?.is_some() {
            return Ok(0);
        }
        let mut ids = self.table.keys(realm)?;
        if let Ok(epoch) = self.current_epoch(realm) {
            if let Some(at) = ids.iter().position(|id| *id == KeyId::new(realm, epoch)) {
                let generation = ids.remove(at);
                match current {
                    Current::First => ids.insert(0, generation),
                    Current::Last => ids.push(generation),
                }
            }
        }
        // Each row to move, unwrapped in order through the custodian that
        // wraps it, as far as the first that cannot be: that row and the
        // ones after it stay where they are, as a rewrap stopped at it leaves
        // them.
        let unwrapped = |id: KeyId| -> Result<Option<(KeyMaterial, u64)>, KeyError> {
            let Some(KeyRow::Live {
                wrapped,
                created_at_ms,
            }) = self.table.get(id)?
            else {
                return Ok(None);
            };
            if wrapped.custodian == target.name() && wrapped.root_epoch == target.root_epoch() {
                return Ok(None);
            }
            // A doomed key is about to be a tombstone: it is not wrapped
            // again (the table would refuse the row anyway).
            if self.table.doomed(id)? {
                return Ok(None);
            }
            let custodian = self.custodian_named(realm, &wrapped.custodian)?;
            Ok(Some((self.unwrap_row(custodian.as_ref(), id, &wrapped)?, created_at_ms)))
        };
        let mut stopped = None;
        let mut moving = Vec::new();
        for id in ids {
            match unwrapped(id) {
                Ok(Some((material, created_at_ms))) => moving.push((id, material, created_at_ms)),
                Ok(None) => {}
                Err(e) => {
                    stopped = Some(e);
                    break;
                }
            }
        }
        // Wrapped by the realm's custodian and written in one durable write
        // ([`KeyTable::put_all`]), under one wrapping hold, so a root
        // rotation forgets no root a row is wrapped under before it is
        // written. A file table writes a rewrap whole, and a write per row
        // rewrote it once for each row moved (L-1853); one write, all or
        // none, keeps the order's promise: the current generation, last,
        // is moved only with every row before it.
        let n = {
            let _wrapping = self.wrapping.read().unwrap_or_else(|e| e.into_inner());
            let mut rows = Vec::with_capacity(moving.len());
            for (id, material, created_at_ms) in moving {
                match target.wrap(id, &material) {
                    Ok(wrapped) => rows.push((id, KeyRow::Live { wrapped, created_at_ms })),
                    Err(e) => {
                        stopped = Some(e);
                        break;
                    }
                }
            }
            let n = rows.len();
            if n > 0 {
                self.table.put_all(rows)?;
            }
            n
        };
        counted!("keyring.rows rewrapped", n as u64);
        match stopped {
            Some(e) => Err(e),
            None => Ok(n),
        }
    }

    /// Move column key generation `epoch` of `realm`, made as a key of the
    /// realm as a whole ([`KeyId::new`]) before a graph's column keys named
    /// its namespace, to the graph in namespace `ns` whose catalogue names it
    /// ([`KeyId::column`]; remediation plan L-864): unwrapped through the
    /// custodian that wrapped it, wrapped afresh under the namespace's
    /// identity by the realm's custodian — under OpenBao, by the namespace's
    /// own Transit key, which the namespace's drop deletes — and moved in one
    /// durable write, its nonce-stream fence and whether a restore closed it
    /// with it ([`KeyTable::move_key`]). The key is the same key: everything
    /// sealed under it opens as before. The namespace's own key is made first
    /// where it has none, as [`KeyRing::create_column_key_in`] makes it, and
    /// stamped `now_ms`.
    ///
    /// `Ok(true)` when this moved it; `Ok(false)` when there was nothing to
    /// move — moved already, never made in the realm's shape, or of a
    /// namespace dropped since. A generation whose destruction is recorded is
    /// not moved: it is destroyed where it is, and its new id reads as
    /// destroyed ([`KeyRing::is_destroyed`]). A key-table backup taken before
    /// the move keeps the old wrapping, under the realm's own Transit key,
    /// until it expires.
    pub fn move_column_key(&self, realm: Realm, ns: Namespace, epoch: KeyEpoch, now_ms: u64) -> Result<bool, KeyError> {
        if !is_column_epoch(epoch) {
            return Err(KeyError::Unsupported {
                why: "only a column key moves under its namespace's identity",
            });
        }
        let (from, to) = (KeyId::new(realm, epoch), KeyId::column(realm, ns, epoch));
        if self.table.get(to)?.is_some() {
            return Ok(false);
        }
        let Some(KeyRow::Live { wrapped, created_at_ms }) = self.table.get(from)? else {
            return Ok(false);
        };
        if self.table.doomed(from)? || self.is_namespace_dropped(realm, ns)? {
            return Ok(false);
        }
        self.namespace_key(realm, ns, now_ms)?;
        let custodian = self.custodian_named(realm, &wrapped.custodian)?;
        let material = self.unwrap_row(custodian.as_ref(), from, &wrapped)?;
        let moved = {
            // Wrapped by the realm's custodian and written under the realm's
            // making hold, as a key's making is, so no move of the realm's
            // keys passes between the two (L-1708); and under one wrapping
            // hold, so a root rotation forgets no root this row is wrapped
            // under.
            let _making = self.making(realm);
            let target = self.custodian_for_realm(realm);
            let _wrapping = self.wrapping.read().unwrap_or_else(|e| e.into_inner());
            let rewrapped = target.wrap(to, &material)?;
            self.table.move_key(
                from,
                to,
                KeyRow::Live {
                    wrapped: rewrapped,
                    created_at_ms,
                },
            )?
        };
        if moved {
            self.forget_resident(from.realm, |held| *held == from);
            self.changes.fetch_add(1, Ordering::Release);
            counted!("keyring.column keys moved under their namespace's identity");
        }
        Ok(moved)
    }

    /// The id a column key of a namespace's graph, `id`, was made under as a
    /// key of the realm as a whole — `id`'s generation without its namespace
    /// — when the table holds no row of `id` and holds one there: a key not
    /// moved yet ([`KeyRing::move_column_key`]). `None` for any other id.
    fn unmoved(&self, id: KeyId) -> Result<Option<KeyId>, KeyError> {
        if id.ns.is_none() || !is_column_epoch(id.epoch) || self.table.get(id)?.is_some() {
            return Ok(None);
        }
        let realms = KeyId::new(id.realm, id.epoch);
        Ok(self.table.get(realms)?.map(|_| realms))
    }

    /// [`KeyRing::key`] for a column key of a namespace's graph, `id`, the
    /// table holds no row of: one not moved yet ([`KeyRing::unmoved`]) is
    /// moved here, where its custodians may be asked — in-process, or
    /// remote outside a statement — and is then the key. Inside a
    /// statement, under a remote custodian, it is the key its start resolved
    /// under the id it was made with — the same key, which opens what was
    /// sealed under it (L-1565) — or refused as unavailable when the start
    /// did not resolve it; and nothing is sealed under it until it is moved
    /// ([`KeyRing::column_sealer`]), since its nonce streams are fenced under
    /// the old id until the move takes the fence with it. One whose
    /// destruction is recorded is destroyed; one never made is
    /// unprovisioned, as ever.
    fn unmoved_key(&self, id: KeyId) -> Result<Arc<Dek>, KeyError> {
        let (Some(ns), Some(realms)) = (id.ns, self.unmoved(id)?) else {
            return Err(KeyError::Unprovisioned(id));
        };
        let created_at_ms = match self.table.get(realms)? {
            Some(KeyRow::Live { created_at_ms, .. }) if !self.table.doomed(realms)? => created_at_ms,
            _ => {
                counted!("keyring.keys of a doomed realm or generation refused");
                return Err(KeyError::Destroyed(id));
            }
        };
        let remote = self.custodian_for_realm(id.realm).is_remote() || self.listed(id.realm)?.remote;
        if remote && remote_unwraps_held() {
            let not_moved = || KeyError::Unavailable {
                detail: format!(
                    "{} has not been moved under namespace {}'s own key yet, which is done outside a statement, and \
                     the statement's start did not resolve it: the server moves it once its key manager answers",
                    described(id),
                    ns.0
                ),
            };
            return match self.key(realms) {
                // A drop recorded since names the key by its new id.
                Ok(_) if condemned(&self.dooming.read().unwrap_or_else(|e| e.into_inner()), id) => {
                    counted!("keyring.keys of a doomed realm or generation refused");
                    Err(KeyError::Destroyed(id))
                }
                Ok(dek) => {
                    counted!("keyring.column keys not moved yet served inside a statement under the id they were made with");
                    Ok(dek)
                }
                Err(KeyError::Pending(_) | KeyError::Unavailable { .. }) => Err(not_moved()),
                Err(e) => Err(e),
            };
        }
        // The namespace's own key, if the move makes it, is stamped with the
        // column key's making: no clock is read here. Moved — here, or by
        // another caller meanwhile — the key has a row of its own, and is
        // asked for as any key is; not moved, its namespace was dropped or
        // its destruction recorded since.
        let moved = self.move_column_key(id.realm, ns, id.epoch, created_at_ms)?;
        if moved || self.table.get(id)?.is_some() {
            return self.key(id);
        }
        counted!("keyring.keys of a doomed realm or generation refused");
        Err(KeyError::Destroyed(id))
    }

    /// Rotate the default custodian's root (remediation plan M25): a new root
    /// generation, every row that custodian wraps rewrapped under it, and the
    /// older generations forgotten — so a root that leaked opens no row of
    /// the live table. Touches key rows only, never tenant data, and the keys
    /// themselves stay what they were: nothing sealed under them changes.
    ///
    /// No key is wrapped meanwhile: one wrapped under the old root and
    /// written after this pass had looked at its realm would be left under a
    /// root that is then forgotten. So the rewrapped rows are written in one
    /// durable write ([`KeyTable::put_all`]) — key creation waits for the
    /// pass, and a write per row made it wait for a rewrite of the whole
    /// table per row (the R4 review's F183). A row whose destruction has
    /// begun is left as it is; it is about to be a tombstone. A pass that
    /// stops keeps every root, so every row still unwraps, and the next
    /// rotation moves them all. `None` for a custodian that rotates its own
    /// root — OpenBao.
    pub fn rotate_root(&self) -> Result<Option<RootRotated>, KeyError> {
        let _no_wraps = self.wrapping.write().unwrap_or_else(|e| e.into_inner());
        let custodian = Arc::clone(&self.default_custodian);
        let Some(root) = custodian.rotate_root()? else {
            return Ok(None);
        };
        let mut rows = Vec::new();
        for realm in self.table.realms()? {
            for id in self.table.keys(realm)? {
                let Some(KeyRow::Live {
                    wrapped,
                    created_at_ms,
                }) = self.table.get(id)?
                else {
                    continue;
                };
                if wrapped.custodian != custodian.name() || wrapped.root_epoch >= root || self.table.doomed(id)? {
                    continue;
                }
                let material = custodian.unwrap(id, &wrapped)?;
                rows.push((
                    id,
                    KeyRow::Live {
                        wrapped: custodian.wrap(id, &material)?,
                        created_at_ms,
                    },
                ));
            }
        }
        let rewrapped = rows.len();
        self.table.put_all(rows)?;
        custodian.retire_roots_below(root)?;
        counted!("keyring.root rotated");
        Ok(Some(RootRotated { root, rewrapped }))
    }

    /// Move every live row the custodian named `from` wraps to `to`, in one
    /// durable write ([`KeyTable::put_all`]): the key table moved between the
    /// built-in keystore and OpenBao, either way (`engram-server keystore
    /// change-custodian`). Every realm's rows are moved, its own keys, its
    /// namespaces' and its column keys, the server's own realms among them;
    /// rows another custodian wraps — a realm under a customer-held key — are
    /// left where they are. The keys are the same keys: nothing sealed under
    /// them changes, and no value is rewritten.
    ///
    /// Each row is unwrapped through `from`, wrapped by `to`, and unwrapped
    /// again through `to`, which must give back the same key, before anything
    /// is written: a custodian whose wrapping does not open to the key it
    /// wrapped stops the change with the table as it was, and so does one
    /// that does not answer. One write, all or none, so a stop at any point
    /// leaves the table wholly under one custodian, which one configuration
    /// serves — a move realm by realm would leave two in one table, which no
    /// configuration registers together. No key is wrapped meanwhile, as in a
    /// root rotation.
    ///
    /// Refused, with nothing written, while a destruction is unfinished — a
    /// shred or a drop a stop interrupted, which a start finishes — since the
    /// rows of a doomed key are not wrapped again, and a shred's record names
    /// the custodians it asks to destroy what they hold. `from` must be the
    /// ring's default custodian or a registered one.
    pub fn change_custodian(&self, from: &str, to: Arc<dyn Custodian>) -> Result<CustodianChanged, KeyError> {
        let _no_wraps = self.wrapping.write().unwrap_or_else(|e| e.into_inner());
        if to.name() == from {
            return Err(KeyError::Unsupported {
                why: "a change of custodian moves the key table's rows to another custodian, and this is the one that wraps them",
            });
        }
        if !self.table.pending_destroys()?.is_empty() || self.table.shreds()?.values().any(|r| !r.complete) {
            return Err(KeyError::Unsupported {
                why: "a destruction recorded in the key table is unfinished: start the server, which finishes it, stop it, and change the custodian then",
            });
        }
        let source = self.custodian_by_name(from).ok_or_else(|| KeyError::Unavailable {
            detail: format!("no custodian named {from:?} is configured, and the key table's rows it wraps are moved from it"),
        })?;
        let mut rows = Vec::new();
        let mut realms = 0;
        for realm in self.table.realms()? {
            let before = rows.len();
            for id in self.table.keys(realm)? {
                let Some(KeyRow::Live {
                    wrapped,
                    created_at_ms,
                }) = self.table.get(id)?
                else {
                    continue;
                };
                if wrapped.custodian != from {
                    continue;
                }
                let material = self.unwrap_row(source.as_ref(), id, &wrapped)?;
                let moved = to.wrap(id, &material)?;
                if !to.unwrap(id, &moved)?.same_as(&material) {
                    return Err(KeyError::Unavailable {
                        detail: format!(
                            "{} wrapped by the custodian {:?} does not open through it to the key it wrapped: the key \
                             table was not changed",
                            described(id),
                            to.name()
                        ),
                    });
                }
                rows.push((
                    id,
                    KeyRow::Live {
                        wrapped: moved,
                        created_at_ms,
                    },
                ));
            }
            if rows.len() > before {
                realms += 1;
            }
        }
        let moved = rows.len();
        // Every row is wrapped and proven; none is written yet.
        crash_point("keyring.between_custodian_change_rewrap_and_write");
        if moved > 0 {
            self.table.put_all(rows)?;
        }
        counted!("keyring.rows moved to another custodian", moved as u64);
        // The keys are the ones the ring holds, wrapped differently: what a
        // realm's listing says of its custodians is listed again.
        self.listed.write().unwrap_or_else(|e| e.into_inner()).clear();
        if to.is_remote() {
            self.any_remote.store(true, Ordering::Release);
        }
        Ok(CustodianChanged { moved, realms })
    }
}

// ─── Who is told of a key made or unwrapped ─────────────────────────────────

/// What a ring did with a key, as its listener ([`KeyEvents`]) is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    /// The ring made this key — random, wrapped by its custodian, its row
    /// written: a realm's first generation or a rotation's next, a
    /// namespace's own key, a stable key, a column key.
    Created(KeyId),
    /// The ring unwrapped this key through its custodian because it did not
    /// hold it: missed — by a statement, or by a pass over every realm at
    /// its start — or verified for a remote realm while it was not resident. A key derived from two others is not unwrapped, and is
    /// never told.
    Unwrapped(KeyId),
}

/// Who a ring tells of each key it makes and each it unwraps
/// ([`KeyRing::tell`]): the server's audit trail.
pub trait KeyEvents: Send + Sync {
    /// `event` happened. Told on the thread that made or unwrapped the key —
    /// an engine worker, perhaps holding a store latch — so it must not
    /// wait, and must not ask the ring for a key: the events held for a
    /// listener are told to it under the ring's own lock on whom it tells.
    ///
    /// Whether the listener took it: `false` once it is gone — the trail it
    /// tells has stopped — having taken nothing. The ring then holds this
    /// event, and every one after it, for the next listener set, as it holds
    /// them before any is.
    fn told(&self, event: KeyEvent) -> bool;

    /// `n` events happened before this listener was set that the ring could
    /// not hold for it, past [`KEY_EVENTS_HELD`]: told once, before the
    /// events it held.
    fn missed(&self, n: u64);
}

/// How many new keys a ring names in its log in one minute
/// (`KeyRing::copies_lack`): a restore or a round of the schedule makes one for
/// every tenant.
const NAMED_A_MINUTE: u32 = 16;

/// How many events a ring holds for a listener not yet set, or for the next
/// one once its listener is gone ([`KeyRing::tell`]); past it, it counts
/// them.
pub const KEY_EVENTS_HELD: usize = 1024;

/// Whom a ring tells, or what it holds for whoever it is to tell.
enum Listener {
    /// No one, yet or since its listener went: the events, up to
    /// [`KEY_EVENTS_HELD`], and how many past that.
    Held(Vec<KeyEvent>, u64),
    /// This listener.
    Set(Arc<dyn KeyEvents>),
}

impl KeyRing {
    /// Tell `listener` of each key this ring makes, and each it unwraps
    /// through a custodian because it did not hold it, from now on — and
    /// first of what happened while no listener was set, before the first
    /// or since one went ([`KeyEvents::told`]): how many events it could not
    /// hold, then each it held, in order. Set again, it replaces the listener
    /// before it.
    pub fn tell(&self, listener: Arc<dyn KeyEvents>) {
        let mut l = self.listener.lock().unwrap_or_else(|e| e.into_inner());
        // Told under the lock, so an event that happens meanwhile waits and
        // is told after the ones held before it. A listener gone already
        // takes nothing, and leaves them held.
        if let Listener::Held(held, missed) = &mut *l {
            if *missed > 0 {
                listener.missed(*missed);
                *missed = 0;
            }
            let mut told = 0;
            while told < held.len() && listener.told(held[told]) {
                told += 1;
            }
            held.drain(..told);
            if !held.is_empty() {
                return;
            }
        }
        *l = Listener::Set(listener);
    }

    /// Tell the listener of `event`, or hold it for one — the next, once the
    /// listener says it is gone.
    fn note(&self, event: KeyEvent) {
        loop {
            let listener = {
                let mut l = self.listener.lock().unwrap_or_else(|e| e.into_inner());
                match &mut *l {
                    Listener::Set(to) => Arc::clone(to),
                    Listener::Held(held, missed) => {
                        if held.len() < KEY_EVENTS_HELD {
                            held.push(event);
                        } else {
                            *missed += 1;
                        }
                        return;
                    }
                }
            };
            if listener.told(event) {
                return;
            }
            // Gone, and took nothing: held from here, unless another
            // listener was set meanwhile, which is told it instead.
            let mut l = self.listener.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(&*l, Listener::Set(to) if Arc::ptr_eq(to, &listener)) {
                *l = Listener::Held(Vec::new(), 0);
            }
        }
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// The key ring, as a registered subsystem.
pub struct KeyRingSeam;

impl Subsystem for KeyRingSeam {
    const NAME: &'static str = "keyring";

    fn register() -> Registration {
        Registration::new()
            .crash_point("keyring.between_wrap_and_persist")
            .crash_point("keyring.between_reserve_and_use")
            .crash_point("keyring.after_shred_recorded")
            .crash_point("keyring.between_shred_tombstones")
            .crash_point("keyring.after_destroy_recorded")
            .crash_point("keyring.between_custodian_change_rewrap_and_write")
            .sometimes("keyring.found a destroyed key")
            .sometimes("keyring.a shred was recorded before any of its keys was destroyed")
            .sometimes("keyring.key table or custodian unavailable")
            .sometimes("keyring.evicted a resident key")
            .sometimes("keyring.a key outside the reading view was refused")
            .sometimes("keyring.reserved a block of nonce streams")
            .sometimes("keyring.a realm went offline when its custodian did not answer")
            .sometimes("keyring.a realm came back online when its custodian answered")
            .sometimes("keyring.created a column key")
            .sometimes("keyring.a remote key missed inside a statement was refused as pending, not fetched")
            .sometimes("keyring.a realm holding the most keys gave one up to another")
            .counter("keyring.keys created")
            .counter("keyring.keys unwrapped")
            .counter("keyring.keys destroyed")
            .counter("keyring.cache hits")
            .counter("keyring.rotations")
            .counter("keyring.root rotated")
            .counter("keyring.rows rewrapped")
            .counter("keyring.rows moved to another custodian")
            .counter("keyring.rows a failed move could not put back")
            .counter("keyring.realms a failed move left refused until it is run again")
            .counter("keyring.statements refused in a realm a failed move left refused")
            .counter("keyring.a first write found the key another had made")
            .counter("keyring.realms rotated after a restore")
            .counter("keyring.realms left on a restored fence")
            .counter("keyring.keys of a doomed realm or generation refused")
            .counter("keyring.shreds finished")
            .counter("keyring.custodians a shred's record missed, added before its keys were destroyed")
            .counter("keyring.destructions finished after a restart")
            .counter("keyring.destructions recorded by a table write that failed after it")
            .counter("keyring.namespace keys derived")
            .counter("keyring.namespaces dropped")
            .counter("keyring.remote keys missed inside a statement refused as pending")
            .counter("keyring.keys resolved at a statement's start")
            .counter("keyring.keys resolved at an every-realm pass's start")
            .counter("keyring.realms an every-realm pass left unresolved at its start")
            .counter("keyring.keys a pass carried without room to hold them resident")
            .counter("keyring.resident keys evicted")
            .counter("keyring.resident entries an admission copied or walked")
            .counter("keyring.keys a statement missed served from what it resolved at its start")
            // A column key an earlier build made, its move left to a later
            // try: the sweep's tables are this build's.
            .counter("keyring.column keys not moved yet served inside a statement under the id they were made with")
            .counter("keyring.nonce streams handed out")
            .counter("keyring.keys refused for a realm held by a custodian not registered")
            .counter("keyring.keys a destruction took out of running work")
            .counter("keyring.keys made while work ran put into what it carries")
            .counter("keyring.column keys moved under their namespace's identity")
            .counter("keyring.carried key sets registered")
            .counter("keyring.column keys made while their namespace was dropped destroyed with it")
            .gate(
                Gate::new(
                    "a namespace's values open only under its own key: no sibling namespace's opens them, and a dropped namespace opens nothing while its siblings open as before",
                    Canary::new("d3-a-namespaces-key-is-its-generations-alone"),
                )
                .and_canary(Canary::new("d3-a-dropped-namespaces-derived-keys-stay-resident"))
                .and_canary(Canary::new("d3-destroying-a-namespaces-key-takes-its-realms-generation")),
            )
            .gate(
                Gate::new(
                    "a shred is recorded before any of its keys is destroyed, and from its record on nothing of the realm opens and no key is made for it",
                    Canary::new("d3-a-shreds-keys-are-tombstoned-before-its-record"),
                )
                .and_canary(Canary::new("d3-a-recorded-shred-serves-what-the-ring-holds"))
                .and_canary(Canary::new("d3-a-statement-keeps-the-keys-a-destruction-took"))
                .and_canary(Canary::new("d3-the-key-change-count-moves-before-the-doomed-keys-go"))
                .and_canary(Canary::new("d3-a-destruction-is-condemned-only-when-its-write-returns")),
            )
            .gate(
                Gate::new(
                    "an unavailable custodian or key table never becomes a destroyed key",
                    Canary::new("d3-an-offline-key-table-reads-as-a-destroyed-key"),
                ),
            )
            .gate(
                Gate::new(
                    "a destroyed generation opens nothing, and every other generation is untouched",
                    Canary::new("d3-a-tombstone-reads-as-a-missing-row"),
                ),
            )
            .gate(
                Gate::new(
                    "a remote realm's keys are resolved at the statement boundary, and a custodian that withdraws them takes the realm offline, never destroys it",
                    Canary::new("d3-a-remote-realm-is-never-verified-again"),
                )
                .and_canary(Canary::new("d3-a-remote-key-is-fetched-inside-a-statement"))
                .and_canary(Canary::new("d3-a-remote-realm-reverifies-every-namespace-past-its-ttl"))
                .and_canary(Canary::new("d3-one-namespaces-refusal-takes-its-realm-offline"))
                // A COMMIT and a pass over every realm resolve at their start
                // as a statement does (remediation plan M26).
                .and_canary(Canary::new("d3-a-commit-starts-without-resolving-its-keys"))
                .and_canary(Canary::new("d3-a-graph-pass-makes-keys"))
                .and_canary(Canary::new("d3-a-pass-verifies-each-remote-realm-again"))
                .and_canary(Canary::new("d3-a-pass-inside-a-statement-fetches"))
                .and_canary(Canary::new("d3-a-pass-stops-at-its-first-unresolved-realm"))
                .and_canary(Canary::new("d3-a-key-a-remote-custodian-makes-is-not-held"))
                // A column key an administrative statement makes is held from
                // its making too, so its first use asks nothing (L-1409).
                .and_canary(Canary::new("d3-a-column-key-a-statement-makes-is-not-held")),
            )
            .gate(
                Gate::new(
                    "the resident cache is shared by realm: a realm asking for more keys evicts its own once it holds the most, never the key of a realm holding fewer",
                    Canary::new("d3-the-least-recently-used-key-goes-whoevers-it-is"),
                )
                .and_canary(Canary::new("d3-a-pinned-realm-gives-up-a-key-first"))
                .and_canary(Canary::new("d3-a-pass-evicts-a-serving-tenants-key")),
            )
            .gate(
                Gate::new(
                    "a column key is no data generation: no rotation moves to it and no row seals under it",
                    Canary::new("d3-a-column-key-counts-as-a-data-generation"),
                ),
            )
            .gate(
                Gate::new(
                    "a nonce-stream block is reserved durably before any stream in it is used",
                    Canary::new("d3-nonce-streams-are-handed-out-unreserved"),
                ),
            )
            .gate(
                // Where nothing catches a key table that went back (L-2613).
                Gate::new(
                    "each sealer's counter starts where the operating system says, drawn for it alone: a stream a key table that went back hands out again repeats no nonce",
                    Canary::new("d3-a-sealers-counter-starts-at-zero"),
                )
                .and_canary(Canary::new("d3-a-counter-start-is-drawn-once-a-process")),
            )
            .gate(
                Gate::new(
                    "no key is wrapped while the root changes: a key made as a root rotation begins is never left under the root it forgets",
                    Canary::new("d3-a-key-is-wrapped-while-the-root-rotates"),
                ),
            )
            .gate(
                // A change of the key table's custodian (P-custodian-migration):
                // every row it moves opens through the new custodian to the
                // key it was before the table is written, in one write.
                Gate::new(
                    "a change of custodian writes nothing unless every row it moves opens through the new custodian to the key it was",
                    Canary::new("d3-a-custodian-change-writes-a-row-the-new-custodian-does-not-open"),
                ),
            )
            .gate(
                // Gate G4 (remediation plan V5, security plan P4): one
                // tenant's key miss, an eviction or a shred holds up no other
                // tenant's sealed read.
                Gate::new(
                    "a sealed read's key hit takes no lock, and writes nothing every tenant's readers share",
                    Canary::new("g4-a-key-hit-takes-the-caches-writer-lock"),
                )
                .and_canary(Canary::new("g4-a-key-hit-takes-a-mutex-of-its-own"))
                .and_canary(Canary::new("g4-a-key-hit-moves-the-shared-use-clock")),
            )
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    //! The key hit path takes no lock (security plan P4, remediation plan
    //! V5): a writer of the resident cache — one tenant's miss, an eviction,
    //! a destruction — never holds up another's sealed read of a key the
    //! cache already holds. Here because only this module can hold the cache
    //! as its writers do.

    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::SystemKeyRng;

    fn ring() -> KeyRing {
        let rng = Arc::new(SystemKeyRng::new());
        KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7; 32])], Arc::clone(&rng) as Arc<dyn KeyRng>)),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )
    }

    #[test]
    fn a_resident_key_is_served_while_the_cache_is_being_written() {
        let r = ring();
        let id = r.provision(Realm(1), 0).expect("provision");
        r.key(id).expect("the key, made resident");
        let r = &r;
        let (held_tx, held_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let served = std::thread::scope(|s| {
            s.spawn(move || {
                let _writing = r.cache_held_for_write();
                held_tx.send(()).expect("the writer holds the cache");
                // Held until the hit is answered, or long enough to call it a
                // wait.
                let _ = done_rx.recv_timeout(Duration::from_secs(10));
            });
            held_rx.recv().expect("the writer holds the cache");
            let (hit_tx, hit_rx) = mpsc::channel();
            s.spawn(move || {
                let _ = hit_tx.send(r.key(id).is_ok());
            });
            let served = hit_rx.recv_timeout(Duration::from_secs(3));
            let _ = done_tx.send(());
            served
        });
        assert_eq!(
            served,
            Ok(true),
            "a resident key was not served while a writer held the cache: the hit path waits on the cache's lock"
        );
    }

    #[test]
    fn a_sealed_read_at_width_twelve_takes_no_lock_on_a_key_hit() {
        const WIDTH: usize = 12;
        const READS: usize = 500;
        let r = ring();
        r.provision(Realm(1), 0).expect("provision");
        let env = r.sealer(Realm(1)).expect("a sealer").seal(&Secret::new(b"a sealed value".to_vec()));
        assert!(matches!(r.open(Realm(1), &env, &[]), Ok(OpenOutcome::Opened(_))), "the key, made resident");
        let served = AtomicUsize::new(0);
        let (r, env, served) = (&r, &env, &served);
        let (held_tx, held_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let served_while_held = std::thread::scope(|s| {
            let writer = s.spawn(move || {
                let _writing = r.cache_held_for_write();
                held_tx.send(()).expect("the writer holds the cache");
                // Held until every reader is done, or long enough to call
                // what is left a wait; counted before it lets go.
                let deadline = Instant::now() + Duration::from_secs(10);
                for _ in 0..WIDTH {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if done_rx.recv_timeout(left).is_err() {
                        break;
                    }
                }
                served.load(Ordering::SeqCst)
            });
            held_rx.recv().expect("the writer holds the cache");
            for _ in 0..WIDTH {
                let done_tx = done_tx.clone();
                s.spawn(move || {
                    for _ in 0..READS {
                        match r.open(Realm(1), env, &[]) {
                            Ok(OpenOutcome::Opened(p)) => assert_eq!(p.expose(), b"a sealed value"),
                            other => panic!("a sealed read of a resident key: {other:?}"),
                        }
                        served.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = done_tx.send(());
                });
            }
            writer.join().expect("the writer")
        });
        assert_eq!(
            served_while_held,
            WIDTH * READS,
            "{served_while_held} of {} sealed reads at width {WIDTH} were served while a writer held the key cache: \
             a key hit waits on the cache's lock",
            WIDTH * READS
        );
    }

    /// A hit writes nothing another thread reads while its key is in steady
    /// use: not the use clock, which only an admission moves, and not the
    /// key's own stamp, which a hit writes only when the clock has moved
    /// since — once after an admission, then not again until the next.
    #[test]
    fn a_key_hit_writes_nothing_shared_while_its_key_is_in_steady_use() {
        const THREADS: usize = 4;
        const HITS: usize = 250;
        let r = ring();
        let id = r.provision(Realm(1), 0).expect("provision");
        r.key(id).expect("the key, made resident");
        let r = &r;
        let clock = || r.use_clock.load(Ordering::Relaxed);
        let stamp = || r.resident[r.shard_of(id)].load().get(&id).expect("resident").last_used.load(Ordering::Relaxed);
        let hits = || {
            std::thread::scope(|s| {
                for _ in 0..THREADS {
                    s.spawn(|| {
                        for _ in 0..HITS {
                            r.key(id).expect("a hit");
                        }
                    });
                }
            })
        };
        let before = clock();
        assert_eq!(stamp(), before, "a key made resident did not take the use clock's reading");
        hits();
        assert_eq!(
            clock(),
            before,
            "{} hits on {THREADS} threads moved the use clock {} times: every hit writes one shared cache line",
            THREADS * HITS,
            clock() - before
        );
        assert_eq!(stamp(), before, "hits restamped a key already stamped at the use clock's reading");

        // Another key admitted moves the clock on: the next hit stamps the
        // first key once, with the new reading, and the hits after it write
        // nothing.
        let other = r.provision(Realm(2), 0).expect("provision");
        r.key(other).expect("a second key, made resident");
        let moved = clock();
        assert!(moved > before, "an admission did not move the use clock");
        assert_eq!(stamp(), before, "an admission restamped a key it did not admit");
        r.key(id).expect("a hit");
        assert_eq!(stamp(), moved, "the first hit after an admission did not stamp its key with the clock's reading");
        hits();
        assert_eq!(clock(), moved, "hits after an admission moved the use clock");
        assert_eq!(stamp(), moved, "hits after an admission restamped a key already stamped");
    }

    /// What no test of blocking can see, a measurement does: a lock that
    /// only hits take holds up no reader while no other thread holds it, but
    /// readers that all take it make, together, no more hits than one does.
    /// Hits of a resident key and nothing else, lent ([`KeyRing::with_key`]),
    /// by one thread and by twelve, in interleaved rounds: lock-free, twelve
    /// make several times the hits one does. Ignored by default, a timing a
    /// loaded machine bends; the hit path's canary runs it, in a debug build
    /// as in release.
    #[test]
    #[ignore]
    fn twelve_readers_make_several_times_the_key_hits_one_does() {
        const WIDTH: usize = 12;
        const ROUNDS: usize = 5;
        const FLOOR: f64 = 3.0;
        let window = Duration::from_millis(200);
        let r = ring();
        let id = r.provision(Realm(1), 0).expect("provision");
        r.key(id).expect("the key, made resident");
        let r = &r;
        let rate = |width: usize| -> f64 {
            let hits = AtomicUsize::new(0);
            let start = std::sync::Barrier::new(width);
            let (hits_ref, start) = (&hits, &start);
            std::thread::scope(|s| {
                for _ in 0..width {
                    s.spawn(move || {
                        start.wait();
                        let until = Instant::now() + window;
                        let mut n = 0usize;
                        while Instant::now() < until {
                            for _ in 0..64 {
                                r.with_key(id, |dek| {
                                    std::hint::black_box(dek);
                                })
                                .expect("a hit");
                            }
                            n += 64;
                        }
                        hits_ref.fetch_add(n, Ordering::Relaxed);
                    });
                }
            });
            hits.load(Ordering::Relaxed) as f64 / window.as_secs_f64()
        };
        let median = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        };
        let (mut one, mut many) = (Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            one.push(rate(1));
            many.push(rate(WIDTH));
        }
        let (one, many) = (median(one), median(many));
        let scale = many / one;
        eprintln!("key hits a second: {one:.0} by one reader, {many:.0} by {WIDTH}, x{scale:.2}");
        assert!(
            scale >= FLOOR,
            "{WIDTH} readers made x{scale:.2} the key hits one did ({many:.0} a second against {one:.0}), under the \
             floor of x{FLOOR}: the hit path serialises its readers on a lock every hit takes"
        );
    }
}
