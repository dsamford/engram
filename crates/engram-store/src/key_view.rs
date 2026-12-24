//! The key view (remediation plan NEW-1): which realms' and namespaces' rows
//! the work on this thread may read and write, and whose keys it may open.
//!
//! # Why the store checks, and not only the session
//!
//! A statement runs against one graph — one `(realm, namespace)` — and reads
//! at most the other namespaces its session authorized for it (a
//! federation). The store is shared by every graph, and it used to take the
//! realm it opened a value under from the row being read. So a routing fault
//! that pointed namespace A's statement at B's rows got B's plaintext back:
//! B's key opened B's rows. A view is the statement's own account of what it
//! may touch, fixed when it starts. The store compares every get, scan, seek
//! and put with it — once per call, by the call's prefix — and opens a key
//! only for a realm and namespace the view names, through
//! [`engram_crypto::KeyRing::key_for`].
//!
//! # What a refusal is
//!
//! A read has no error to return: a `get` answers a value or none. So a
//! refused read answers none AND latches the refusal in the view, and the
//! statement that owns the view fails with it — never answered with
//! plaintext, and never answered with the value treated as absent. After a
//! refusal every later read and write under the view is refused as well, so a
//! statement that has already failed does no more work and waits on no more
//! custodians. A write that is refused returns the refusal, and latches it
//! too, so a caller that drops the error cannot commit past it.
//!
//! A value that exists and does not open — its key unavailable, its envelope
//! refused — is latched the same way (remediation plan M26): the statement
//! fails, and nothing panics.
//!
//! # Keys resolved at the start, and nothing fetched over a network after
//!
//! A statement's keys are resolved when it starts ([`crate::AtRest::resolve`]),
//! before it touches the store and with no latch held: under a remote
//! custodian they are unwrapped there and carried in the view, which opens
//! from its own copy for the statement's whole length (remediation plan
//! M26) — except what a shred or a drop destroys meanwhile: the ring refuses
//! a carried key from its destruction's record on, to a statement already
//! running as to the next (NEW-8). A statement's carried keys are its own,
//! and go when it ends; a pass's are registered with the ring, which takes a
//! destroyed key out of them at its record (remediation plan L-1464, the
//! owner's option (b)), so a statement's start takes no ring-wide lock and a
//! long pass keeps no destroyed key in memory. The server's work on its security
//! catalogue resolves its keys the same way when it starts. While any view
//! that reaches a row is installed, a key missed is never fetched from a
//! remote custodian ([`engram_crypto::hold_remote_unwraps`]): it is refused
//! as pending, at once, and latched like any refusal — a span read holds
//! every tail shard's latch, and a network round trip under them stalled
//! every reader and writer of the store. An administrative statement's own
//! view, which reaches no row, holds none: nothing is read under it, and
//! the views nested in it resolve their keys at their own starts. A pass
//! under every realm's view —
//! a replica's batch, the replay of a store's log, in memory or over a
//! paged directory as it opens, a spill, a compaction's merge, a
//! directory's opening — resolves at its start the keys of the remote
//! realms whose rows it may meet (`every_realm_pass`), and holds remote
//! unwraps for its length the same way: a replica's batch runs while the
//! replica serves, a conversion to paged storage writes under the swap
//! latch, and a replay holds the log's.
//!
//! # Maintenance
//!
//! Work that is not a statement runs under a [`MaintenanceView`]: one graph's
//! coordinate for its index, derived-table and backfill work, and every realm
//! only for compaction, WAL replay and opening a directory — the one
//! constructor for that is crate-private. Two more reach past one graph, for
//! the work a server does on its security catalogue: the catalogue's own
//! coordinate, and one graph's administration, that graph and the catalogue
//! together. `cargo xtask hygiene` holds the call sites of those three, and
//! of the fourth below, an administrative statement's own view, to the
//! functions reviewed for them. A maintenance view nested inside a
//! statement hands its refusal to the statement when it ends. An
//! administrative statement runs under a view of its own that reaches no
//! row at all, so whatever its executor reaches outside the catalogue's view
//! and a graph's administration is refused by name rather than read with
//! none. A view nested in that one hands it no refusal: each is one of the
//! executor's own, whose refusal the executor answers where it meets it.
//!
//! # With no view
//!
//! A thread with no view is running no statement: a store being opened, a
//! loader, a tool, a test of the store itself. Until its server's boot
//! completes, its reads are not held to a coordinate, and a value it cannot
//! open is still refused by a panic: there is no statement to fail, and a
//! value read as absent could silently drop a catalogue row — a DENY among
//! them. Every statement has a view — its session's, or, run through the
//! engine directly, one of its graph's own coordinate — and the engine's
//! morsel executor carries it to every worker.
//!
//! Once the boot completes the server says so
//! ([`crate::Store::require_key_views`]), and from then on work with no view
//! is refused, by name ([`StoreError::NoKeyView`], [`AtRestError::NoKeyView`])
//! and counted ([`UNVIEWED_ACCESSES_REFUSED`]): every thread a server runs
//! after it works under its statement's view or a named maintenance view,
//! and one written without either fails closed instead of reading every
//! tenant's rows. A write returns the refusal, and so does a read with an
//! error to return — a key, a sidecar, an entry of the log opened; any other
//! read, and a delete, have none to return, and are refused by a panic, for
//! the reason above. A column key the engine fetches from the ring itself
//! is refused the same way, before it is unwrapped
//! ([`crate::Store::admit_key_open`]).
//!
//! Not every key the store opens is a tenant's row: the store's integrity
//! key, which MACs its segments and beacons its log, and the key table's own
//! management — a rotation, a shred — are the store's, and no view is asked
//! for them.
//!
//! # What the check is
//!
//! For a value opened from disk, a key of a realm the view does not name is
//! never fetched. For plaintext already in memory — the tail, a resident
//! segment — the check is one comparison at the store's entry, not
//! cryptography: whoever can run code in this process holds every key it has
//! unwrapped.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use engram_crypto::{Dek, KeyError, KeyId, KeyRing};
use engram_key::{KeyPrefix, Namespace, Realm};
use engram_observe::{counted, sometimes};

use crate::{AtRestError, StoreError};

/// What a view reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reach {
    /// A statement: its own graph, read and written, and the namespaces it
    /// was handed, read only.
    Statement {
        primary: (Realm, Namespace),
        sources: Box<[(Realm, Namespace)]>,
    },
    /// One graph's maintenance: its index, derived and backfill work.
    Graph((Realm, Namespace)),
    /// The security catalogue, outside a statement: its one coordinate.
    Catalogue((Realm, Namespace)),
    /// One graph's administration: its rows and the security catalogue's,
    /// both read and written — a column's backfill, reseal or shred records
    /// its progress in the catalogue, often in the graph's own transaction.
    Administration {
        graph: (Realm, Namespace),
        catalogue: (Realm, Namespace),
    },
    /// Every realm: compaction, WAL replay and opening a directory, which
    /// rewrite, replay or adopt whatever the files hold.
    AllRealms,
    /// No row at all: an administrative statement, whose executor reaches
    /// the catalogue and a graph's administration through views of their
    /// own ([`MaintenanceView::administrative_statement`]).
    Nothing,
}

/// What the work on a thread may reach of the store: the realms and
/// namespaces whose rows it may read and write, and whose keys it may open.
/// Installed with [`with_key_view`]; see the module documentation.
#[derive(Debug)]
pub struct KeyView {
    reach: Reach,
    /// The realms whose keys may open, primary first — what
    /// `KeyRing::key_for` is asked with. Empty for every realm.
    realms: Box<[Realm]>,
    /// The first refusal under this view: the error its statement fails with.
    refused: OnceLock<StoreError>,
    /// The keys its statement resolved at its start, one set per realm with
    /// a remote custodian ([`crate::AtRest::resolve`]): opened from here
    /// for the statement's length, and the realms pinned while it lasts. A
    /// pass over every realm carries one set, unpinned, for every remote
    /// realm it may meet ([`every_realm_pass`]).
    resolved: OnceLock<Box<[engram_crypto::Resolved]>>,
}

impl KeyView {
    /// A statement's view: `primary`, its own graph, which it reads and
    /// writes; and `sources`, the other namespaces its session authorized it
    /// to read, which it only reads.
    pub fn statement(primary: (Realm, Namespace), sources: &[(Realm, Namespace)]) -> Arc<KeyView> {
        let mut others: Vec<(Realm, Namespace)> = Vec::with_capacity(sources.len());
        for s in sources {
            if *s != primary && !others.contains(s) {
                others.push(*s);
            }
        }
        let mut realms = vec![primary.0];
        for (r, _) in &others {
            if !realms.contains(r) {
                realms.push(*r);
            }
        }
        Arc::new(KeyView {
            reach: Reach::Statement {
                primary,
                sources: others.into(),
            },
            realms: realms.into(),
            refused: OnceLock::new(),
            resolved: OnceLock::new(),
        })
    }

    /// The coordinate the view is for: a statement's own graph, or the graph
    /// a maintenance pass works on. `None` for every realm, and for an
    /// administrative statement's view, which reaches none.
    pub fn primary(&self) -> Option<(Realm, Namespace)> {
        match &self.reach {
            Reach::Statement { primary, .. } => Some(*primary),
            Reach::Graph(c) | Reach::Catalogue(c) => Some(*c),
            Reach::Administration { graph, .. } => Some(*graph),
            Reach::AllRealms | Reach::Nothing => None,
        }
    }

    /// Whether the view may read `(realm, ns)`'s rows.
    pub fn admits(&self, realm: Realm, ns: Namespace) -> bool {
        match &self.reach {
            Reach::Statement { primary, sources } => {
                *primary == (realm, ns) || sources.contains(&(realm, ns))
            }
            Reach::Graph(c) | Reach::Catalogue(c) => *c == (realm, ns),
            Reach::Administration { graph, catalogue } => *graph == (realm, ns) || *catalogue == (realm, ns),
            Reach::AllRealms => true,
            Reach::Nothing => false,
        }
    }

    /// Whether the view may write `(realm, ns)`'s rows: a statement writes
    /// its own graph only, never a namespace it was handed to read.
    pub fn admits_write(&self, realm: Realm, ns: Namespace) -> bool {
        match &self.reach {
            Reach::Statement { primary, .. } => *primary == (realm, ns),
            Reach::Graph(c) | Reach::Catalogue(c) => *c == (realm, ns),
            Reach::Administration { graph, catalogue } => *graph == (realm, ns) || *catalogue == (realm, ns),
            Reach::AllRealms => true,
            Reach::Nothing => false,
        }
    }

    /// The realms whose keys may open under the view, its own first. `None`:
    /// every realm's.
    pub fn realms(&self) -> Option<&[Realm]> {
        match self.reach {
            Reach::AllRealms => None,
            _ => Some(&self.realms),
        }
    }

    /// Whether the view reaches no row at all: an administrative
    /// statement's own ([`MaintenanceView::administrative_statement`]), under
    /// which the statement starts and resolves its keys, and nothing is
    /// read or written but through a view nested in it.
    pub fn reaches_no_row(&self) -> bool {
        matches!(self.reach, Reach::Nothing)
    }

    /// Whether this is a maintenance pass's view rather than a statement's.
    pub fn is_maintenance(&self) -> bool {
        !matches!(self.reach, Reach::Statement { .. })
    }

    /// Whether the work under the view makes the keys its first write needs
    /// when its keys are resolved at its start, as a statement's does
    /// ([`crate::AtRest::resolve`]): a statement's, and the catalogue's and a
    /// graph's administration, whose work is an administrative statement's
    /// and writes as one. A graph's maintenance pass makes none, and a view
    /// of every realm resolves nothing.
    pub(crate) fn makes_keys(&self) -> bool {
        !matches!(self.reach, Reach::Graph(_) | Reach::AllRealms | Reach::Nothing)
    }

    /// The first refusal under the view, if anything was refused: the error
    /// the work it covers fails with.
    pub fn refusal(&self) -> Option<StoreError> {
        self.refused.get().cloned()
    }

    /// Whether anything was refused under the view — what a cache asks
    /// before keeping what the work built.
    pub fn is_refused(&self) -> bool {
        self.refused.get().is_some()
    }

    /// The key `id`, for a value of `(realm, ns)`: refused as
    /// [`KeyError::OutsideView`] when the view does not name the coordinate
    /// or the key's realm, before the ring is asked; and, once the view has
    /// refused anything, refused without asking a custodian at all. A key
    /// its statement resolved at its start is served by the ring from the
    /// view's own copy, which the view's installation hands it
    /// ([`engram_crypto::hold_remote_unwraps_carrying`]) — never past the
    /// ring, which refuses a carried key once its destruction is recorded:
    /// a shred or a drop reaches a statement already running.
    pub fn key_for(&self, ring: &KeyRing, realm: Realm, ns: Namespace, id: KeyId) -> Result<Arc<Dek>, KeyError> {
        match self.key_reach(realm, ns, id)? {
            None => ring.key(id),
            Some(realms) => ring.key_for(realms, id),
        }
    }

    /// [`KeyView::key_for`], lent to `f` for the call rather than handed out
    /// ([`KeyRing::with_key`]): one value's open, which takes no count on the
    /// key (remediation plan V5). Refused exactly as `key_for` refuses.
    pub fn with_key_for<R>(
        &self,
        ring: &KeyRing,
        realm: Realm,
        ns: Namespace,
        id: KeyId,
        f: impl FnOnce(&Dek) -> R,
    ) -> Result<R, KeyError> {
        match self.key_reach(realm, ns, id)? {
            None => ring.with_key(id, f),
            Some(realms) => ring.with_key_for(realms, id, f),
        }
    }

    /// What [`KeyView::key_for`] asks before the ring: refused once the view
    /// has refused anything, and for a coordinate it does not name; `None`
    /// for a view of every realm, else the realms whose keys it may open.
    fn key_reach(&self, realm: Realm, ns: Namespace, id: KeyId) -> Result<Option<&[Realm]>, KeyError> {
        if self.refused.get().is_some() {
            return Err(KeyError::Unavailable {
                detail: "a read before it under the same key view was refused".into(),
            });
        }
        match &self.reach {
            Reach::AllRealms => Ok(None),
            _ => {
                if !self.admits(realm, ns) {
                    sometimes!("store.a key of a namespace outside the view was refused", true);
                    return Err(KeyError::OutsideView(id));
                }
                Ok(Some(&self.realms))
            }
        }
    }

    /// The namespaces of `realm` the view may read: what a statement's start
    /// resolves that realm's keys for.
    pub fn namespaces_of(&self, realm: Realm) -> Vec<Namespace> {
        match &self.reach {
            Reach::Statement { primary, sources } => std::iter::once(primary)
                .chain(sources.iter())
                .filter(|(r, _)| *r == realm)
                .map(|(_, ns)| *ns)
                .collect(),
            Reach::Graph((r, ns)) | Reach::Catalogue((r, ns)) if *r == realm => vec![*ns],
            Reach::Administration { graph, catalogue } => [graph, catalogue]
                .into_iter()
                .filter(|(r, _)| *r == realm)
                .map(|(_, ns)| *ns)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Carry `resolved`, the keys the statement or the pass resolved at its
    /// start. Once: a view's keys are fixed with it.
    pub(crate) fn carry(&self, resolved: Vec<engram_crypto::Resolved>) {
        let _ = self.resolved.set(resolved.into_boxed_slice());
    }

    /// Latch `e` as the view's refusal, unless one is latched already.
    pub(crate) fn refuse(&self, e: StoreError) {
        let _ = self.refused.set(e);
    }

    /// A read of `(realm, ns)`'s rows: admitted, or refused and latched.
    fn check_read(&self, realm: Realm, ns: Namespace) -> bool {
        if self.refused.get().is_some() {
            return false;
        }
        if self.admits(realm, ns) {
            return true;
        }
        self.outside(realm, ns, false);
        false
    }

    /// A write of `(realm, ns)`'s rows: admitted, or refused and latched.
    fn check_write(&self, realm: Realm, ns: Namespace) -> Result<(), StoreError> {
        if let Some(e) = self.refused.get() {
            return Err(e.clone());
        }
        if self.admits_write(realm, ns) {
            return Ok(());
        }
        self.outside(realm, ns, true);
        Err(StoreError::OutsideView {
            realm,
            namespace: ns,
            write: true,
        })
    }

    fn outside(&self, realm: Realm, ns: Namespace, write: bool) {
        counted!("store.rows refused outside the key view");
        sometimes!("store.a row outside the key view was refused", true);
        self.refuse(StoreError::OutsideView {
            realm,
            namespace: ns,
            write,
        });
    }
}

/// What a view carries, to the key ring: the keys its statement resolved at
/// its start, served on a miss before one is refused as pending.
impl engram_crypto::CarriedKeys for KeyView {
    fn carried(&self, id: KeyId) -> Option<Arc<Dek>> {
        self.resolved.get().and_then(|sets| sets.iter().find_map(|r| r.carried(id)))
    }
}

/// The views for work that is not a statement (see the module
/// documentation).
pub struct MaintenanceView;

impl MaintenanceView {
    /// One graph's maintenance — its index, derived-table and backfill work:
    /// that graph's rows and its realm's keys, and nothing else.
    pub fn graph(realm: Realm, ns: Namespace) -> Arc<KeyView> {
        Arc::new(KeyView {
            reach: Reach::Graph((realm, ns)),
            realms: vec![realm].into(),
            refused: OnceLock::new(),
            resolved: OnceLock::new(),
        })
    }

    /// One graph's administration — its encrypted columns' backfill, reseal
    /// and shred: the graph `(realm, ns)`'s rows and those of the security
    /// catalogue its server keeps in namespace `catalogue` of the system
    /// realm, both read and written, and those two realms' keys. Such work
    /// rewrites the graph's values and records how far it got in the
    /// catalogue, often in one transaction, so neither the graph's own view
    /// nor the catalogue's reaches all it does. No other graph's row, and no
    /// shared corpus of the system realm. `cargo xtask hygiene` holds its
    /// call sites to the ones reviewed for it.
    pub fn administration(realm: Realm, ns: Namespace, catalogue: Namespace) -> Arc<KeyView> {
        let catalogue = (crate::SYSTEM_REALM, catalogue);
        let mut realms = vec![realm];
        if catalogue.0 != realm {
            realms.push(catalogue.0);
        }
        Arc::new(KeyView {
            reach: Reach::Administration {
                graph: (realm, ns),
                catalogue,
            },
            realms: realms.into(),
            refused: OnceLock::new(),
            resolved: OnceLock::new(),
        })
    }

    /// The security catalogue a server keeps in namespace `ns` of the system
    /// realm ([`crate::SYSTEM_REALM`]) — for the work that reads and writes
    /// it outside a statement: an administrative statement's commit, a boot's
    /// settle, a resumed backfill's record. Those rows and the system realm's
    /// key, and nothing else: no tenant's row, and no shared corpus the
    /// system realm also holds. The store does not know which namespace a
    /// server keeps its catalogue in, so `cargo xtask hygiene` holds its call
    /// sites to the ones reviewed for it.
    pub fn catalogue(ns: Namespace) -> Arc<KeyView> {
        let at = (crate::SYSTEM_REALM, ns);
        Arc::new(KeyView {
            reach: Reach::Catalogue(at),
            realms: vec![at.0].into(),
            refused: OnceLock::new(),
            resolved: OnceLock::new(),
        })
    }

    /// Every realm — for compaction, WAL replay and opening a directory
    /// alone, which rewrite, replay or adopt whatever the files hold. Made
    /// only by [`every_realm_pass`], which resolves the pass's remote keys
    /// first; `cargo xtask hygiene` holds its call sites to that one, and the
    /// pass's to those functions.
    pub(crate) fn all_realms() -> Arc<KeyView> {
        Arc::new(KeyView {
            reach: Reach::AllRealms,
            realms: Box::new([]),
            refused: OnceLock::new(),
            resolved: OnceLock::new(),
        })
    }

    /// An administrative statement's own view, which reaches no row and
    /// opens no key. Its executor reaches the security catalogue and a
    /// graph's administration through views of their own, nested in this
    /// one ([`MaintenanceView::catalogue`], [`MaintenanceView::administration`]);
    /// an access it makes outside them is refused by name — latched, and
    /// the statement fails with it — where with no view at all, once its
    /// store's boot completed, a read was refused by a panic that ended the
    /// session it ran in. It holds no remote unwraps, as the views nested in
    /// it resolve their keys at their own starts: nothing is read under it,
    /// so nothing waits on a custodian under a latch. `cargo xtask hygiene`
    /// holds its call sites to the one reviewed for it.
    pub fn administrative_statement() -> Arc<KeyView> {
        Arc::new(KeyView {
            reach: Reach::Nothing,
            realms: Box::new([]),
            refused: OnceLock::new(),
            resolved: OnceLock::new(),
        })
    }
}

/// Accesses refused because the work on their thread had no key view once
/// its store required one ([`crate::Store::require_key_views`]), across the
/// process: each is a thread its server forgot to give a view, so anything
/// above zero is a fault to find, not a load to tune.
pub static UNVIEWED_ACCESSES_REFUSED: AtomicU64 = AtomicU64::new(0);

/// Whether a store still serves work on a thread with no key view: until
/// its boot completes ([`crate::Store::require_key_views`]), and never after.
/// Shared by a store and its encryption at rest, which opens keys for it.
#[derive(Debug, Default)]
pub(crate) struct ViewsRequired(AtomicBool);

impl ViewsRequired {
    /// From now on, refuse work with no view.
    pub(crate) fn require(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether work with no view is refused.
    #[inline]
    pub(crate) fn required(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

thread_local! {
    /// The view the work on this thread runs under, if any.
    static VIEW: RefCell<Option<Arc<KeyView>>> = const { RefCell::new(None) };
}

/// Run `f` under `view`. The view before it is put back however `f` ends,
/// unwinding included; and when `view` refused something, the view it was
/// nested in — a statement that started a maintenance pass — is refused too.
pub fn with_key_view<R>(view: Arc<KeyView>, f: impl FnOnce() -> R) -> R {
    let _installed = install(view);
    f()
}

/// `view`, installed on this thread until the guard is dropped — for a
/// function whose whole body runs under it. Put back as [`with_key_view`]
/// puts it back. Every view holds remote unwraps for as long
/// ([`engram_crypto::hold_remote_unwraps`]) — a statement's, a maintenance
/// view of one graph, the catalogue's and a graph's administration's, and a
/// pass's over every realm, which resolved its keys at its start
/// ([`every_realm_pass`]): see the module documentation.
pub(crate) fn install(view: Arc<KeyView>) -> Installed {
    // A view that reaches nothing reads nothing to hold a custodian from,
    // and the views nested in it resolve their keys at their own starts.
    let held = (view.reach != Reach::Nothing)
        .then(|| engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&view) as Arc<dyn engram_crypto::CarriedKeys>));
    let prev = VIEW.with(|v| v.replace(Some(Arc::clone(&view))));
    Installed {
        outer: prev,
        view,
        _held: held,
    }
}

/// The view a pass over every realm runs under (remediation plan M26):
/// every realm's view, with the existing keys of each remote realm the pass
/// may meet — each for which `may_meet` answers true — resolved at the
/// pass's start, before it takes any latch, and carried for its length
/// ([`crate::AtRest::resolve_pass`]). The one place every realm's view is
/// made, so no pass runs under it without its start's resolve: `cargo xtask
/// hygiene` holds the calls of this to the passes. Installed, it holds
/// remote unwraps as a statement's view does, so a key the pass misses is
/// served from what it carries or refused as pending: never fetched in the
/// middle of the pass. `may_meet` is asked of the remote realms the key
/// table knows, and only by a store that seals while some realm's keys are
/// remote, so a pass over any other store pays nothing for it. Nested in a
/// pass already running on this thread — a replica's batch, around each
/// entry it applies — it is that pass's view, whose start resolved the
/// realms the entry names.
pub(crate) fn every_realm_pass(at_rest: Option<&crate::AtRest>, may_meet: impl FnMut(Realm) -> bool) -> Arc<KeyView> {
    if let Some(outer) = current_key_view().filter(|v| v.reach == Reach::AllRealms) {
        return outer;
    }
    let view = MaintenanceView::all_realms();
    if let Some(at_rest) = at_rest {
        at_rest.resolve_pass(&view, may_meet);
    }
    view
}

/// See [`install`].
pub(crate) struct Installed {
    outer: Option<Arc<KeyView>>,
    view: Arc<KeyView>,
    /// Put back after the view is, when the guard drops.
    _held: Option<engram_crypto::RemoteUnwrapsHeld>,
}

impl Drop for Installed {
    fn drop(&mut self) {
        let outer = self.outer.take();
        // Handed to the view it was nested in — but never to an
        // administrative statement's, which reaches no row: the views nested
        // in that one are its executor's own, each of whose refusals the
        // executor answers where it meets it — a key unavailable as the
        // transient refusal that says so, a count it could not read as not
        // known. Handed up, the refusal replaced that answer with the
        // store's own text, and refused every catalogue read after it in the
        // statement. What is refused directly under it is latched there.
        if let (Some(o), Some(e)) = (outer.as_ref(), self.view.refused.get()) {
            if !Arc::ptr_eq(o, &self.view) && o.reach != Reach::Nothing {
                o.refuse(e.clone());
            }
        }
        let _ = VIEW.try_with(|v| *v.borrow_mut() = outer);
    }
}

/// The view installed on this thread, if any — what a morsel executor
/// carries to its workers.
pub fn current_key_view() -> Option<Arc<KeyView>> {
    VIEW.try_with(|v| v.borrow().clone()).ok().flatten()
}

/// A read of `prefix`'s rows under this thread's view: `false` — refused,
/// and latched — when the view does not name its realm and namespace. With
/// no view, served until `views` requires one, and then refused by a panic
/// ([`unviewed_panic`]).
#[inline]
pub(crate) fn admit_read(views: &ViewsRequired, prefix: &KeyPrefix) -> bool {
    admit_read_at(views, prefix.realm, prefix.namespace)
}

/// [`admit_read`] for a coordinate.
#[inline]
pub(crate) fn admit_read_at(views: &ViewsRequired, realm: Realm, ns: Namespace) -> bool {
    let checked = VIEW
        .try_with(|v| v.borrow().as_deref().map(|view| view.check_read(realm, ns)))
        .ok()
        .flatten();
    match checked {
        Some(admitted) => admitted,
        None if views.required() => unviewed_panic(false),
        None => true,
    }
}

/// A write of `prefix`'s rows under this thread's view. With no view,
/// served until `views` requires one, and then refused as
/// [`StoreError::NoKeyView`].
#[inline]
pub(crate) fn admit_write(views: &ViewsRequired, prefix: &KeyPrefix) -> Result<(), StoreError> {
    let checked = VIEW
        .try_with(|v| {
            v.borrow()
                .as_deref()
                .map(|view| view.check_write(prefix.realm, prefix.namespace))
        })
        .ok()
        .flatten();
    match checked {
        Some(r) => r,
        None if views.required() => Err(unviewed(true)),
        None => Ok(()),
    }
}

/// A delete of `prefix`'s rows, which has no error to return: `false` —
/// refused, and latched in the view — outside this thread's view. With no
/// view, served until `views` requires one, and then refused by a panic: a
/// delete skipped in silence would answer a `REVOKE` as done.
#[inline]
pub(crate) fn admit_delete(views: &ViewsRequired, prefix: &KeyPrefix) -> bool {
    let checked = VIEW
        .try_with(|v| {
            v.borrow()
                .as_deref()
                .map(|view| view.check_write(prefix.realm, prefix.namespace).is_ok())
        })
        .ok()
        .flatten();
    match checked {
        Some(admitted) => admitted,
        None if views.required() => unviewed_panic(true),
        None => true,
    }
}

/// The key `id` for a value of `(realm, ns)`, through this thread's view —
/// every realm's for a thread with none, until `views` requires one, and then
/// refused as [`AtRestError::NoKeyView`] before the ring is asked. Work under
/// a view looks its view up once, as before there was a flag: the flag is
/// read only where there is none.
pub(crate) fn open_key(
    views: &ViewsRequired,
    ring: &KeyRing,
    realm: Realm,
    ns: Namespace,
    id: KeyId,
) -> Result<Result<Arc<Dek>, KeyError>, AtRestError> {
    match current_key_view() {
        Some(view) => Ok(view.key_for(ring, realm, ns, id)),
        None if views.required() => Err(unviewed_key()),
        None => Ok(ring.key(id)),
    }
}

/// Work with no key view, where `views` requires one, refused a key as
/// [`AtRestError::NoKeyView`]: asked before a key is fetched for a value or
/// a file, and before one is sealed with. Work under a view is held to it
/// where the key is fetched ([`KeyView::key_for`]).
pub(crate) fn admit_unviewed(views: &ViewsRequired, write: bool) -> Result<(), AtRestError> {
    // The view first: work under one never reads the flag.
    if VIEW.try_with(|v| v.borrow().is_none()).unwrap_or(true) && views.required() {
        let _ = unviewed(write);
        return Err(AtRestError::NoKeyView);
    }
    Ok(())
}

/// A read that is not of one coordinate — the log, every tenant's writes in
/// order, read whole or by range: served to work under any view, which the
/// entries are held to where they are opened ([`admit_entry`]), and to work
/// with no view until `views` requires one, and then refused by a panic, as
/// any read with no view is ([`unviewed_panic`]).
#[inline]
pub(crate) fn admit_unviewed_read(views: &ViewsRequired) {
    if VIEW.try_with(|v| v.borrow().is_none()).unwrap_or(true) && views.required() {
        unviewed_panic(false)
    }
}

/// An entry of the log of `prefix`'s rows, opened — its key and its value,
/// sealed at rest or in the clear — under this thread's view: refused, and
/// latched, as [`StoreError::OutsideView`] when the view does not name its
/// realm and namespace, and with no view where `views` requires one, as
/// [`StoreError::NoKeyView`]. A read with an error to return, so it returns
/// the refusal rather than panicking.
pub(crate) fn admit_entry(views: &ViewsRequired, prefix: &KeyPrefix) -> Result<(), StoreError> {
    let checked = VIEW
        .try_with(|v| {
            v.borrow()
                .as_deref()
                .map(|view| view.check_read(prefix.realm, prefix.namespace))
        })
        .ok()
        .flatten();
    match checked {
        Some(true) => Ok(()),
        Some(false) => Err(StoreError::OutsideView {
            realm: prefix.realm,
            namespace: prefix.namespace,
            write: false,
        }),
        None if views.required() => Err(unviewed(false)),
        None => Ok(()),
    }
}

/// [`open_key`], lent to `f` for the call ([`KeyView::with_key_for`]), and
/// refused as `open_key` refuses: with no view where `views` requires one,
/// as [`AtRestError::NoKeyView`] before the ring is asked. The view is
/// borrowed where it is installed, not counted out of it: a morsel executor
/// installs one view on every worker, and a count taken on it per value is
/// a line every worker writes (remediation plan V5).
pub(crate) fn with_open_key<R>(
    views: &ViewsRequired,
    ring: &KeyRing,
    realm: Realm,
    ns: Namespace,
    id: KeyId,
    f: impl FnOnce(&Dek) -> R,
) -> Result<Result<R, KeyError>, AtRestError> {
    let mut f = Some(f);
    let lent = VIEW.try_with(|v| {
        v.borrow()
            .as_deref()
            .map(|view| view.with_key_for(ring, realm, ns, id, f.take().expect("taken once")))
    });
    match lent {
        Ok(Some(lent)) => Ok(lent),
        _ if views.required() => Err(unviewed_key()),
        _ => Ok(ring.with_key(id, f.take().expect("not taken"))),
    }
}

/// A key of `(realm, ns)` under this thread's view, asked where the key is
/// not fetched through [`KeyView::key_for`]: one an opener already holds —
/// a key fetched for one value is no licence for another namespace's — and a
/// realm's stable key, which keys its schema names. Refused, and latched, as
/// a read of the coordinate would be; with no view where `views` requires
/// one, refused as [`AtRestError::NoKeyView`].
pub(crate) fn admit_key(views: &ViewsRequired, realm: Realm, ns: Namespace) -> Result<(), AtRestError> {
    let checked = VIEW
        .try_with(|v| v.borrow().as_deref().map(|view| view.check_read(realm, ns)))
        .ok()
        .flatten();
    match checked {
        Some(true) => Ok(()),
        Some(false) => Err(AtRestError::OutsideView { realm, namespace: ns }),
        None if views.required() => Err(unviewed_key()),
        None => Ok(()),
    }
}

/// An access with no key view, once its store requires one: counted, and
/// the refusal that names it.
#[cold]
#[inline(never)]
fn unviewed(write: bool) -> StoreError {
    counted!("store.accesses refused with no key view");
    UNVIEWED_ACCESSES_REFUSED.fetch_add(1, Ordering::Relaxed);
    StoreError::NoKeyView { write }
}

/// [`unviewed`], for an access that has no error to return — a read, which
/// would answer as absent, or a delete, which would answer as done: refused
/// by a panic naming the refusal, as a value that does not open is with no
/// view ([`refuse_read`]). Answered as absent, a read of the catalogue could
/// drop a DENY.
#[cold]
#[inline(never)]
fn unviewed_panic(write: bool) -> ! {
    panic!("{}", unviewed(write))
}

/// [`unviewed`], for a key: counted, and refused as
/// [`AtRestError::NoKeyView`].
#[cold]
#[inline(never)]
fn unviewed_key() -> AtRestError {
    let _ = unviewed(false);
    AtRestError::NoKeyView
}

/// A value that exists and did not open, `e`, met by a read. Under a view
/// the refusal is latched — the read answers none and its statement fails
/// with it. With no view there is no statement to fail, and answering none
/// could silently drop a catalogue row, so it is refused by a panic.
#[cold]
#[inline(never)]
pub(crate) fn refuse_read(e: AtRestError) -> Option<std::borrow::Cow<'static, [u8]>> {
    let Some(view) = current_key_view() else {
        panic!("a value sealed at rest did not open: {e} — refusing to answer from ciphertext")
    };
    counted!("store.reads refused because a value did not open");
    sometimes!("store.a read whose value did not open failed its statement", true);
    view.refuse(match e {
        AtRestError::OutsideView { realm, namespace } => StoreError::OutsideView {
            realm,
            namespace,
            write: false,
        },
        other => StoreError::ReadRefused(other),
    });
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: (Realm, Namespace) = (Realm(1), Namespace(1));
    const A2: (Realm, Namespace) = (Realm(1), Namespace(2));
    const B: (Realm, Namespace) = (Realm(2), Namespace(1));
    const CORPUS: (Realm, Namespace) = (Realm(0), Namespace(5));

    /// A store that still serves work with no view: its boot has not
    /// completed.
    static SERVED: ViewsRequired = ViewsRequired(AtomicBool::new(false));

    fn prefix((realm, namespace): (Realm, Namespace)) -> KeyPrefix {
        KeyPrefix {
            realm,
            namespace,
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(0),
        }
    }

    #[test]
    fn a_statement_reads_its_graph_and_its_sources_and_writes_only_its_graph() {
        let v = KeyView::statement(A, &[CORPUS, A, CORPUS]);
        assert_eq!(v.primary(), Some(A));
        assert!(v.admits(A.0, A.1) && v.admits(CORPUS.0, CORPUS.1));
        assert!(!v.admits(B.0, B.1), "another realm");
        assert!(!v.admits(A2.0, A2.1), "another namespace of its own realm");
        assert!(v.admits_write(A.0, A.1));
        assert!(!v.admits_write(CORPUS.0, CORPUS.1), "a source is read, never written");
        assert_eq!(v.realms(), Some(&[Realm(1), Realm(0)][..]), "its own realm first, each once");
        assert!(!v.is_maintenance());
    }

    #[test]
    fn a_graphs_maintenance_reaches_that_graph_and_compactions_reaches_every_realm() {
        let g = MaintenanceView::graph(A.0, A.1);
        assert!(g.is_maintenance() && g.admits(A.0, A.1) && g.admits_write(A.0, A.1));
        assert!(!g.admits(A2.0, A2.1) && !g.admits(B.0, B.1));
        assert_eq!(g.realms(), Some(&[Realm(1)][..]));
        let all = MaintenanceView::all_realms();
        assert!(all.admits(B.0, B.1) && all.admits_write(CORPUS.0, CORPUS.1));
        assert_eq!(all.primary(), None);
        assert_eq!(all.realms(), None);
    }

    #[test]
    fn a_system_view_reaches_only_its_own_coordinates() {
        // Where a server keeps its security catalogue: a namespace of the
        // system realm, beside the shared corpora that realm also holds.
        const CATALOGUE: (Realm, Namespace) = (crate::SYSTEM_REALM, Namespace(0xFFFF_FFFC));
        let cat = MaintenanceView::catalogue(CATALOGUE.1);
        assert!(cat.is_maintenance());
        assert_eq!(cat.primary(), Some(CATALOGUE));
        assert!(cat.admits(CATALOGUE.0, CATALOGUE.1) && cat.admits_write(CATALOGUE.0, CATALOGUE.1));
        assert_eq!(cat.realms(), Some(&[crate::SYSTEM_REALM][..]), "the system realm's keys alone");
        assert!(cat.makes_keys(), "the catalogue's work writes as a statement does");
        assert!(!MaintenanceView::graph(A.0, A.1).makes_keys(), "a graph's maintenance pass makes no key");
        for (other, what) in [(A, "a tenant's row"), (CORPUS, "a shared corpus of the system realm")] {
            let cat = MaintenanceView::catalogue(CATALOGUE.1);
            with_key_view(Arc::clone(&cat), || {
                assert!(admit_read(&SERVED, &prefix(CATALOGUE)), "the catalogue's own row");
                assert!(!admit_read(&SERVED, &prefix(other)), "{what} was read under the catalogue's view");
            });
            assert_eq!(
                cat.refusal(),
                Some(StoreError::OutsideView {
                    realm: other.0,
                    namespace: other.1,
                    write: false
                }),
                "{what}"
            );
        }
        // One graph's administration: that graph and the catalogue, both
        // written, and neither another namespace of its realm, another
        // realm, nor a shared corpus.
        let admin = MaintenanceView::administration(A.0, A.1, CATALOGUE.1);
        assert!(admin.is_maintenance());
        assert_eq!(admin.primary(), Some(A));
        assert!(admin.admits_write(A.0, A.1) && admin.admits_write(CATALOGUE.0, CATALOGUE.1));
        assert_eq!(admin.realms(), Some(&[A.0, crate::SYSTEM_REALM][..]), "its graph's realm and the catalogue's");
        assert_eq!(admin.namespaces_of(A.0), vec![A.1]);
        assert_eq!(admin.namespaces_of(crate::SYSTEM_REALM), vec![CATALOGUE.1]);
        assert!(admin.makes_keys(), "a column statement's work writes as a statement does");
        for (other, what) in [
            (A2, "another namespace of its realm"),
            (B, "another realm's row"),
            (CORPUS, "a shared corpus of the system realm"),
        ] {
            let admin = MaintenanceView::administration(A.0, A.1, CATALOGUE.1);
            with_key_view(Arc::clone(&admin), || {
                assert!(admit_read(&SERVED, &prefix(A)) && admit_read(&SERVED, &prefix(CATALOGUE)));
                assert!(admit_write(&SERVED, &prefix(A)).is_ok() && admit_write(&SERVED, &prefix(CATALOGUE)).is_ok());
                assert!(!admit_read(&SERVED, &prefix(other)), "{what} was read under a graph's administration");
            });
            assert!(admin.is_refused(), "{what}");
        }
    }

    #[test]
    fn an_administrative_statements_view_reaches_no_row_but_what_a_view_nested_in_it_does() {
        let v = MaintenanceView::administrative_statement();
        assert!(v.is_maintenance() && v.primary().is_none() && !v.makes_keys());
        assert_eq!(v.realms(), Some(&[][..]), "no realm's key opens under it");
        with_key_view(Arc::clone(&v), || {
            assert!(!admit_read(&SERVED, &prefix(A)), "a row read under no view of its own");
        });
        assert!(v.refusal().is_some(), "the read is refused by name, and latched");
        const CATALOGUE: (Realm, Namespace) = (crate::SYSTEM_REALM, Namespace(0xFFFF_FFFC));
        let v = MaintenanceView::administrative_statement();
        with_key_view(Arc::clone(&v), || {
            with_key_view(MaintenanceView::catalogue(CATALOGUE.1), || {
                assert!(admit_read(&SERVED, &prefix(CATALOGUE)), "the catalogue, under its own view");
            });
        });
        assert_eq!(v.refusal(), None);
    }

    /// A view nested in an administrative statement's hands it no refusal:
    /// the nested view is one of the executor's own, which answers its
    /// refusal where it meets it. One made directly under the statement's
    /// view is latched there.
    #[test]
    fn a_view_nested_in_an_administrative_statements_hands_it_no_refusal() {
        let v = MaintenanceView::administrative_statement();
        let nested = KeyView::statement(B, &[]);
        with_key_view(Arc::clone(&v), || {
            with_key_view(Arc::clone(&nested), || {
                assert!(!admit_read(&SERVED, &prefix(A)), "a row outside the nested view was read");
            });
            assert!(nested.refusal().is_some(), "the nested view did not latch its refusal");
            assert_eq!(v.refusal(), None, "the nested view's refusal was handed to the statement's");
            assert!(!admit_read(&SERVED, &prefix(A)), "a row read under no view of its own");
        });
        assert!(v.refusal().is_some(), "a read made directly under the statement's view was not latched there");
    }

    #[test]
    fn a_refused_read_is_latched_and_everything_after_it_is_refused() {
        let v = KeyView::statement(A, &[]);
        with_key_view(Arc::clone(&v), || {
            assert!(admit_read(&SERVED, &prefix(A)));
            assert!(!admit_read(&SERVED, &prefix(B)), "another realm's rows");
            // The statement has failed: its own rows are refused from here on.
            assert!(!admit_read(&SERVED, &prefix(A)));
            assert!(admit_write(&SERVED, &prefix(A)).is_err());
        });
        assert_eq!(
            v.refusal(),
            Some(StoreError::OutsideView {
                realm: B.0,
                namespace: B.1,
                write: false
            }),
            "the first refusal is the one kept"
        );
        assert!(current_key_view().is_none(), "the view is taken down with its work");
        assert!(admit_read(&SERVED, &prefix(B)), "a thread with no view is not held to a coordinate");
    }

    #[test]
    fn a_write_to_a_source_is_refused_and_returned() {
        let v = KeyView::statement(A, &[CORPUS]);
        with_key_view(Arc::clone(&v), || {
            assert!(admit_read(&SERVED, &prefix(CORPUS)));
            assert_eq!(
                admit_write(&SERVED, &prefix(CORPUS)),
                Err(StoreError::OutsideView {
                    realm: CORPUS.0,
                    namespace: CORPUS.1,
                    write: true
                })
            );
        });
        assert!(v.refusal().is_some(), "a refused write is latched too");
    }

    #[test]
    fn a_maintenance_pass_inside_a_statement_hands_its_refusal_to_the_statement() {
        let statement = KeyView::statement(A, &[]);
        with_key_view(Arc::clone(&statement), || {
            let pass = MaintenanceView::graph(A.0, A.1);
            with_key_view(Arc::clone(&pass), || {
                assert!(!admit_read(&SERVED, &prefix(A2)));
            });
            assert!(pass.refusal().is_some());
            assert!(
                Arc::ptr_eq(&current_key_view().expect("the statement's view is back"), &statement),
                "the statement's view is put back"
            );
        });
        assert!(statement.refusal().is_some(), "the pass's refusal is the statement's");
    }

    #[test]
    fn a_view_is_put_back_when_its_work_unwinds() {
        let v = KeyView::statement(A, &[]);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_key_view(Arc::clone(&v), || panic!("the work failed"))
        }));
        assert!(r.is_err());
        assert!(current_key_view().is_none());
    }

    #[test]
    fn a_value_that_does_not_open_fails_its_statement_and_panics_only_with_no_view() {
        let v = KeyView::statement(A, &[]);
        let read = with_key_view(Arc::clone(&v), || refuse_read(AtRestError::Unavailable("offline".into())));
        assert!(read.is_none());
        assert_eq!(v.refusal(), Some(StoreError::ReadRefused(AtRestError::Unavailable("offline".into()))));
        let unscoped = std::panic::catch_unwind(|| refuse_read(AtRestError::Refused));
        assert!(unscoped.is_err(), "with no statement to fail, a value that does not open is not read as absent");
    }
}
