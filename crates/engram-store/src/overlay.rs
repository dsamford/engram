//! M2 / R3 — the overlay model, as enforcement rather than convention.
//!
//! D3 (the plan's cross-cutting decision, not the registration rule): system
//! corpora and tenant overlays are different `namespace` values under the same
//! physical keyspace. A cross-namespace edge is an ordinary edge whose
//! endpoints differ in one key component. Reads of the system namespace are
//! shared; writes to it are a separate, privileged capability. A tenant
//! overlay physically cannot contain another tenant's rows.
//!
//! # What is enforced WHERE
//!
//! - **"Cannot contain another tenant's rows" is the key prefix**, already
//!   frozen: a [`TenantSession`] is constructed over one realm and derives
//!   every key itself, so a foreign realm is not expressible through it.
//! - **"Writes to the system layer are held separately" is a capability
//!   OBJECT**, not a boolean. [`SystemWriteCap`] cannot be cloned, cannot be
//!   constructed outside this module, and is minted EXACTLY ONCE per registry
//!   — a second mint returns `None`. Holding it is the privilege; there is no
//!   flag to set and no role to claim.
//! - **Per-namespace ACLs live in the [`NamespaceRegistry`]** and every
//!   session operation consults them. An UNDECLARED namespace refuses reads
//!   and writes both — absence is a refusal, never a default-open.

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::sometimes;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{Store, StoreError, StoredValue, Transaction};

/// What a namespace IS. The role decides who may write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceRole {
    /// A shared corpus (markets, news, CVEs): every tenant may read, only the
    /// holder of [`SystemWriteCap`] may write.
    System,
    /// One tenant's overlay: that tenant reads and writes, nobody else does.
    TenantOverlay(Realm),
}

/// The system-write privilege, as an object.
///
/// Not `Clone`, not `Copy`, no public constructor: the ONLY way to obtain one
/// is [`NamespaceRegistry::mint_system_write`], which succeeds once. "Held
/// separately" is then literal — there is one of these, and whoever holds it
/// is the system writer. A boolean or a role string would be a claim any call
/// site can make; an object is something a call site has to be GIVEN.
#[derive(Debug)]
pub struct SystemWriteCap(());

/// The namespace registry: which coordinates exist, their roles, and the
/// one-shot system capability.
///
/// A SYSTEM namespace is one number, shared: its rows live under
/// [`SYSTEM_REALM`] and every tenant may read it. A TENANT namespace is a
/// `(realm, namespace)` pair — namespace 1 of realm 7 and namespace 1 of realm
/// 9 are two graphs, separated by the realm in every key, so the same number
/// may be declared for any number of realms. A number cannot be both.
///
/// **Extend-only.** A declaration is never removed and never changed, and a
/// registry is grown by [`NamespaceRegistry::extended`], which returns a NEW
/// registry sharing this one's capability state — so a server can publish each
/// extension through an atomic swap, a reader never sees a coordinate
/// disappear, and no copy can mint a second [`SystemWriteCap`].
#[derive(Debug)]
pub struct NamespaceRegistry {
    system: BTreeSet<u32>,
    tenant: BTreeSet<(u32, u32)>,
    /// Shared by every registry [`extended`](NamespaceRegistry::extended) from
    /// this one: the capability is minted once per LINEAGE, not per value.
    system_cap_minted: Arc<AtomicBool>,
}

/// Overlay-layer refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayError {
    /// The namespace is not declared. Absence refuses; it never defaults open.
    UndeclaredNamespace(u32),
    /// A tenant write to a system namespace without the capability.
    SystemWriteRequiresCap(u32),
    /// A read or write of another tenant's overlay.
    ForeignOverlay {
        /// The namespace refused.
        namespace: u32,
        /// The overlay's owner.
        owner: u32,
    },
    /// The coordinate is already declared — with this role or another.
    /// Redeclaring is refused rather than ignored: a role change reclassifies
    /// every row already written, which is a migration, not a method call.
    AlreadyDeclared(u32),
    /// The underlying store refused (protected KIND, invalid kind…).
    Store(StoreError),
}

impl std::fmt::Display for OverlayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OverlayError::UndeclaredNamespace(ns) => {
                write!(
                    f,
                    "namespace {ns} is not declared — absence refuses, it does not default open"
                )
            }
            OverlayError::SystemWriteRequiresCap(ns) => {
                write!(
                    f,
                    "namespace {ns} is a system corpus; writing it requires the SystemWriteCap"
                )
            }
            OverlayError::ForeignOverlay { namespace, owner } => {
                write!(f, "namespace {namespace} is tenant {owner}'s overlay")
            }
            OverlayError::AlreadyDeclared(ns) => {
                write!(f, "namespace {ns} is already declared; a declaration is never changed")
            }
            OverlayError::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OverlayError {}

impl NamespaceRegistry {
    /// An empty registry. Nothing is declared, so everything refuses.
    ///
    /// A server constructs exactly ONE, at boot, and grows it with
    /// [`NamespaceRegistry::extended`]; `cargo xtask hygiene` holds the serving
    /// crates to a single construction, because the capability's once-ness is
    /// per lineage and a second lineage would be a second system writer.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        NamespaceRegistry {
            system: BTreeSet::new(),
            tenant: BTreeSet::new(),
            system_cap_minted: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Declare a namespace's role. Redeclaration is refused — flipping a
    /// system corpus into a tenant overlay (or the reverse) reclassifies every
    /// row already written under it, which is a migration, not a method call.
    pub fn declare(&mut self, ns: Namespace, role: NamespaceRole) -> Result<(), OverlayError> {
        let taken = match role {
            NamespaceRole::System => {
                self.system.contains(&ns.0) || self.tenant.iter().any(|(_, n)| *n == ns.0)
            }
            NamespaceRole::TenantOverlay(r) => {
                self.system.contains(&ns.0) || self.tenant.contains(&(r.0, ns.0))
            }
        };
        if taken {
            sometimes!("overlay.redeclaration refused", true);
            return Err(OverlayError::AlreadyDeclared(ns.0));
        }
        match role {
            NamespaceRole::System => {
                self.system.insert(ns.0);
            }
            NamespaceRole::TenantOverlay(r) => {
                self.tenant.insert((r.0, ns.0));
            }
        }
        Ok(())
    }

    /// A new registry: this one plus one declaration. `self` is unchanged, so
    /// a reader holding it keeps a consistent view; the capability state is
    /// shared, so the extension cannot mint what this one already has.
    pub fn extended(&self, ns: Namespace, role: NamespaceRole) -> Result<Self, OverlayError> {
        let mut next = NamespaceRegistry {
            system: self.system.clone(),
            tenant: self.tenant.clone(),
            system_cap_minted: Arc::clone(&self.system_cap_minted),
        };
        next.declare(ns, role)?;
        Ok(next)
    }

    /// The role `ns` has for a session of `realm`: `System` for a shared
    /// corpus, `TenantOverlay(realm)` for the realm's own namespace, another
    /// owner's `TenantOverlay` when the number is declared only for other
    /// realms, and `None` when it is declared for nobody.
    pub fn role_in(&self, realm: Realm, ns: Namespace) -> Option<NamespaceRole> {
        if self.system.contains(&ns.0) {
            return Some(NamespaceRole::System);
        }
        if self.tenant.contains(&(realm.0, ns.0)) {
            return Some(NamespaceRole::TenantOverlay(realm));
        }
        self.tenant
            .iter()
            .find(|(_, n)| *n == ns.0)
            .map(|(r, _)| NamespaceRole::TenantOverlay(Realm(*r)))
    }

    /// The role of a namespace, if declared, for a caller with no realm of its
    /// own: `System`, or the LOWEST realm it is declared for.
    pub fn role(&self, ns: Namespace) -> Option<NamespaceRole> {
        self.role_in(SYSTEM_REALM, ns)
    }

    /// Whether `(realm, ns)` is a coordinate this registry serves: a tenant
    /// namespace declared for `realm`, or a system corpus addressed in the
    /// system realm. What a server's resolver asks before it builds a graph —
    /// an undeclared coordinate refuses rather than being created empty.
    pub fn serves(&self, realm: Realm, ns: Namespace) -> bool {
        self.tenant.contains(&(realm.0, ns.0))
            || (realm == SYSTEM_REALM && self.system.contains(&ns.0))
    }

    /// Every declared coordinate, system corpora under [`SYSTEM_REALM`].
    pub fn coordinates(&self) -> Vec<(Realm, Namespace, NamespaceRole)> {
        let mut out: Vec<_> = self
            .system
            .iter()
            .map(|n| (SYSTEM_REALM, Namespace(*n), NamespaceRole::System))
            .collect();
        out.extend(
            self.tenant
                .iter()
                .map(|(r, n)| (Realm(*r), Namespace(*n), NamespaceRole::TenantOverlay(Realm(*r)))),
        );
        out
    }

    /// Mint the system-write capability. Succeeds EXACTLY once.
    ///
    /// The second caller gets `None`, which is the point: two holders is two
    /// writers of the shared corpus, and "who else can write this" stops being
    /// answerable. The embedder mints at boot and hands the object to the one
    /// component allowed to write the system layer.
    pub fn mint_system_write(&mut self) -> Option<SystemWriteCap> {
        if self.system_cap_minted.swap(true, Ordering::AcqRel) {
            sometimes!("overlay.second system-cap mint refused", true);
            return None;
        }
        Some(SystemWriteCap(()))
    }
}

/// One tenant's scoped view of the store.
///
/// Constructed over ONE realm; every key is derived inside this type, so a
/// foreign realm is not expressible through it — the "physically cannot
/// contain another tenant's rows" half of the overlay model is this
/// constructor plus the frozen key prefix.
pub struct TenantSession<'a> {
    store: &'a Store,
    registry: &'a NamespaceRegistry,
    realm: Realm,
}

impl<'a> TenantSession<'a> {
    /// A session for `realm`.
    pub fn new(store: &'a Store, registry: &'a NamespaceRegistry, realm: Realm) -> Self {
        TenantSession {
            store,
            registry,
            realm,
        }
    }

    fn prefix(&self, ns: Namespace, kind: Kind, partition: Partition) -> KeyPrefix {
        KeyPrefix {
            realm: self.realm,
            namespace: ns,
            kind,
            partition,
        }
    }

    /// May this session READ `ns`? System corpora are shared; an overlay is
    /// readable by its owner only; undeclared refuses.
    fn check_read(&self, ns: Namespace) -> Result<(), OverlayError> {
        match self.registry.role_in(self.realm, ns) {
            None => {
                sometimes!("overlay.undeclared namespace refused", true);
                Err(OverlayError::UndeclaredNamespace(ns.0))
            }
            Some(NamespaceRole::System) => Ok(()),
            Some(NamespaceRole::TenantOverlay(owner)) if owner == self.realm => Ok(()),
            Some(NamespaceRole::TenantOverlay(owner)) => {
                sometimes!("overlay.foreign overlay refused", true);
                Err(OverlayError::ForeignOverlay {
                    namespace: ns.0,
                    owner: owner.0,
                })
            }
        }
    }

    /// May this session WRITE `ns` (without the system capability)?
    fn check_write(&self, ns: Namespace) -> Result<(), OverlayError> {
        match self.registry.role_in(self.realm, ns) {
            None => {
                sometimes!("overlay.undeclared namespace refused", true);
                Err(OverlayError::UndeclaredNamespace(ns.0))
            }
            Some(NamespaceRole::System) => {
                sometimes!("overlay.tenant write to system refused", true);
                Err(OverlayError::SystemWriteRequiresCap(ns.0))
            }
            Some(NamespaceRole::TenantOverlay(owner)) if owner == self.realm => Ok(()),
            Some(NamespaceRole::TenantOverlay(owner)) => {
                sometimes!("overlay.foreign overlay refused", true);
                Err(OverlayError::ForeignOverlay {
                    namespace: ns.0,
                    owner: owner.0,
                })
            }
        }
    }

    /// Read from any namespace this session may read.
    ///
    /// Note the SYSTEM read path: a system corpus is written under the SYSTEM
    /// REALM (realm 0 by convention of the writer), and shared reads resolve
    /// against that realm — one copy for everyone, cacheable across tenants,
    /// exactly the economy the overlay model exists for.
    pub fn get(
        &self,
        ns: Namespace,
        kind: Kind,
        partition: Partition,
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, OverlayError> {
        let (realm, namespace) = self.source(ns)?;
        let p = KeyPrefix {
            realm,
            namespace,
            kind,
            partition,
        };
        Ok(self.store.get(&p, body))
    }

    /// Where this session reads `ns` from: `(SYSTEM_REALM, ns)` for a system
    /// corpus, `(realm, ns)` for this tenant's own, refused otherwise. The
    /// one place "which realm does a read of this namespace belong to" is
    /// decided — [`get`](Self::get) and a federated query's sources (security
    /// milestone §7) both ask it, so the two cannot drift.
    pub fn source(&self, ns: Namespace) -> Result<(Realm, Namespace), OverlayError> {
        self.check_read(ns)?;
        let realm = match self.registry.role_in(self.realm, ns) {
            Some(NamespaceRole::System) => SYSTEM_REALM,
            _ => self.realm,
        };
        Ok((realm, ns))
    }

    /// Write into this tenant's overlay.
    pub fn put(
        &self,
        ns: Namespace,
        kind: Kind,
        partition: Partition,
        body: &[u8],
        value: StoredValue,
    ) -> Result<u64, OverlayError> {
        self.check_write(ns)?;
        self.store
            .put(&self.prefix(ns, kind, partition), body, value)
            .map_err(OverlayError::Store)
    }

    /// Delete from this tenant's overlay.
    pub fn delete(
        &self,
        ns: Namespace,
        kind: Kind,
        partition: Partition,
        body: &[u8],
    ) -> Result<u64, OverlayError> {
        self.check_write(ns)?;
        Ok(self.store.delete(&self.prefix(ns, kind, partition), body))
    }
}

/// The realm system corpora are written under. A convention made a constant so
/// the writer and every shared read agree by construction.
pub const SYSTEM_REALM: Realm = Realm(0);

/// Where a system write lands: the namespace and key coordinates, grouped so
/// the write function stays under the argument lint and the coordinates read
/// as one thing — which they are.
#[derive(Debug, Clone, Copy)]
pub struct SystemTarget {
    /// The system namespace.
    pub ns: Namespace,
    /// The row's KIND.
    pub kind: Kind,
    /// The partition.
    pub partition: Partition,
}

/// Write into a SYSTEM namespace. Takes the capability BY REFERENCE — the
/// caller keeps it — but requiring it at all is the enforcement: a call site
/// that does not hold the object cannot make this call, and the object cannot
/// be manufactured.
pub fn system_put(
    store: &Store,
    registry: &NamespaceRegistry,
    _cap: &SystemWriteCap,
    target: SystemTarget,
    body: &[u8],
    value: StoredValue,
) -> Result<u64, OverlayError> {
    let SystemTarget {
        ns,
        kind,
        partition,
    } = target;
    system_namespace(registry, ns)?;
    let p = KeyPrefix {
        realm: SYSTEM_REALM,
        namespace: ns,
        kind,
        partition,
    };
    store.put(&p, body, value).map_err(OverlayError::Store)
}

/// `ns` is a declared SYSTEM namespace, or the refusal that says why not.
fn system_namespace(registry: &NamespaceRegistry, ns: Namespace) -> Result<(), OverlayError> {
    match registry.role(ns) {
        Some(NamespaceRole::System) => Ok(()),
        None => Err(OverlayError::UndeclaredNamespace(ns.0)),
        // The capability is not a skeleton key: it writes SYSTEM corpora,
        // not tenant overlays. A system writer that could reach into an
        // overlay would make the capability a cross-tenant write token.
        Some(NamespaceRole::TenantOverlay(owner)) => Err(OverlayError::ForeignOverlay {
            namespace: ns.0,
            owner: owner.0,
        }),
    }
}

/// One write of a [`system_commit`].
#[derive(Debug)]
pub enum SystemWrite {
    /// Put `value` at `body`.
    Put {
        /// The row's KIND.
        kind: Kind,
        /// The partition.
        partition: Partition,
        /// The key body.
        body: Vec<u8>,
        /// The value.
        value: StoredValue,
    },
    /// Delete the row at `body`.
    Delete {
        /// The row's KIND.
        kind: Kind,
        /// The partition.
        partition: Partition,
        /// The key body.
        body: Vec<u8>,
    },
}

/// Write several rows of one SYSTEM namespace as ONE commit: every reader
/// sees all of them or none, so a change that is several rows — a role and
/// the grants that die with it — is never seen half made. Under the same
/// capability as [`system_put`].
pub fn system_commit(
    store: &Store,
    registry: &NamespaceRegistry,
    cap: &SystemWriteCap,
    ns: Namespace,
    writes: Vec<SystemWrite>,
) -> Result<u64, OverlayError> {
    let mut txn = store.begin();
    system_writes_in(&mut txn, registry, cap, ns, writes)?;
    txn.commit().map_err(OverlayError::Store)
}

/// Buffer several rows of one SYSTEM namespace into `txn`, a transaction the
/// caller commits — so a change that is also rows of a tenant's graph lands
/// with them as ONE commit, or not at all: a column shred's catalogue row and
/// the blind-index rows it deletes (remediation plan H13). Under the same
/// capability as [`system_put`]; the tenant's rows are the caller's to write
/// through its own authority, never through this one.
pub fn system_writes_in(
    txn: &mut Transaction,
    registry: &NamespaceRegistry,
    _cap: &SystemWriteCap,
    ns: Namespace,
    writes: Vec<SystemWrite>,
) -> Result<(), OverlayError> {
    system_namespace(registry, ns)?;
    let prefix = |kind, partition| KeyPrefix {
        realm: SYSTEM_REALM,
        namespace: ns,
        kind,
        partition,
    };
    for w in writes {
        match w {
            SystemWrite::Put {
                kind,
                partition,
                body,
                value,
            } => txn
                .put(&prefix(kind, partition), &body, value)
                .map_err(OverlayError::Store)?,
            SystemWrite::Delete {
                kind,
                partition,
                body,
            } => txn.delete(&prefix(kind, partition), &body),
        }
    }
    Ok(())
}
