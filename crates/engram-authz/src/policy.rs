//! The catalogue's view of policy, and the per-session policy compiled from it
//! (security milestone §4.4).
//!
//! A [`PolicySnapshot`] is the whole of the policy at one epoch: roles,
//! grants, subject bindings and the subject deny-list. A session compiles it
//! ONCE, at LOGON, into a [`SessionPolicy`] that answers every question with
//! no reference to the catalogue, and revalidates at statement boundaries
//! only — a statement never sees two policies, and a revocation bites at the
//! next statement.
//!
//! **A role's name is its realm's** (remediation plan M15, decision D12). A
//! role declared `FOR REALM r` is keyed `(r, name)`, so two realms may each
//! declare `reader`, and neither can take the other's name, bind the
//! other's role, or learn it exists. A role of the whole server is keyed
//! `(None, name)`, and its name is then no realm's. A grant's role follows
//! from its name and its resource ([`PolicySnapshot::grant_role`]); a
//! binding names its role's realm; a name an account, a certificate or a
//! token carries names the role of it in a realm the principal belongs to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_key::{Namespace, Realm};
use engram_observe::{counted, sometimes};

use crate::identity::Principal;
use crate::model::{Action, AdminRight, BuiltinRole, Effect, Grant, Resource, Truth};

/// A role's key: the realm it belongs to — `None` for a role of the whole
/// server — and its name.
pub type RoleKey = (Option<Realm>, String);

/// A built-in role's key: `tenant_admin:7` and `follower:7` are realm 7's,
/// the others the server's.
fn builtin_key(name: &str) -> Option<RoleKey> {
    BuiltinRole::parse(name).map(|b| (b.realm(), name.to_string()))
}

/// Whether `action` in `realm` is a read of a shared corpus — decided by its
/// grants alone, since the data is no tenant's (§7): a principal need not
/// belong to the system realm for such a grant to reach it.
pub fn shared_read(action: Action, realm: Realm) -> bool {
    realm == crate::model::SYSTEM_REALM && matches!(action, Action::Read | Action::Traverse | Action::Decrypt | Action::Search)
}

/// A grant's fingerprint, for the snapshot's index of its grants: equal
/// grants print alike, and two that print alike are compared in full. Held
/// in memory only and never written, so it does not matter that
/// `DefaultHasher`'s output is this build's alone.
fn fingerprint(g: &Grant) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    g.hash(&mut h);
    h.finish()
}

/// The scopes other than `r` itself that cover it ([`Resource::covers`]):
/// the realm and the graph it is in, or the server, for a procedure. A scope
/// covers `r` exactly when it is `r` or one of these.
fn enclosing(r: &Resource) -> [Option<Resource>; 2] {
    match r {
        Resource::Server | Resource::Realm(_) => [None, None],
        Resource::Procedure(_) => [Some(Resource::Server), None],
        Resource::Namespace(realm, _) => [Some(Resource::Realm(*realm)), None],
        Resource::Label { realm, ns, .. } | Resource::RelType { realm, ns, .. } | Resource::Property { realm, ns, .. } => {
            [Some(Resource::Realm(*realm)), Some(Resource::Namespace(*realm, *ns))]
        }
    }
}

/// A role the catalogue knows. Built-in roles need no declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDef {
    name: String,
    realm: Option<Realm>,
}

impl RoleDef {
    /// The name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The realm a tenant administrator's role is confined to, if any.
    pub fn realm(&self) -> Option<Realm> {
        self.realm
    }
}

/// Why a catalogue change was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The role is not declared, and is not a built-in.
    UnknownRole(String),
    /// A declared role may not take a built-in's name.
    ReservedName(String),
    /// The role exists already.
    RoleExists(String),
    /// A grant on tenant data to a built-in role. The built-ins are DUTIES —
    /// administering configuration, security, keys, audit — and none of them
    /// reads tenant data; giving one a data grant would make it the skeleton
    /// key the separation exists to prevent.
    DataGrantToBuiltin(String),
    /// A realm-confined role granted something outside its realm.
    OutsideRoleRealm {
        /// The role.
        role: String,
        /// Its realm.
        realm: Realm,
    },
    /// The realm's keys were destroyed: nothing in it can be granted or
    /// bound again.
    Shredded(Realm),
    /// A role name that is empty, or longer than [`MAX_ROLE_NAME`] bytes. Every
    /// session's policy carries the names it holds, so the catalogue does not
    /// take one of unbounded size.
    BadRoleName(usize),
    /// A name, given alone, that roles of more than one realm hold: which of
    /// them is meant needs the realm said.
    AmbiguousRole(String),
}

/// The longest role name the catalogue takes, in bytes.
pub const MAX_ROLE_NAME: usize = 256;

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::UnknownRole(r) => write!(f, "role {r:?} does not exist"),
            PolicyError::ReservedName(r) => write!(f, "{r:?} is the name of a built-in role"),
            PolicyError::BadRoleName(n) => {
                write!(f, "a role name of {n} bytes: a name is 1 to {MAX_ROLE_NAME} bytes")
            }
            PolicyError::RoleExists(r) => write!(f, "role {r:?} already exists"),
            PolicyError::AmbiguousRole(r) => {
                write!(f, "roles of more than one realm are named {r:?}, and the name alone does not say which")
            }
            PolicyError::DataGrantToBuiltin(r) => write!(
                f,
                "{r:?} is a built-in administrative role and cannot be granted tenant data: \
                 grant it to a role of that tenant instead"
            ),
            PolicyError::OutsideRoleRealm { role, realm } => write!(
                f,
                "role {role:?} belongs to realm {} and cannot be granted anything outside it",
                realm.0
            ),
            PolicyError::Shredded(r) => write!(f, "realm {} was shredded", r.0),
        }
    }
}

impl std::error::Error for PolicyError {}

/// The whole policy at one epoch. Every change advances the epoch, which is
/// how a session learns at its next statement boundary that it must recompile.
#[derive(Debug, Clone, Default)]
pub struct PolicySnapshot {
    epoch: u64,
    /// Declared roles: name → the realm each role of the name belongs to →
    /// the role. A name is held by one role of the whole server, or by roles
    /// of realms, never both ([`PolicySnapshot::declare_role`]).
    roles: BTreeMap<String, BTreeMap<Option<Realm>, RoleDef>>,
    grants: Vec<Grant>,
    /// Each grant's fingerprint ([`fingerprint`]), so that adding one finds
    /// an equal one without comparing it with every other: a boot replays the
    /// catalogue a row at a time, and that comparison made a catalogue of N
    /// grants cost N²/2 of them to load (remediation plan V12).
    fingerprints: BTreeSet<u64>,
    /// `(issuer, subject)` → the roles bound to it, each by its key.
    bindings: BTreeMap<(String, String), BTreeSet<RoleKey>>,
    revoked: BTreeMap<(String, String), u64>,
    /// `(issuer, org)` → realm: which realm an identity provider's
    /// organisation is. The SERVER decides; a token's claim only names the
    /// organisation. An empty issuer is every trusted issuer.
    orgs: BTreeMap<(String, String), Realm>,
    /// Realms whose keys were destroyed. A fact of the policy as much as of
    /// the key ring: every session's next statement in one is refused, and
    /// no grant or binding can name one again.
    shredded: BTreeSet<Realm>,
    /// Namespaces dropped (`DROP NAMESPACE`, remediation plan NEW-3): their
    /// keys are destroyed, and nothing in them is granted again. Shared with
    /// every policy compiled from this one: it only grows, and a tenant's
    /// administrator adds to it with each database dropped, so a copy for
    /// each session would have every tenant pay for one's.
    dropped: Arc<BTreeSet<(Realm, Namespace)>>,
    /// Each graph's column keys and encrypted properties (§6.5).
    columns: BTreeMap<(Realm, Namespace), GraphColumns>,
}

/// An encrypted property, as the catalogue records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedColumn {
    /// `SEARCHABLE` rather than `RANDOMIZED`.
    pub searchable: bool,
    /// The column key's name within its graph.
    pub key: String,
    /// Each statement returning it decrypted is audited.
    pub audit_reads: bool,
    /// Where it is in its life: encrypting, encrypted, or shredded.
    pub state: ColumnPhase,
}

/// Where an encrypted property is in its life (remediation plan H13). Every
/// state but [`ColumnPhase::Decrypting`] withholds the property from a
/// session without `DECRYPT`, whatever a stored value's form: the state, not
/// the bytes, decides who reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnPhase {
    /// `ENCRYPT` has installed it and its backfill has values still to
    /// rewrite: new values are encrypted, older ones may still be plaintext
    /// on disk, and `SEARCH` is refused because the blind index is not yet
    /// whole. A boot resumes the backfill.
    Pending,
    /// Every value is encrypted.
    Active,
    /// Its column key was destroyed (`DROP COLUMN KEY … CASCADE`): its values
    /// open for no one, a write to it is refused by name — it would be stored
    /// in the clear — and it has no blind-index rows.
    Shredded,
    /// `DECRYPT FORCE` has returned it to plaintext and its rewrite has
    /// values still sealed (the library review's #15): it is written in the
    /// clear and read as any property is, a value not yet rewritten opens for
    /// no one, and a boot finishes the rewrite. The row keeps its key's
    /// name, so the rewrite has the generations to open the values with.
    Decrypting,
}

impl ColumnPhase {
    /// The state's name, as `SHOW ENCRYPTED PROPERTIES` prints it.
    pub fn word(self) -> &'static str {
        match self {
            ColumnPhase::Pending => "PENDING",
            ColumnPhase::Active => "ACTIVE",
            ColumnPhase::Shredded => "SHREDDED",
            ColumnPhase::Decrypting => "DECRYPTING",
        }
    }
}

/// A column key's reseal (remediation plan NEW-7): `ROTATE COLUMN KEY …
/// RESEAL` rewriting every value its older generations sealed under its
/// newest, and then destroying them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnReseal {
    /// The generations being retired, oldest first: those it moves values
    /// from, and any a restored key table lost, which hold nothing that opens
    /// and are retired and destroyed with them (L-1531).
    pub from: Vec<u32>,
    /// The generation every value is rewritten under: the key's newest.
    pub to: u32,
    /// How many values the reseal has rewritten, committed with each batch
    /// into the catalogue's row. A batch publishes no policy, so the policy's
    /// copy is the one its reseal began with or a boot read; the catalogue's
    /// row is the one to go on from.
    pub cursor: u64,
    /// Rewriting, or done.
    pub state: ResealPhase,
}

/// Where a column key's reseal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResealPhase {
    /// Values are being rewritten: the key holds `to` and the generations of
    /// `from` a restored key table did not lose, each opens what it sealed,
    /// and an equality is looked up under every one.
    Resealing,
    /// A commit recorded that no value is left under `from`, and took those
    /// generations out of the key: what is left is to destroy them, which a
    /// boot finishes.
    Retired,
}

/// One graph's column encryption: its named column keys, each with its
/// key-ring generations oldest first, and its encrypted properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphColumns {
    /// Column key name → generations.
    pub keys: BTreeMap<String, Vec<u32>>,
    /// Property → how it is encrypted.
    pub props: BTreeMap<String, EncryptedColumn>,
    /// Column key name → its reseal, while one is recorded.
    pub reseals: BTreeMap<String, ColumnReseal>,
}

impl PolicySnapshot {
    /// An empty policy: nothing is granted, so everything is denied.
    pub fn new() -> Self {
        Self::default()
    }

    /// The epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn bump(&mut self) {
        self.epoch += 1;
    }

    /// The realm the role a grant is to belongs to, or why there is none:
    /// a built-in's own; for a resource of realm `r`, realm `r`'s role of the
    /// name, else the server's; for the server or a procedure, the server's.
    /// A name is the server's or realms', never both, so the answer does not
    /// change while the role exists — the role a stored grant belongs to is
    /// the one it was made for.
    fn grant_realm(&self, name: &str, resource: &Resource) -> Result<Option<Realm>, PolicyError> {
        if let Some((realm, _)) = builtin_key(name) {
            return Ok(realm);
        }
        let of = self.roles.get(name).ok_or_else(|| PolicyError::UnknownRole(name.into()))?;
        if let Some(r) = resource.realm().filter(|r| of.contains_key(&Some(*r))) {
            return Ok(Some(r));
        }
        if of.contains_key(&None) {
            return Ok(None);
        }
        // Declared, for other realms only.
        match of.keys().next().copied().flatten() {
            Some(realm) => Err(PolicyError::OutsideRoleRealm {
                role: name.into(),
                realm,
            }),
            None => Err(PolicyError::UnknownRole(name.into())),
        }
    }

    /// The role `g` is to, by its key: the realm its role's name resolves to
    /// for its resource (the private `PolicySnapshot::grant_realm` rule), and
    /// the name.
    pub fn grant_role(&self, g: &Grant) -> Result<RoleKey, PolicyError> {
        self.grant_realm(g.role(), g.resource()).map(|r| (r, g.role().to_string()))
    }

    /// The role a name names when nothing else says which: a built-in, the
    /// server's role of the name, or the one realm's that declared it. For a
    /// configuration's binding, and a catalogue row written before role
    /// names were scoped to realms, when names were unique. Refused as
    /// ambiguous when roles of two realms hold the name.
    pub fn resolve_role(&self, name: &str) -> Result<RoleKey, PolicyError> {
        if let Some(k) = builtin_key(name) {
            return Ok(k);
        }
        let of = self.roles.get(name).ok_or_else(|| PolicyError::UnknownRole(name.into()))?;
        let mut realms = of.keys();
        match (realms.next(), realms.next()) {
            (Some(r), None) => Ok((*r, name.to_string())),
            (Some(_), Some(_)) => Err(PolicyError::AmbiguousRole(name.into())),
            (None, _) => Err(PolicyError::UnknownRole(name.into())),
        }
    }

    /// Whether `key` is a role: a built-in, or declared.
    pub fn has_role(&self, key: &RoleKey) -> bool {
        builtin_key(&key.1).as_ref() == Some(key) || self.role_in(key.0, &key.1).is_some()
    }

    /// Declare a role, optionally confined to one realm (a tenant
    /// administrator's roles are). Realms each have their own names; a name
    /// a role of the whole server holds is taken in every realm, and one a
    /// realm holds cannot be given to a role of the whole server — so a
    /// grant's role follows from its name and its resource alone.
    pub fn declare_role(&mut self, name: &str, realm: Option<Realm>) -> Result<(), PolicyError> {
        if name.is_empty() || name.len() > MAX_ROLE_NAME {
            return Err(PolicyError::BadRoleName(name.len()));
        }
        if BuiltinRole::reserved(name) {
            return Err(PolicyError::ReservedName(name.into()));
        }
        if let Some(of) = self.roles.get(name) {
            let taken = of.contains_key(&realm) || of.contains_key(&None) || (realm.is_none() && !of.is_empty());
            if taken {
                return Err(PolicyError::RoleExists(name.into()));
            }
        }
        self.roles.entry(name.into()).or_default().insert(
            realm,
            RoleDef {
                name: name.into(),
                realm,
            },
        );
        self.bump();
        Ok(())
    }

    /// Add a grant or deny.
    pub fn grant(&mut self, g: Grant) -> Result<(), PolicyError> {
        let realm = self.grant_realm(g.role(), g.resource())?;
        let is_builtin = BuiltinRole::parse(g.role()).is_some();
        if is_builtin && g.resource().realm().is_some() && g.action().is_data() {
            return Err(PolicyError::DataGrantToBuiltin(g.role().into()));
        }
        if let Some(r) = realm {
            if g.resource().realm() != Some(r) {
                return Err(PolicyError::OutsideRoleRealm {
                    role: g.role().into(),
                    realm: r,
                });
            }
        }
        if let Some(r) = g.resource().realm().filter(|r| self.shredded.contains(r)) {
            return Err(PolicyError::Shredded(r));
        }
        let print = fingerprint(&g);
        if self.fingerprints.contains(&print) && self.grants.contains(&g) {
            return Ok(());
        }
        self.fingerprints.insert(print);
        self.grants.push(g);
        self.bump();
        Ok(())
    }

    /// Take the fingerprints again after grants were removed.
    fn refingerprint(&mut self) {
        self.fingerprints = self.grants.iter().map(fingerprint).collect();
    }

    /// Drop the declared role `name` resolves to ([`PolicySnapshot::resolve_role`]),
    /// with every grant to it and every binding of it. A built-in cannot be
    /// dropped.
    pub fn drop_role(&mut self, name: &str) -> Result<(), PolicyError> {
        if BuiltinRole::parse(name).is_some() {
            return Err(PolicyError::ReservedName(name.into()));
        }
        let (realm, _) = self.resolve_role(name)?;
        self.drop_role_in(realm, name)
    }

    /// Drop realm `realm`'s role `name` — the server's, for `None` — with
    /// every grant to it and every binding of it, and nothing of another
    /// realm's role of the name.
    pub fn drop_role_in(&mut self, realm: Option<Realm>, name: &str) -> Result<(), PolicyError> {
        if BuiltinRole::parse(name).is_some() {
            return Err(PolicyError::ReservedName(name.into()));
        }
        if self.role_in(realm, name).is_none() {
            return Err(PolicyError::UnknownRole(name.into()));
        }
        // Which grants are the role's is asked while it is declared: once it
        // is gone, its name no longer leads anywhere.
        let keep: Vec<bool> = self
            .grants
            .iter()
            .map(|g| g.role() != name || self.grant_realm(name, g.resource()).ok() != Some(realm))
            .collect();
        let mut keep = keep.into_iter();
        self.grants.retain(|_| keep.next().unwrap_or(true));
        self.refingerprint();
        if let Some(of) = self.roles.get_mut(name) {
            of.remove(&realm);
            if of.is_empty() {
                self.roles.remove(name);
            }
        }
        let key = (realm, name.to_string());
        for set in self.bindings.values_mut() {
            set.remove(&key);
        }
        self.bindings.retain(|_, set| !set.is_empty());
        self.bump();
        Ok(())
    }

    /// A declared role named `name`: the server's, else the one of the
    /// lowest realm that declared it.
    pub fn role(&self, name: &str) -> Option<&RoleDef> {
        self.roles.get(name).and_then(|of| of.values().next())
    }

    /// Realm `realm`'s declared role `name` — the server's, for `None`.
    pub fn role_in(&self, realm: Option<Realm>, name: &str) -> Option<&RoleDef> {
        self.roles.get(name).and_then(|of| of.get(&realm))
    }

    /// Every declared role named `name`, the server's first, then by realm.
    pub fn roles_named(&self, name: &str) -> impl Iterator<Item = &RoleDef> {
        self.roles.get(name).into_iter().flat_map(BTreeMap::values)
    }

    /// Every declared role, by name, then by realm.
    pub fn roles(&self) -> impl Iterator<Item = &RoleDef> {
        self.roles.values().flat_map(BTreeMap::values)
    }

    /// The realm the role `name` resolves to is confined to
    /// ([`PolicySnapshot::resolve_role`]): `Ok(None)` for an unconfined role,
    /// `Err` for a name that is neither declared nor built in, or that roles
    /// of two realms hold.
    pub fn realm_of_role(&self, name: &str) -> Result<Option<Realm>, PolicyError> {
        self.resolve_role(name).map(|(r, _)| r)
    }

    /// Remove every grant to `role` of `action` on exactly `resource` —
    /// allows, denies or both (`effect: None`) — whatever its condition,
    /// expiry or provenance. Returns what was removed.
    pub fn revoke_matching(
        &mut self,
        role: &str,
        effect: Option<Effect>,
        action: Action,
        resource: &Resource,
    ) -> Vec<Grant> {
        let hit = |g: &Grant| {
            g.role() == role
                && g.action() == action
                && g.resource() == resource
                && effect.is_none_or(|e| g.effect() == e)
        };
        let removed: Vec<Grant> = self.grants.iter().filter(|g| hit(g)).cloned().collect();
        if !removed.is_empty() {
            self.grants.retain(|g| !hit(g));
            self.refingerprint();
            self.bump();
        }
        removed
    }

    /// Remove every grant equal to `g`. Returns how many were removed.
    pub fn revoke(&mut self, g: &Grant) -> usize {
        let before = self.grants.len();
        self.grants.retain(|x| x != g);
        let n = before - self.grants.len();
        if n > 0 {
            self.refingerprint();
            self.bump();
        }
        n
    }

    /// Bind a subject to the role `role` resolves to
    /// ([`PolicySnapshot::resolve_role`]).
    pub fn bind(&mut self, issuer: &str, subject: &str, role: &str) -> Result<(), PolicyError> {
        let (realm, _) = self.resolve_role(role)?;
        self.bind_in(issuer, subject, realm, role)
    }

    /// Bind a subject to realm `realm`'s role `role` — the server's, for
    /// `None`.
    pub fn bind_in(&mut self, issuer: &str, subject: &str, realm: Option<Realm>, role: &str) -> Result<(), PolicyError> {
        // The follower role is conferred by an account or a token alone: a
        // binding could make any subject the follower and let it mark the
        // platform's writes applied unapplied.
        if matches!(BuiltinRole::parse(role), Some(BuiltinRole::Follower(_))) {
            counted!("authz.a binding of the follower role was refused");
            return Err(PolicyError::ReservedName(role.into()));
        }
        let key = (realm, role.to_string());
        if !self.has_role(&key) {
            return Err(PolicyError::UnknownRole(role.into()));
        }
        if let Some(r) = realm.filter(|r| self.shredded.contains(r)) {
            return Err(PolicyError::Shredded(r));
        }
        self.bindings
            .entry((issuer.into(), subject.into()))
            .or_default()
            .insert(key);
        self.bump();
        Ok(())
    }

    /// Remove the binding of the role `role` resolves to. Returns whether
    /// there was one.
    pub fn unbind(&mut self, issuer: &str, subject: &str, role: &str) -> bool {
        match self.resolve_role(role) {
            Ok((realm, _)) => self.unbind_in(issuer, subject, realm, role),
            Err(_) => false,
        }
    }

    /// Remove the binding of realm `realm`'s role `role`. Returns whether
    /// there was one.
    pub fn unbind_in(&mut self, issuer: &str, subject: &str, realm: Option<Realm>, role: &str) -> bool {
        let who = (issuer.to_string(), subject.to_string());
        let key = (realm, role.to_string());
        let removed = self.bindings.get_mut(&who).is_some_and(|set| set.remove(&key));
        if removed {
            if self.bindings.get(&who).is_some_and(BTreeSet::is_empty) {
                self.bindings.remove(&who);
            }
            self.bump();
        }
        removed
    }

    /// Whether `(issuer, subject)` is bound to a role named `role`, of any
    /// realm.
    pub fn is_bound(&self, issuer: &str, subject: &str, role: &str) -> bool {
        self.bindings
            .get(&(issuer.to_string(), subject.to_string()))
            .is_some_and(|set| set.iter().any(|(_, n)| n == role))
    }

    /// Whether `(issuer, subject)` is bound to exactly the role `key`.
    pub fn is_bound_in(&self, issuer: &str, subject: &str, key: &RoleKey) -> bool {
        self.bindings
            .get(&(issuer.to_string(), subject.to_string()))
            .is_some_and(|set| set.contains(key))
    }

    /// Every binding: `(issuer, subject)` and its roles' keys.
    pub fn bindings(&self) -> impl Iterator<Item = (&(String, String), &BTreeSet<RoleKey>)> {
        self.bindings.iter()
    }

    /// `BIND ORG`: members of `org`, as `issuer` vouches for them, belong to
    /// `realm`. Rebinding an organisation moves it.
    pub fn bind_org(&mut self, issuer: &str, org: &str, realm: Realm) -> Result<(), PolicyError> {
        if self.shredded.contains(&realm) {
            return Err(PolicyError::Shredded(realm));
        }
        self.orgs.insert((issuer.into(), org.into()), realm);
        self.bump();
        Ok(())
    }

    /// `UNBIND ORG`. Returns whether it was bound.
    pub fn unbind_org(&mut self, issuer: &str, org: &str) -> bool {
        let removed = self.orgs.remove(&(issuer.to_string(), org.to_string())).is_some();
        if removed {
            self.bump();
        }
        removed
    }

    /// The realm `org` is bound to for tokens from `issuer`: the binding for
    /// that issuer, else one made for every issuer.
    pub fn org_realm(&self, issuer: &str, org: &str) -> Option<Realm> {
        self.orgs
            .get(&(issuer.to_string(), org.to_string()))
            .or_else(|| self.orgs.get(&(String::new(), org.to_string())))
            .copied()
    }

    /// Every organisation binding.
    pub fn orgs(&self) -> impl Iterator<Item = (&(String, String), &Realm)> {
        self.orgs.iter()
    }

    /// Record that `realm`'s keys were destroyed. Every grant on it and every
    /// binding of a role confined to it stays in the catalogue — the record of
    /// who could reach it — but none of them grants anything again.
    pub fn shred(&mut self, realm: Realm) {
        if self.shredded.insert(realm) {
            self.bump();
        }
    }

    /// Record a graph's column key and its generations (a create or a
    /// rotation).
    pub fn set_column_key(&mut self, realm: Realm, ns: Namespace, name: &str, generations: Vec<u32>) {
        self.columns
            .entry((realm, ns))
            .or_default()
            .keys
            .insert(name.to_string(), generations);
        self.bump();
    }

    /// Forget a graph's column key — it was destroyed — and its reseal, and
    /// mark every property encrypted under it [`ColumnPhase::Shredded`]:
    /// their values are unreadable from here on, and the catalogue keeps
    /// saying the property is encrypted, so a later write to it is refused
    /// rather than stored in the clear. A property being decrypted is
    /// written in the clear already, and stays so: what of it is still
    /// sealed opens for no one now.
    pub fn drop_column_key(&mut self, realm: Realm, ns: Namespace, name: &str) {
        if let Some(g) = self.columns.get_mut(&(realm, ns)) {
            g.keys.remove(name);
            g.reseals.remove(name);
            for c in g
                .props
                .values_mut()
                .filter(|c| c.key == name && c.state != ColumnPhase::Decrypting)
            {
                c.state = ColumnPhase::Shredded;
            }
        }
        self.bump();
    }

    /// Record the reseal of a graph's column key `name`, or with `None`
    /// forget it — finished.
    pub fn set_column_reseal(&mut self, realm: Realm, ns: Namespace, name: &str, reseal: Option<ColumnReseal>) {
        let g = self.columns.entry((realm, ns)).or_default();
        match reseal {
            Some(r) => {
                g.reseals.insert(name.to_string(), r);
            }
            None => {
                g.reseals.remove(name);
            }
        }
        self.bump();
    }

    /// Record a property of a graph as encrypted.
    pub fn encrypt_property(
        &mut self,
        realm: Realm,
        ns: Namespace,
        property: &str,
        column: EncryptedColumn,
    ) -> Result<(), PolicyError> {
        self.columns
            .entry((realm, ns))
            .or_default()
            .props
            .insert(property.to_string(), column);
        self.bump();
        Ok(())
    }

    /// A property returned to plaintext.
    pub fn decrypt_property(&mut self, realm: Realm, ns: Namespace, property: &str) {
        if let Some(g) = self.columns.get_mut(&(realm, ns)) {
            g.props.remove(property);
        }
        self.bump();
    }

    /// Forget a graph's column encryption whole — its column keys, its
    /// encrypted properties and its reseals: its namespace was dropped, or
    /// its realm, and every key they name is destroyed. The graph is never
    /// served again, so no write to it is left to refuse.
    pub fn forget_columns(&mut self, realm: Realm, ns: Namespace) {
        if self.columns.remove(&(realm, ns)).is_some() {
            self.bump();
        }
    }

    /// A graph's column encryption, if it has any.
    pub fn columns_of(&self, realm: Realm, ns: Namespace) -> Option<&GraphColumns> {
        self.columns.get(&(realm, ns))
    }

    /// Every graph with column keys or encrypted properties.
    pub fn column_graphs(&self) -> impl Iterator<Item = (&(Realm, Namespace), &GraphColumns)> {
        self.columns.iter()
    }

    /// [`PolicySnapshot::column_graphs`] of `realm` alone, read by range: a
    /// pass over one realm's graphs walks no other realm's, at thousands of
    /// tenants.
    pub fn column_graphs_of(&self, realm: Realm) -> impl Iterator<Item = (&(Realm, Namespace), &GraphColumns)> {
        self.columns.range((realm, Namespace(0))..=(realm, Namespace(u32::MAX)))
    }

    /// Whether `realm` was shredded.
    pub fn is_shredded(&self, realm: Realm) -> bool {
        self.shredded.contains(&realm)
    }

    /// Every shredded realm.
    pub fn shredded(&self) -> &BTreeSet<Realm> {
        &self.shredded
    }

    /// Record that namespace `ns` of `realm` was dropped — its keys destroyed
    /// (remediation plan NEW-3). Every grant on it stays in the catalogue, the
    /// record of who could reach it, but none of them grants anything in it
    /// again, and the realm's other namespaces are untouched.
    pub fn drop_namespace(&mut self, realm: Realm, ns: Namespace) {
        if !self.dropped.contains(&(realm, ns)) {
            Arc::make_mut(&mut self.dropped).insert((realm, ns));
            self.bump();
        }
    }

    /// Whether namespace `ns` of `realm` was dropped.
    pub fn is_dropped(&self, realm: Realm, ns: Namespace) -> bool {
        self.dropped.contains(&(realm, ns))
    }

    /// Every dropped namespace.
    pub fn dropped_namespaces(&self) -> &BTreeSet<(Realm, Namespace)> {
        &self.dropped
    }

    /// `REVOKE SESSIONS FOR USER …`: every session of the subject that
    /// authenticated at or before `at_ms` is refused at its next statement,
    /// whatever its token says.
    pub fn revoke_sessions(&mut self, issuer: &str, subject: &str, at_ms: u64) {
        let e = self
            .revoked
            .entry((issuer.into(), subject.into()))
            .or_insert(0);
        *e = (*e).max(at_ms);
        self.bump();
    }

    /// Every grant, for `SHOW PRIVILEGES`.
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    /// Every session revocation: `(issuer, subject)` and the moment at or
    /// before which its sessions authenticated are refused.
    pub fn revocations(&self) -> impl Iterator<Item = (&(String, String), &u64)> {
        self.revoked.iter()
    }

    /// The access review: every grant of `action` that covers `resource`,
    /// allows and denies both, with the subjects bound to each grant's role.
    /// This is the evidence an auditor asks for — "who can read this".
    pub fn who_may(&self, action: Action, resource: &Resource) -> Vec<(&Grant, Vec<(String, String)>)> {
        self.grants
            .iter()
            .filter(|g| g.action() == action && g.resource().covers(resource))
            .map(|g| {
                let role = self.grant_role(g).ok();
                let subjects = self
                    .bindings
                    .iter()
                    .filter(|(_, roles)| role.as_ref().is_some_and(|k| roles.contains(k)))
                    .map(|(k, _)| k.clone())
                    .collect();
                (g, subjects)
            })
            .collect()
    }
}

/// Why a question was answered no.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// Nothing grants it — absence is a denial.
    NoGrant,
    /// A deny grant to this role forbids it.
    ExplicitDeny {
        /// The role the deny was granted to.
        role: String,
    },
    /// The resource is in a realm the principal does not belong to.
    OutsideRealms,
    /// The resource is in a shredded realm.
    Shredded,
    /// The resource is in a dropped namespace (remediation plan NEW-3).
    NamespaceDropped,
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Permitted.
    Allow,
    /// Forbidden, and why — for the audit record, never the client.
    Deny(Denial),
}

impl Decision {
    /// Whether it is an allow.
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

/// Which properties of a namespace a session may not read. `All` is the
/// common case and the fast one: nothing is denied, so a projection consults
/// nothing per row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropFilter {
    /// Every property may be read.
    All,
    /// These may not.
    Deny(BTreeSet<String>),
}

/// What of one graph a session may see below the statement (security
/// milestone §4.5): the engine holds every statement to it. `Default` — the
/// whole graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadScope {
    /// `Some` — only nodes with at least one of these labels; `None` — any.
    pub labels_only: Option<BTreeSet<String>>,
    /// Never a node with any of these.
    pub labels_hidden: BTreeSet<String>,
    /// `Some` — only relationships of these types; `None` — any.
    pub types_only: Option<BTreeSet<String>>,
    /// Never a relationship of any of these.
    pub types_hidden: BTreeSet<String>,
    /// Properties it may not read.
    pub props_denied: BTreeSet<String>,
}

impl ReadScope {
    /// Whether it restricts nothing.
    pub fn is_whole(&self) -> bool {
        self.labels_only.is_none()
            && self.labels_hidden.is_empty()
            && self.types_only.is_none()
            && self.types_hidden.is_empty()
            && self.props_denied.is_empty()
    }
}

/// What of one graph a session may write below the statement (remediation
/// plan H3): the engine's write choke point holds every mutation primitive to
/// it — create, set, remove, label and delete. `Default` — the whole graph,
/// deletes included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteScope {
    /// `Some` — only nodes with at least one of these labels; `None` — any.
    pub labels_only: Option<BTreeSet<String>>,
    /// Never a node with any of these, nor a delete of one.
    pub labels_denied: BTreeSet<String>,
    /// `Some` — only relationships of these types; `None` — any.
    pub types_only: Option<BTreeSet<String>>,
    /// Never a relationship of any of these, nor a delete of one.
    pub types_denied: BTreeSet<String>,
    /// Properties it may not set, remove or create.
    pub props_denied: BTreeSet<String>,
    /// Whether it may delete at all — DELETE on the graph, which is granted
    /// on nothing smaller. What it deletes is then held by the labels and
    /// types denied it, not by the ones it is granted.
    pub may_delete: bool,
}

impl Default for WriteScope {
    fn default() -> Self {
        WriteScope {
            labels_only: None,
            labels_denied: BTreeSet::new(),
            types_only: None,
            types_denied: BTreeSet::new(),
            props_denied: BTreeSet::new(),
            may_delete: true,
        }
    }
}

impl WriteScope {
    /// Whether it restricts nothing.
    pub fn is_whole(&self) -> bool {
        *self == WriteScope::default()
    }

    /// Whether it lets any node or relationship be written: a writing
    /// statement is admitted on a whole-graph WRITE or on any write grant
    /// below the graph, and the scope then holds it.
    pub fn writes_anything(&self) -> bool {
        self.labels_only.as_ref().is_none_or(|l| !l.is_empty())
            || self.types_only.as_ref().is_none_or(|t| !t.is_empty())
    }
}

/// Which labels of a namespace a session may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelAccess {
    /// Every label except these.
    AllExcept(BTreeSet<String>),
    /// Only these.
    Only(BTreeSet<String>),
    /// None.
    Nothing,
}

/// Whether a compiled policy is still the one to use, asked at a statement
/// boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    /// Use it.
    Current,
    /// The catalogue moved, or a time-boxed grant expired: compile again.
    Recompile,
    /// The principal's credential expired.
    Expired,
    /// The subject's sessions were revoked.
    Revoked,
}

/// What a session's standing rests on apart from its grants: who it is, when
/// it authenticated, and when its credential expires
/// ([`SessionPolicy::standing`]). A grant that moves waits for the session's
/// next statement boundary, where the policy is compiled again; an expired
/// credential or a revocation ends the session, and is checked for a
/// statement that is still running too (remediation plan H11).
///
/// The session's policy holds it in an [`Arc`], once, and what registers a
/// statement or holds a result shares that one: a statement's start copies
/// no string. Its issuer and subject are kept as the key the catalogue's
/// revocations are held by ([`Standing::key`]), so asking whether it has
/// ended copies none either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// `(issuer, subject)`.
    who: (String, String),
    /// What a revocation of its subject is measured against
    /// ([`revocable_from_ms`]).
    authenticated_at_ms: u64,
    token_expires_ms: Option<u64>,
}

impl Standing {
    /// `None` while the session stands at `now_ms` under `snapshot`;
    /// otherwise [`Validity::Expired`] or [`Validity::Revoked`] — the same
    /// verdict [`SessionPolicy::revalidate`] reaches at a statement boundary.
    #[must_use]
    pub fn ended(&self, snapshot: &PolicySnapshot, now_ms: u64) -> Option<Validity> {
        ended(&self.who, self.authenticated_at_ms, self.token_expires_ms, snapshot, now_ms)
    }

    /// The identity's issuer and subject.
    #[must_use]
    pub fn who(&self) -> (&str, &str) {
        (&self.who.0, &self.who.1)
    }

    /// The identity's `(issuer, subject)`, as a map keyed by principal is
    /// keyed: looked up by it, nothing is copied.
    #[must_use]
    pub fn key(&self) -> &(String, String) {
        &self.who
    }

    /// When the session's credential expires, in milliseconds on the clock
    /// it was authenticated by: from then on it has ended
    /// ([`Standing::ended`]). `None` for one that does not expire.
    #[must_use]
    pub fn expires_at_ms(&self) -> Option<u64> {
        self.token_expires_ms
    }
}

/// Whether a session authenticated as `who` — `(issuer, subject)` — at
/// `authenticated_at_ms`, on a credential expiring at `token_expires_ms`, has
/// ended by `now_ms`: its credential expired, or its subject's sessions were
/// revoked at or after it authenticated.
fn ended(
    who: &(String, String),
    authenticated_at_ms: u64,
    token_expires_ms: Option<u64>,
    snapshot: &PolicySnapshot,
    now_ms: u64,
) -> Option<Validity> {
    if token_expires_ms.is_some_and(|e| now_ms >= e) {
        return Some(Validity::Expired);
    }
    if snapshot.revoked.get(who).is_some_and(|at| *at >= authenticated_at_ms) {
        return Some(Validity::Revoked);
    }
    None
}

/// The moment a revocation of `p`'s subject is measured against: when its
/// credential was issued, or, for one that named no time it was issued — a
/// token without `iat` — the earliest there is, so that every revocation of
/// its subject refuses it, at LOGON, at each statement boundary and while a
/// statement runs (remediation plan L2).
fn revocable_from_ms(p: &Principal) -> u64 {
    if p.issued_at_unknown() { 0 } else { p.authenticated_at_ms() }
}

/// Why a policy could not be compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompileError {
    /// The credential has expired.
    Expired,
    /// The subject's sessions were revoked after it authenticated.
    Revoked,
    /// The principal carries attributes past their bounds
    /// ([`Principal::attrs_over_bounds`]): a condition decided on the part of
    /// them that fits could be True or False where the whole is Unknown, so
    /// no policy is compiled for it at all (decision D16).
    AttributesOverBounds,
}

/// One session's policy, compiled once at LOGON.
#[derive(Debug, Clone)]
pub struct SessionPolicy {
    epoch: u64,
    /// Who it is, when it authenticated and when its credential expires:
    /// shared with every statement it registers and every result it holds.
    standing: Arc<Standing>,
    grants_expire_ms: Option<u64>,
    realms: BTreeSet<Realm>,
    roles: BTreeSet<String>,
    rights: BTreeSet<AdminRight>,
    strong: bool,
    /// Each action's allowed scopes, so a question looks up the few scopes
    /// that cover its resource ([`enclosing`]) rather than reading every
    /// allow: a LOGON's checks asked one question per label granted, and
    /// grew with the square of the grants (remediation plan V12).
    allows: BTreeMap<Action, BTreeSet<Resource>>,
    denies: Vec<(Action, Resource, String)>,
    /// Each action's denied scopes, each with its first deny in `denies`.
    denied: BTreeMap<Action, BTreeMap<Resource, usize>>,
    shredded: BTreeSet<Realm>,
    /// Namespaces dropped (`DROP NAMESPACE`, remediation plan NEW-3): their
    /// keys are destroyed, and nothing in them is granted again. The
    /// snapshot's own.
    dropped: Arc<BTreeSet<(Realm, Namespace)>>,
}

impl SessionPolicy {
    /// Compile `snapshot` for `p` at `now_ms`.
    ///
    /// The roles in force are the principal's own that the catalogue knows,
    /// plus its bindings. A realm-confined role — `tenant_admin:7`, or a role a
    /// tenant administrator declared — counts only if the principal belongs
    /// to that realm, so a token cannot carry a role across tenants, and a
    /// name names the role of it in the principal's own realm. A principal
    /// holding a role that administers the server takes no tenant data from
    /// any of them.
    ///
    /// The realms a single sign-on principal belongs to are its
    /// organisation's binding in `snapshot` ([`PolicySnapshot::org_realm`]),
    /// read here rather than taken from what its authenticator found at
    /// LOGON. A session recompiles whenever the catalogue moves, so an
    /// organisation unbound or rebound elsewhere takes its open sessions out
    /// of the realm they logged on to at their next statement (remediation
    /// plan M5), as a revoked grant does. Every other principal's realms are
    /// its account's or its certificate binding's, as it authenticated.
    pub fn compile(
        p: &Principal,
        snapshot: &PolicySnapshot,
        now_ms: u64,
    ) -> Result<SessionPolicy, CompileError> {
        if p.expired(now_ms) {
            return Err(CompileError::Expired);
        }
        if p.attrs_over_bounds() {
            sometimes!("authz.a principal with an attribute past its bound compiled no policy", true);
            return Err(CompileError::AttributesOverBounds);
        }
        if let Some(at) = snapshot
            .revoked
            .get(&(p.issuer().to_string(), p.subject().to_string()))
        {
            if *at >= revocable_from_ms(p) {
                return Err(CompileError::Revoked);
            }
        }
        let realms: BTreeSet<Realm> = match p.org() {
            Some(org) => {
                let now_bound: BTreeSet<Realm> = snapshot.org_realm(p.issuer(), org).into_iter().collect();
                sometimes!("authz.an organisation's binding moved under a principal of it", now_bound != *p.realms());
                now_bound
            }
            None => p.realms().clone(),
        };
        // The roles in force: name → the realm of each role of the name the
        // principal holds (`None` — the server's). A name its authenticator
        // vouched for — an account's, a certificate's, a token's role key —
        // is the server's role of it or the role of it of a realm the
        // principal belongs to: one only another realm declared is not
        // honoured, so no tenant reaches another by naming its role after
        // the other's (remediation plan M15). A binding names its role's
        // realm itself, and holds only for a principal of that realm.
        let mut held: BTreeMap<String, BTreeSet<Option<Realm>>> = BTreeMap::new();
        let not_honoured = || sometimes!("authz.a role confined to another realm was not honoured", true);
        for name in p.roles() {
            if let Some((realm, _)) = builtin_key(name) {
                if realm.is_none_or(|r| realms.contains(&r)) {
                    held.entry(name.clone()).or_default().insert(realm);
                } else {
                    not_honoured();
                }
                continue;
            }
            let Some(of) = snapshot.roles.get(name) else {
                counted!("authz.unknown role names ignored");
                continue;
            };
            let mut honoured = false;
            for realm in of.keys().filter(|r| r.is_none_or(|r| realms.contains(&r))) {
                held.entry(name.clone()).or_default().insert(*realm);
                honoured = true;
            }
            if !honoured {
                not_honoured();
            }
        }
        let bound = snapshot
            .bindings
            .get(&(p.issuer().to_string(), p.subject().to_string()));
        for key in bound.into_iter().flatten() {
            if !snapshot.has_role(key) {
                counted!("authz.unknown role names ignored");
            } else if matches!(BuiltinRole::parse(&key.1), Some(BuiltinRole::Follower(_))) {
                // Never written (`bind_in` refuses it); never honoured either.
                counted!("authz.a binding of the follower role was not honoured");
            } else if key.0.is_none_or(|r| realms.contains(&r)) {
                held.entry(key.1.clone()).or_default().insert(key.0);
            } else {
                not_honoured();
            }
        }
        let roles: BTreeSet<String> = held.keys().cloned().collect();
        let rights = roles
            .iter()
            .filter_map(|r| BuiltinRole::parse(r))
            .flat_map(BuiltinRole::rights)
            .collect();
        // Separation of duties (remediation plan M13): a principal holding a
        // role that administers the server takes no tenant data in the same
        // session, whatever confers the role that grants it — a token's role
        // key, an account, a certificate or a binding. Otherwise a security
        // administrator could bind its own organisation to a realm and read
        // it through its own token. Denies still apply, and so do the
        // server's own grants, and a read of a shared corpus, whose data is
        // no tenant's — no organisation is ever bound to its realm.
        let administers_server = roles.iter().any(|r| {
            matches!(
                BuiltinRole::parse(r),
                Some(BuiltinRole::ServerAdmin | BuiltinRole::SecurityAdmin | BuiltinRole::KeyAdmin | BuiltinRole::Auditor)
            )
        });
        let (mut allows, mut denies) = (BTreeMap::<Action, BTreeSet<Resource>>::new(), Vec::new());
        let mut grants_expire_ms: Option<u64> = None;
        for g in &snapshot.grants {
            let holds = held.get(g.role()).is_some_and(|realms| {
                snapshot
                    .grant_realm(g.role(), g.resource())
                    .is_ok_and(|realm| realms.contains(&realm))
            });
            if !holds {
                continue;
            }
            let tenant_data = g.resource().realm().is_some_and(|r| !shared_read(g.action(), r));
            if administers_server && g.effect() == Effect::Allow && tenant_data {
                sometimes!("authz.a server administrator's session took no tenant data from a role it holds", true);
                continue;
            }
            if g.valid_until_ms().is_some_and(|u| now_ms >= u) {
                sometimes!("authz.a grant past its expiry was skipped", true);
                continue;
            }
            // A condition is decided on the principal's whole attributes: one
            // past its bounds compiled nothing above (decision D16). An allow
            // needs every term True; a deny applies on True or Unknown, so a
            // missing attribute is never a way out from under one.
            let applies = g.applies_to(p, now_ms);
            if !g.condition().is_empty() {
                match g.effect() {
                    Effect::Allow => {
                        sometimes!("authz.a conditioned allow admitted a principal it matched", applies);
                    }
                    Effect::Deny => {
                        let undecided = g.condition().iter().any(|t| t.eval(p) == Truth::Unknown);
                        sometimes!("authz.a conditioned deny applied to a principal it could not decide", undecided);
                    }
                }
            }
            if !applies {
                continue;
            }
            if let Some(u) = g.valid_until_ms() {
                grants_expire_ms = Some(grants_expire_ms.map_or(u, |e| e.min(u)));
            }
            match g.effect() {
                Effect::Allow => {
                    allows.entry(g.action()).or_default().insert(g.resource().clone());
                }
                Effect::Deny => denies.push((g.action(), g.resource().clone(), g.role().to_string())),
            }
        }
        let mut denied: BTreeMap<Action, BTreeMap<Resource, usize>> = BTreeMap::new();
        for (i, (a, scope, _)) in denies.iter().enumerate() {
            denied.entry(*a).or_default().entry(scope.clone()).or_insert(i);
        }
        counted!("authz.policies compiled");
        Ok(SessionPolicy {
            epoch: snapshot.epoch,
            standing: Arc::new(Standing {
                who: (p.issuer().into(), p.subject().into()),
                authenticated_at_ms: revocable_from_ms(p),
                token_expires_ms: p.expires_at_ms(),
            }),
            grants_expire_ms,
            realms,
            roles,
            rights,
            strong: p.is_strong(),
            allows,
            denies,
            denied,
            shredded: snapshot.shredded.clone(),
            dropped: Arc::clone(&snapshot.dropped),
        })
    }

    /// Whether this policy is still the one to use — the statement-boundary
    /// check. Cheap: an epoch comparison, two clock comparisons and one map
    /// probe, by a key it holds; no grant is re-read and nothing is copied.
    pub fn revalidate(&self, snapshot: &PolicySnapshot, now_ms: u64) -> Validity {
        if let Some(ended) = self.standing.ended(snapshot, now_ms) {
            return ended;
        }
        if snapshot.epoch != self.epoch || self.grants_expire_ms.is_some_and(|e| now_ms >= e) {
            return Validity::Recompile;
        }
        Validity::Current
    }

    /// What this session's standing rests on apart from its grants, for a
    /// statement that runs on after its boundary passed it (remediation plan
    /// H11): the server's watchdog stops one whose credential expires, or
    /// whose subject's sessions are revoked, while it runs. The policy's
    /// own, compiled once: a statement or a result that needs it shares this
    /// one, never a copy.
    #[must_use]
    pub fn standing(&self) -> &Arc<Standing> {
        &self.standing
    }

    /// Answer "may this session do `action` to `resource`".
    ///
    /// A deny covering the resource wins over every allow. With no deny, an
    /// allow covering it permits; with neither, the answer is no. `Read`
    /// permits `Traverse`, and `Decrypt` permits `Search`. `Write` permits
    /// `Delete`, as it did before a delete was an action of its own, and a
    /// deny of `Write` forbids it too; a deny of `Delete` forbids it however
    /// it is permitted. Tenant data outside the principal's realms is refused
    /// before any grant is consulted — a second layer that does not trust the
    /// first.
    pub fn decide(&self, action: Action, resource: &Resource) -> Decision {
        if let Some(r) = resource.realm() {
            // A system corpus is shared: whether a tenant may READ it is a
            // grant's question, not one of membership (§7). Writing it, and
            // anything but a read, still needs the realm.
            let shared_read = shared_read(action, r);
            if !self.realms.contains(&r) && !shared_read {
                return Decision::Deny(Denial::OutsideRealms);
            }
            if shared_read && !self.realms.contains(&r) {
                sometimes!("authz.a shared corpus was decided by its grants, outside the principal's realms", true);
            }
            if self.shredded.contains(&r) {
                sometimes!("authz.a request in a shredded realm was refused", true);
                return Decision::Deny(Denial::Shredded);
            }
            if resource.ns().is_some_and(|n| self.dropped.contains(&(r, n))) {
                counted!("authz.requests in a dropped namespace refused");
                return Decision::Deny(Denial::NamespaceDropped);
            }
        }
        let implied: &[Action] = match action {
            Action::Traverse => &[Action::Read, Action::Traverse],
            Action::Search => &[Action::Decrypt, Action::Search],
            Action::Delete => &[Action::Write, Action::Delete],
            _ => std::slice::from_ref(&action),
        };
        let forbids: &[Action] = match action {
            Action::Delete => &[Action::Delete, Action::Write],
            _ => std::slice::from_ref(&action),
        };
        // The scopes that cover the resource: itself, and what encloses it.
        let enclosing = enclosing(resource);
        let scopes = || std::iter::once(resource).chain(enclosing.iter().flatten());
        let allowed = || {
            implied
                .iter()
                .filter_map(|a| self.allows.get(a))
                .any(|held| scopes().any(|s| held.contains(s)))
        };
        // The first deny in grant order that forbids it, as reading them in
        // turn would find.
        let first_deny = forbids
            .iter()
            .filter_map(|a| self.denied.get(a))
            .flat_map(|at| scopes().filter_map(|s| at.get(s)))
            .min();
        if let Some(&i) = first_deny {
            if allowed() {
                sometimes!("authz.explicit deny overrode an allow", true);
            }
            return Decision::Deny(Denial::ExplicitDeny {
                role: self.denies[i].2.clone(),
            });
        }
        if allowed() {
            Decision::Allow
        } else {
            Decision::Deny(Denial::NoGrant)
        }
    }

    /// [`SessionPolicy::decide`], as a boolean.
    pub fn may(&self, action: Action, resource: &Resource) -> bool {
        self.decide(action, resource).is_allow()
    }

    /// The role whose deny of exactly `action` covers `resource`, if one
    /// does — for a pair a deny enforces and an allow would grant nothing to
    /// (`EXECUTE` on a procedure: a call is decided by what its mode needs,
    /// and a `DENY EXECUTE` forbids it on top).
    pub fn denied_by(&self, action: Action, resource: &Resource) -> Option<&str> {
        self.denies
            .iter()
            .find(|(a, scope, _)| *a == action && scope.covers(resource))
            .map(|(_, _, role)| role.as_str())
    }

    /// Whether the session may read ANYTHING in `(realm, ns)` — the first
    /// check on a federated read, so a denial is auditable with a role before
    /// the lower layer refuses it too.
    pub fn may_read_ns(&self, realm: Realm, ns: Namespace) -> bool {
        !matches!(self.labels(realm, ns), LabelAccess::Nothing)
    }

    /// The properties of `(realm, ns)` this session may not read. Resolved
    /// once per namespace (and hoisted per chunk by the engine), never per row.
    pub fn prop_filter(&self, realm: Realm, ns: Namespace) -> PropFilter {
        let denied: BTreeSet<String> = self
            .denies
            .iter()
            .filter_map(|(a, s, _)| match s {
                Resource::Property {
                    realm: r,
                    ns: n,
                    property,
                } if *a == Action::Read && *r == realm && *n == ns => Some(property.clone()),
                _ => None,
            })
            .collect();
        if denied.is_empty() {
            PropFilter::All
        } else {
            PropFilter::Deny(denied)
        }
    }

    /// What of `(realm, ns)` this session may see below the statement. A
    /// session granted the whole graph sees every label and type but the ones
    /// denied it; one granted only labels or types sees only those, less the
    /// denied. Denied properties are hidden either way. Resolved once per
    /// statement, never per row.
    pub fn scope(&self, realm: Realm, ns: Namespace) -> ReadScope {
        let whole = self.may(Action::Read, &Resource::Namespace(realm, ns));
        let named = |label: bool, list: &mut dyn Iterator<Item = (&Action, &Resource)>| -> BTreeSet<String> {
            list.filter(|(a, _)| **a == Action::Read)
                .filter_map(|(_, r)| match r {
                    Resource::Label { realm: rr, ns: n, label: l } if label && *rr == realm && *n == ns => Some(l.clone()),
                    Resource::RelType { realm: rr, ns: n, rel_type: t } if !label && *rr == realm && *n == ns => {
                        Some(t.clone())
                    }
                    _ => None,
                })
                .collect()
        };
        let hidden = |label: bool| named(label, &mut self.denies.iter().map(|(a, r, _)| (a, r)));
        let allowed = |label: bool| {
            let mut all = named(label, &mut self.allows.iter().flat_map(|(a, rs)| rs.iter().map(move |r| (a, r))));
            all.retain(|n| {
                let r = if label {
                    Resource::Label { realm, ns, label: n.clone() }
                } else {
                    Resource::RelType { realm, ns, rel_type: n.clone() }
                };
                self.may(Action::Read, &r)
            });
            all
        };
        ReadScope {
            labels_only: (!whole).then(|| allowed(true)),
            labels_hidden: hidden(true),
            types_only: (!whole).then(|| allowed(false)),
            types_hidden: hidden(false),
            props_denied: match self.prop_filter(realm, ns) {
                PropFilter::All => BTreeSet::new(),
                PropFilter::Deny(d) => d,
            },
        }
    }

    /// What of `(realm, ns)` this session may write below the statement,
    /// the write side of [`SessionPolicy::scope`]: a session granted WRITE on
    /// the whole graph writes every label and type but the ones denied it; one
    /// granted WRITE only on labels or types writes only those, less the
    /// denied. A property denied WRITE is written by neither. Whether it may
    /// delete is DELETE on the graph ([`SessionPolicy::decide`]). Resolved
    /// once per statement, never per row.
    pub fn write_scope(&self, realm: Realm, ns: Namespace) -> WriteScope {
        let graph = Resource::Namespace(realm, ns);
        let whole = self.may(Action::Write, &graph);
        let in_graph = |r: &Resource, label: bool| -> Option<String> {
            match r {
                Resource::Label { realm: rr, ns: n, label: l } if label && *rr == realm && *n == ns => Some(l.clone()),
                Resource::RelType { realm: rr, ns: n, rel_type: t } if !label && *rr == realm && *n == ns => {
                    Some(t.clone())
                }
                _ => None,
            }
        };
        let denied = |label: bool| -> BTreeSet<String> {
            self.denies
                .iter()
                .filter(|(a, _, _)| *a == Action::Write)
                .filter_map(|(_, r, _)| in_graph(r, label))
                .collect()
        };
        let allowed = |label: bool| -> BTreeSet<String> {
            self.allows
                .get(&Action::Write)
                .into_iter()
                .flatten()
                .filter_map(|r| in_graph(r, label))
                .filter(|n| {
                    let r = if label {
                        Resource::Label { realm, ns, label: n.clone() }
                    } else {
                        Resource::RelType { realm, ns, rel_type: n.clone() }
                    };
                    self.may(Action::Write, &r)
                })
                .collect()
        };
        let props_denied = self
            .denies
            .iter()
            .filter_map(|(a, s, _)| match s {
                Resource::Property { realm: r, ns: n, property } if *a == Action::Write && *r == realm && *n == ns => {
                    Some(property.clone())
                }
                _ => None,
            })
            .collect();
        WriteScope {
            labels_only: (!whole).then(|| allowed(true)),
            labels_denied: denied(true),
            types_only: (!whole).then(|| allowed(false)),
            types_denied: denied(false),
            props_denied,
            may_delete: self.may(Action::Delete, &graph),
        }
    }

    /// The labels of `(realm, ns)` this session may read.
    pub fn labels(&self, realm: Realm, ns: Namespace) -> LabelAccess {
        let whole = Resource::Namespace(realm, ns);
        if !self.decide(Action::Read, &whole).is_allow() {
            if matches!(
                self.decide(Action::Read, &whole),
                Decision::Deny(
                    Denial::ExplicitDeny { .. } | Denial::OutsideRealms | Denial::Shredded | Denial::NamespaceDropped
                )
            ) {
                return LabelAccess::Nothing;
            }
            let only: BTreeSet<String> = self
                .allows
                .get(&Action::Read)
                .into_iter()
                .flatten()
                .filter_map(|s| match s {
                    Resource::Label {
                        realm: r,
                        ns: n,
                        label,
                    } if *r == realm && *n == ns => Some(label.clone()),
                    _ => None,
                })
                .filter(|l| {
                    self.may(
                        Action::Read,
                        &Resource::Label {
                            realm,
                            ns,
                            label: l.clone(),
                        },
                    )
                })
                .collect();
            return if only.is_empty() {
                LabelAccess::Nothing
            } else {
                LabelAccess::Only(only)
            };
        }
        let except = self
            .denies
            .iter()
            .filter_map(|(a, s, _)| match s {
                Resource::Label {
                    realm: r,
                    ns: n,
                    label,
                } if *a == Action::Read && *r == realm && *n == ns => Some(label.clone()),
                _ => None,
            })
            .collect();
        LabelAccess::AllExcept(except)
    }

    /// The administrative rights the session's built-in roles carry.
    pub fn rights(&self) -> &BTreeSet<AdminRight> {
        &self.rights
    }

    /// Whether the session holds `right`.
    pub fn has_right(&self, right: AdminRight) -> bool {
        self.rights.contains(&right)
    }

    /// Whether the session may replay the platform's writes into `realm`
    /// exactly once (`engram.follower` on BEGIN, the `engram.follower.*`
    /// procedures): it holds the reserved `follower:<realm>`, which only an
    /// account's roles or a token's role key confer, and only to a principal
    /// of that realm. Nothing else gives it — no grant, binding, server role
    /// or tenant administrator.
    pub fn may_replay(&self, realm: Realm) -> bool {
        self.has_right(AdminRight::FollowerReplay(realm))
    }

    /// Whether the principal stepped up — required for every administrative
    /// statement.
    pub fn is_strong(&self) -> bool {
        self.strong
    }

    /// The roles in force.
    pub fn roles(&self) -> &BTreeSet<String> {
        &self.roles
    }

    /// The epoch compiled from.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The realms the principal belongs to under the catalogue this policy
    /// was compiled from — for a single sign-on principal, its
    /// organisation's binding then, which may differ from its LOGON's.
    pub fn realms(&self) -> &BTreeSet<Realm> {
        &self.realms
    }

    /// Whether the keys of namespace `ns` of `realm` were destroyed under the
    /// catalogue this policy was compiled from — the realm shredded, or the
    /// namespace dropped — so that nothing in it is granted
    /// ([`Denial::Shredded`], [`Denial::NamespaceDropped`]). Two set lookups:
    /// asked of every statement a session parses, so that a statement of
    /// such a coordinate is parsed uncached (ledger L-1576).
    pub fn keys_destroyed(&self, realm: Realm, ns: Namespace) -> bool {
        self.shredded.contains(&realm) || self.dropped.contains(&(realm, ns))
    }
}
