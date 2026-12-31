//! The grant model (security milestone §4.4): resources × actions × effects,
//! with a closed condition grammar, and the five built-in roles.

use std::collections::BTreeSet;

use engram_key::{Namespace, Realm};

use crate::identity::Principal;

/// The realm system corpora live in, which any tenant may be granted a read
/// of. The same number as `engram_store::SYSTEM_REALM`, which this crate does
/// not depend on; the server asserts the two agree.
pub const SYSTEM_REALM: Realm = Realm(0);

/// What a grant is about. Scopes nest: a realm contains its namespaces, a
/// namespace its labels, relationship types and properties.
///
/// [`Resource::Server`] contains NO tenant data. A grant on it can carry only
/// the server-scoped actions ([`Action::Admin`], [`Action::Trace`],
/// [`Action::Execute`]); reading a tenant's data is always a grant within that
/// tenant's realm, and [`Grant::new`] refuses anything else by name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// The server itself.
    Server,
    /// Everything in one realm.
    Realm(Realm),
    /// One graph.
    Namespace(Realm, Namespace),
    /// Nodes with one label.
    Label {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: Namespace,
        /// The label.
        label: String,
    },
    /// Relationships of one type.
    RelType {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: Namespace,
        /// The type.
        rel_type: String,
    },
    /// One property, on every label, within a namespace. (Per-label property
    /// grants need label-scoped change streams; until those land, a property
    /// is a property of the namespace, as it is in every derived structure.)
    Property {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: Namespace,
        /// The property.
        property: String,
    },
    /// A procedure, by name.
    Procedure(String),
}

impl Resource {
    /// The realm the resource is in, if it is tenant data.
    pub fn realm(&self) -> Option<Realm> {
        match self {
            Resource::Server | Resource::Procedure(_) => None,
            Resource::Realm(r) | Resource::Namespace(r, _) => Some(*r),
            Resource::Label { realm, .. }
            | Resource::RelType { realm, .. }
            | Resource::Property { realm, .. } => Some(*realm),
        }
    }

    pub(crate) fn ns(&self) -> Option<Namespace> {
        match self {
            Resource::Namespace(_, n) => Some(*n),
            Resource::Label { ns, .. }
            | Resource::RelType { ns, .. }
            | Resource::Property { ns, .. } => Some(*ns),
            _ => None,
        }
    }

    /// Its kind, without its coordinates.
    pub fn kind(&self) -> ResourceKind {
        match self {
            Resource::Server => ResourceKind::Server,
            Resource::Realm(_) => ResourceKind::Realm,
            Resource::Namespace(..) => ResourceKind::Namespace,
            Resource::Label { .. } => ResourceKind::Label,
            Resource::RelType { .. } => ResourceKind::RelType,
            Resource::Property { .. } => ResourceKind::Property,
            Resource::Procedure(_) => ResourceKind::Procedure,
        }
    }

    /// Whether `self`, as a grant's scope, covers `other`.
    pub fn covers(&self, other: &Resource) -> bool {
        match (self, other) {
            (Resource::Server, Resource::Server) => true,
            // The server scope covers procedures, and NOTHING of any realm.
            (Resource::Server, Resource::Procedure(_)) => true,
            (Resource::Server, _) => false,
            (Resource::Procedure(a), Resource::Procedure(b)) => a == b,
            (Resource::Procedure(_), _) => false,
            (Resource::Realm(r), o) => o.realm() == Some(*r),
            (Resource::Namespace(r, n), o) => o.realm() == Some(*r) && o.ns() == Some(*n),
            (a, b) => a == b,
        }
    }
}

/// What a grant permits or forbids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    /// Read nodes, relationships and properties.
    Read,
    /// Create and set.
    Write,
    /// Delete.
    Delete,
    /// Indexes and constraints.
    SchemaWrite,
    /// Walk relationships without reading them.
    Traverse,
    /// Call a procedure.
    Execute,
    /// Administer (see [`AdminRight`] for what the built-in roles hold).
    Admin,
    /// Read an encrypted property's value.
    Decrypt,
    /// Filter by equality on a `SEARCHABLE` encrypted property without
    /// reading it.
    Search,
    /// Trace one's own statements.
    Trace,
    /// Write a graph's data to a file on the server (`engram.export.file`):
    /// sealed under an export key, or in the clear for a session that also
    /// holds `DECRYPT` on every encrypted property the file holds (the
    /// security plan's NEW-11). Streaming an export to the client is a read,
    /// and needs only `READ`.
    Export,
    /// Read a graph's files in the server's CSV directory (`LOAD CSV`,
    /// `engram.load.csv`). Never part of `READ` or `WRITE`: what is there is
    /// the operator's, and no statement's until somebody is given it by name.
    Import,
}

impl Action {
    /// Every action, in declaration order — the order a stored grant names
    /// its action by, so a new one is added at the end.
    pub const ALL: [Action; 12] = [
        Action::Read,
        Action::Write,
        Action::Delete,
        Action::SchemaWrite,
        Action::Traverse,
        Action::Execute,
        Action::Admin,
        Action::Decrypt,
        Action::Search,
        Action::Trace,
        Action::Export,
        Action::Import,
    ];

    /// The action's word in the administrative statements: `READ`, `SCHEMA`…
    pub fn word(self) -> &'static str {
        match self {
            Action::Read => "READ",
            Action::Write => "WRITE",
            Action::Delete => "DELETE",
            Action::SchemaWrite => "SCHEMA",
            Action::Traverse => "TRAVERSE",
            Action::Execute => "EXECUTE",
            Action::Admin => "ADMIN",
            Action::Decrypt => "DECRYPT",
            Action::Search => "SEARCH",
            Action::Trace => "TRACE",
            Action::Export => "EXPORT",
            Action::Import => "IMPORT",
        }
    }

    /// The action a word names, in any case.
    pub fn from_word(w: &str) -> Option<Action> {
        Action::ALL.into_iter().find(|a| a.word().eq_ignore_ascii_case(w))
    }

    /// Actions on tenant data — never grantable on [`Resource::Server`].
    pub fn is_data(self) -> bool {
        matches!(
            self,
            Action::Read
                | Action::Write
                | Action::Delete
                | Action::SchemaWrite
                | Action::Traverse
                | Action::Decrypt
                | Action::Search
                | Action::Export
                | Action::Import
        )
    }
}

/// Allow or deny. A deny beats every allow; absence is a deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Permit.
    Allow,
    /// Forbid, whatever else permits.
    Deny,
}

impl Effect {
    /// The statement that makes it: `GRANT` or `DENY`.
    pub fn word(self) -> &'static str {
        match self {
            Effect::Allow => "GRANT",
            Effect::Deny => "DENY",
        }
    }
}

// ─── The enforcement matrix ─────────────────────────────────────────────────

/// The kind of a [`Resource`], without its coordinates: what the enforcement
/// matrix ([`ENFORCEMENT`]) is indexed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceKind {
    /// [`Resource::Server`].
    Server,
    /// [`Resource::Realm`].
    Realm,
    /// [`Resource::Namespace`].
    Namespace,
    /// [`Resource::Label`].
    Label,
    /// [`Resource::RelType`].
    RelType,
    /// [`Resource::Property`].
    Property,
    /// [`Resource::Procedure`].
    Procedure,
}

impl ResourceKind {
    /// Every kind, in declaration order — the order of each row of
    /// [`ENFORCEMENT`].
    pub const ALL: [ResourceKind; 7] = [
        ResourceKind::Server,
        ResourceKind::Realm,
        ResourceKind::Namespace,
        ResourceKind::Label,
        ResourceKind::RelType,
        ResourceKind::Property,
        ResourceKind::Procedure,
    ];

    /// The kind as a refusal names it: `a graph`, `a label's nodes`…
    pub fn describe(self) -> &'static str {
        match self {
            ResourceKind::Server => "the server",
            ResourceKind::Realm => "a realm",
            ResourceKind::Namespace => "a graph",
            ResourceKind::Label => "a label's nodes",
            ResourceKind::RelType => "a relationship type",
            ResourceKind::Property => "a property",
            ResourceKind::Procedure => "a procedure",
        }
    }
}

/// What this release does with a grant of one action on one kind of
/// resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// The model refuses the pair — [`Grant::new`] says why — so no grant
    /// names it.
    Refused,
    /// An allow admits what it names and a deny forbids it.
    Enforced,
    /// A deny forbids what it names; an allow would grant nothing, and is
    /// not enforced.
    DenyOnly,
    /// The model takes it and nothing consults it. Refused when it is made;
    /// one already stored is a weakened default.
    NotEnforced,
}

/// The enforcement matrix (remediation gate G2): for every action, what this
/// release does with a grant of it on each kind of resource, in the order of
/// [`ResourceKind::ALL`].
///
/// Every pair the model takes is enforced end to end or refused when it is
/// made: a grant that is stored, listed and never consulted is worse than
/// none — above all a deny, which an operator trusts to forbid what it names.
/// What enforces each entry marked enforced, or a deny only:
///
/// - READ, WRITE and SCHEMA on a realm or a graph, and DELETE there — the
///   server's statement authorization, which asks each action the statement
///   needs of the bound graph (a realm covers its graphs; a WRITE gives
///   DELETE, and a deny of either forbids a delete);
/// - READ on a label or a relationship type, and a DENY of READ on a
///   property — the scope the engine holds a statement's reads to below the
///   graph;
/// - WRITE on a label or a relationship type, and a DENY of WRITE on a
///   property — the scope the engine's write choke point holds every
///   mutation to below the graph;
/// - a DENY of EXECUTE on a procedure or on the server — the statement
///   authorization, which walks every procedure call, nested ones too;
/// - DECRYPT and SEARCH on a property — column encryption's grants;
/// - TRACE on the server — the trace marker;
/// - EXPORT on a realm or a graph — the server's statement authorization,
///   which asks it of every call that writes the graph's data to a file on
///   the server (`engram.export.file`).
///
/// Nothing asks TRAVERSE (a walk is a READ), nor DELETE or SCHEMA below the
/// graph. A GRANT of EXECUTE would grant nothing: a procedure call is decided
/// by the READ or WRITE its mode needs on the graph, and one that acts on the
/// whole server by the server administrator's role. Administration is a
/// built-in role's, never a grant's; and a property is kept from a read or a
/// write by a deny, never granted on its own.
#[rustfmt::skip]
pub const ENFORCEMENT: [(Action, [Enforcement; 7]); 12] = {
    // Yes — enforced; Deny — a deny only; No — not enforced; Ref — the
    // model refuses it.
    use Enforcement::{DenyOnly as Deny, Enforced as Yes, NotEnforced as No, Refused as Ref};
    [
        //                    Server  Realm  Graph  Label  RelType Property Procedure
        (Action::Read,        [Ref,   Yes,   Yes,   Yes,   Yes,    Deny,    Ref]),
        (Action::Write,       [Ref,   Yes,   Yes,   Yes,   Yes,    Deny,    Ref]),
        (Action::Delete,      [Ref,   Yes,   Yes,   No,    No,     No,      Ref]),
        (Action::SchemaWrite, [Ref,   Yes,   Yes,   No,    No,     No,      Ref]),
        (Action::Traverse,    [Ref,   No,    No,    No,    No,     No,      Ref]),
        (Action::Execute,     [Deny,  Ref,   Ref,   Ref,   Ref,    Ref,     Deny]),
        (Action::Admin,       [No,    Ref,   Ref,   Ref,   Ref,    Ref,     Ref]),
        (Action::Decrypt,     [Ref,   Ref,   Ref,   Ref,   Ref,    Yes,     Ref]),
        (Action::Search,      [Ref,   Ref,   Ref,   Ref,   Ref,    Yes,     Ref]),
        (Action::Trace,       [Yes,   Ref,   Ref,   Ref,   Ref,    Ref,     Ref]),
        (Action::Export,      [Ref,   Yes,   Yes,   Ref,   Ref,    Ref,     Ref]),
        (Action::Import,      [Ref,   Yes,   Yes,   Ref,   Ref,    Ref,     Ref]),
    ]
};

/// The matrix's entry for `action` on `kind`. An action the matrix does not
/// list, or a kind with no column — which its test forbids — is not
/// enforced: the answer fails closed.
pub fn enforcement(action: Action, kind: ResourceKind) -> Enforcement {
    // Exhaustive, so a new kind does not compile until it is given a column;
    // one given a column the rows do not have is not enforced.
    let column = match kind {
        ResourceKind::Server => 0,
        ResourceKind::Realm => 1,
        ResourceKind::Namespace => 2,
        ResourceKind::Label => 3,
        ResourceKind::RelType => 4,
        ResourceKind::Property => 5,
        ResourceKind::Procedure => 6,
    };
    ENFORCEMENT
        .iter()
        .find(|(a, _)| *a == action)
        .and_then(|(_, row)| row.get(column).copied())
        .unwrap_or(Enforcement::NotEnforced)
}

/// Why a grant the model would take is refused: this release does not
/// enforce it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unenforced {
    /// The action, with this effect, on this kind of resource.
    Pair {
        /// Allow or deny.
        effect: Effect,
        /// The action.
        action: Action,
        /// The kind of resource.
        kind: ResourceKind,
    },
}

impl Unenforced {
    /// What to do instead.
    pub fn hint(&self) -> &'static str {
        match self {
            Unenforced::Pair { action, kind, .. } => match (action, kind) {
                (Action::Delete, _) => {
                    "a delete is decided on the whole graph, so grant or deny DELETE on the graph or its \
                    realm; a DENY WRITE on a label or relationship type keeps its entities from being \
                    deleted too"
                }
                (Action::Traverse, _) => "a walk is decided as a READ, so grant or deny READ",
                (Action::Execute, _) => {
                    "a procedure call is decided by the READ or WRITE its mode needs on the graph, and by \
                    the server_admin role for one that acts on the whole server, so a GRANT would grant \
                    nothing more; DENY EXECUTE forbids one"
                }
                (Action::Admin, _) => "administration is given by binding a built-in role, never by a grant",
                (Action::Read, ResourceKind::Property) => {
                    "a property is hidden by a DENY and never granted on its own, so grant READ on the \
                    graph, its labels or its relationship types"
                }
                (Action::Write, ResourceKind::Property) => {
                    "a property is kept from writes by a DENY and never granted on its own, so grant WRITE \
                    on the graph, its labels or its relationship types"
                }
                (Action::Write, _) => "a write is granted on a realm, a graph, its labels or its relationship types",
                (Action::SchemaWrite, _) => {
                    "a schema change is decided on the whole graph, so grant or deny SCHEMA on the graph or its realm"
                }
                _ => "this release decides it nowhere",
            },
        }
    }
}

impl std::fmt::Display for Unenforced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unenforced::Pair { effect, action, kind } => write!(
                f,
                "{} {} on {} is not enforced by this release; {}",
                effect.word(),
                action.word(),
                kind.describe(),
                self.hint()
            ),
        }
    }
}

impl std::error::Error for Unenforced {}

/// Whether `effect` of `action` on `kind` is one this release does not
/// enforce: `Some` for a pair the model takes and nothing consults, `None`
/// for an enforced one — and for one the model refuses outright, which
/// [`Grant::new`] names.
pub fn not_enforced(effect: Effect, action: Action, kind: ResourceKind) -> Option<Unenforced> {
    let unenforced = match enforcement(action, kind) {
        Enforcement::Enforced | Enforcement::Refused => false,
        Enforcement::DenyOnly => effect == Effect::Allow,
        Enforcement::NotEnforced => true,
    };
    unenforced.then_some(Unenforced::Pair { effect, action, kind })
}

/// A grant condition on the principal's attributes. The grammar is CLOSED and
/// tiny — four comparisons, conjunctions only — because a policy language that
/// can loop or allocate is a denial-of-service surface evaluated per session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttrPredicate {
    /// The attribute has exactly one value, and it is this.
    Eq(String, String),
    /// The attribute has exactly one value, and it is not this.
    NotEq(String, String),
    /// The attribute has exactly one value, and it is one of these.
    In(String, BTreeSet<String>),
    /// The attribute's values include every one of these.
    HasAll(String, BTreeSet<String>),
}

/// A condition's value for one principal. `Unknown` — the attribute is absent,
/// or multi-valued where a single value was asked for — is not `False`: an
/// ALLOW needs `True`, but a DENY applies on `True` or `Unknown`, so a missing
/// attribute can never be how a principal slips out from under a deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truth {
    /// It holds.
    True,
    /// It does not.
    False,
    /// It cannot be decided for this principal.
    Unknown,
}

impl AttrPredicate {
    /// Evaluate against `p`.
    pub fn eval(&self, p: &Principal) -> Truth {
        let single = |k: &str| -> Result<&String, Truth> {
            match p.attr(k) {
                Some(vs) if vs.len() == 1 => Ok(vs.iter().next().expect("one value")),
                _ => Err(Truth::Unknown),
            }
        };
        let t = |b: bool| if b { Truth::True } else { Truth::False };
        match self {
            AttrPredicate::Eq(k, v) => single(k).map_or_else(|u| u, |x| t(x == v)),
            AttrPredicate::NotEq(k, v) => single(k).map_or_else(|u| u, |x| t(x != v)),
            AttrPredicate::In(k, set) => single(k).map_or_else(|u| u, |x| t(set.contains(x))),
            AttrPredicate::HasAll(k, set) => match p.attr(k) {
                Some(vs) => t(set.is_subset(vs)),
                None => Truth::Unknown,
            },
        }
    }
}

/// The largest condition a grant may carry — the closed grammar is bounded in
/// size as well as in kind.
pub const MAX_CONDITION_TERMS: usize = 16;

/// The most values one `IN` or `HAS ALL` term of a condition lists: what the
/// security catalogue reads back of one (the M31 review's follow-up), so a
/// grant holding more is refused when it is made, not by the next boot.
pub const MAX_CONDITION_VALUES: usize = MAX_CONDITION_TERMS * 16;

/// The longest string a grant holds — its role, the label, relationship
/// type, property or procedure it names, a condition's attribute or value —
/// and the longest any row of the security catalogue holds
/// ([`crate::catalogue::MAX_ROW_STRING`]): one longer is refused when it is
/// made, since the catalogue would store it and refuse it at the next boot.
pub const MAX_POLICY_STRING: usize = 4096;

/// One grant or deny, to a role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Grant {
    role: String,
    effect: Effect,
    action: Action,
    resource: Resource,
    condition: Vec<AttrPredicate>,
    valid_until_ms: Option<u64>,
    granted_by: String,
}

/// Why a grant was refused at creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantError {
    /// A data action on the server scope. Reading tenant data is granted
    /// within the tenant's realm; there is no server-wide read.
    DataOnServer(Action),
    /// A server-scoped action on tenant data.
    ServerActionOnData(Action),
    /// `Decrypt`/`Search` on something that is not a property.
    NotAProperty(Action),
    /// `Execute` on something that is not a procedure or the server.
    NotAProcedure,
    /// Anything but `Execute` on a procedure.
    OnlyExecuteOnAProcedure(Action),
    /// `Export` below a graph: an export writes a graph's data, and is
    /// granted on the graph or its realm.
    NotAGraph(Action),
    /// More condition terms than [`MAX_CONDITION_TERMS`].
    ConditionTooLarge,
    /// A string longer than [`MAX_POLICY_STRING`] bytes: the role, the name
    /// the resource gives, or a condition's attribute or value.
    TooLong {
        /// Which, in words.
        what: &'static str,
        /// How long it is.
        bytes: usize,
    },
    /// A condition term listing more than [`MAX_CONDITION_VALUES`] values.
    TooManyValues {
        /// The attribute the term is on.
        attribute: String,
        /// How many it lists.
        values: usize,
    },
}

impl std::fmt::Display for GrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantError::DataOnServer(a) => write!(
                f,
                "{a:?} cannot be granted on the server: tenant data is granted within a realm, \
                 and no grant reads every realm"
            ),
            GrantError::ServerActionOnData(a) => {
                write!(f, "{a:?} is a server action and cannot be granted on tenant data")
            }
            GrantError::NotAProperty(a) => {
                write!(f, "{a:?} applies to an encrypted property, not to this resource")
            }
            GrantError::NotAProcedure => {
                write!(f, "EXECUTE is granted on a procedure or on the server")
            }
            GrantError::OnlyExecuteOnAProcedure(a) => {
                write!(f, "{a:?} cannot be granted on a procedure; only EXECUTE can")
            }
            GrantError::NotAGraph(a) => {
                write!(f, "{a:?} is granted on a graph or a realm, whose data an export writes and whose files an import reads, not on a part of one")
            }
            GrantError::ConditionTooLarge => write!(
                f,
                "a grant condition has at most {MAX_CONDITION_TERMS} terms"
            ),
            GrantError::TooLong { what, bytes } => write!(
                f,
                "{what} is {bytes} bytes, and a grant holds no string past {MAX_POLICY_STRING}: the security \
                 catalogue reads none longer back"
            ),
            GrantError::TooManyValues { attribute, values } => write!(
                f,
                "attr.{attribute} lists {values} values, and a condition term lists at most {MAX_CONDITION_VALUES}: \
                 the security catalogue reads no longer list back"
            ),
        }
    }
}

impl std::error::Error for GrantError {}

/// `text`, `what` of a grant, refused past [`MAX_POLICY_STRING`] bytes.
fn within(what: &'static str, text: &str) -> Result<(), GrantError> {
    if text.len() > MAX_POLICY_STRING {
        return Err(GrantError::TooLong { what, bytes: text.len() });
    }
    Ok(())
}

impl Grant {
    /// A grant, validated: see [`GrantError`] for what is refused.
    pub fn new(
        role: impl Into<String>,
        effect: Effect,
        action: Action,
        resource: Resource,
    ) -> Result<Grant, GrantError> {
        match (&resource, action) {
            (Resource::Server, a) if a.is_data() => return Err(GrantError::DataOnServer(a)),
            (Resource::Procedure(_), a) if a != Action::Execute => {
                return Err(GrantError::OnlyExecuteOnAProcedure(a));
            }
            (r, Action::Admin | Action::Trace) if r.realm().is_some() => {
                return Err(GrantError::ServerActionOnData(action));
            }
            (r, Action::Decrypt | Action::Search) if !matches!(r, Resource::Property { .. }) => {
                return Err(GrantError::NotAProperty(action));
            }
            (r, Action::Execute) if r.realm().is_some() => return Err(GrantError::NotAProcedure),
            (r, Action::Export | Action::Import) if !matches!(r, Resource::Realm(_) | Resource::Namespace(..)) => {
                return Err(GrantError::NotAGraph(action));
            }
            _ => {}
        }
        // No string the catalogue would refuse when it reads the grant
        // back: stored, it would refuse the next boot.
        let named = match &resource {
            Resource::Label { label, .. } => Some(("the label", label)),
            Resource::RelType { rel_type, .. } => Some(("the relationship type", rel_type)),
            Resource::Property { property, .. } => Some(("the property", property)),
            Resource::Procedure(p) => Some(("the procedure", p)),
            Resource::Server | Resource::Realm(_) | Resource::Namespace(..) => None,
        };
        let role = role.into();
        for (what, text) in named.into_iter().chain([("the role", &role)]) {
            within(what, text)?;
        }
        // A procedure is named as a statement calls it: in any case, and
        // resolved lower-cased. A deny kept as it was spelled would never
        // match the call it names, and forbid nothing.
        let resource = match resource {
            Resource::Procedure(p) => Resource::Procedure(p.to_lowercase()),
            r => r,
        };
        Ok(Grant {
            role,
            effect,
            action,
            resource,
            condition: Vec::new(),
            valid_until_ms: None,
            granted_by: String::new(),
        })
    }

    /// Only for principals whose attributes satisfy every term.
    pub fn when(mut self, terms: Vec<AttrPredicate>) -> Result<Grant, GrantError> {
        if terms.len() > MAX_CONDITION_TERMS {
            return Err(GrantError::ConditionTooLarge);
        }
        for t in &terms {
            match t {
                AttrPredicate::Eq(k, v) | AttrPredicate::NotEq(k, v) => {
                    within("a condition's attribute", k)?;
                    within("a condition's value", v)?;
                }
                AttrPredicate::In(k, vs) | AttrPredicate::HasAll(k, vs) => {
                    within("a condition's attribute", k)?;
                    if vs.len() > MAX_CONDITION_VALUES {
                        return Err(GrantError::TooManyValues {
                            attribute: k.clone(),
                            values: vs.len(),
                        });
                    }
                    for v in vs {
                        within("a condition's value", v)?;
                    }
                }
            }
        }
        self.condition = terms;
        Ok(self)
    }

    /// Time-boxed: the grant stops working at `until_ms` — enforced at the
    /// statement boundary like any revocation.
    pub fn valid_until(mut self, until_ms: u64) -> Grant {
        self.valid_until_ms = Some(until_ms);
        self
    }

    /// Who made it — provenance for `SHOW PRIVILEGES` and the audit record.
    pub fn granted_by(mut self, who: impl Into<String>) -> Grant {
        self.granted_by = who.into();
        self
    }

    /// The role.
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Allow or deny.
    pub fn effect(&self) -> Effect {
        self.effect
    }

    /// The action.
    pub fn action(&self) -> Action {
        self.action
    }

    /// The resource.
    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    /// The condition.
    pub fn condition(&self) -> &[AttrPredicate] {
        &self.condition
    }

    /// When it expires.
    pub fn valid_until_ms(&self) -> Option<u64> {
        self.valid_until_ms
    }

    /// Provenance.
    pub fn provenance(&self) -> &str {
        &self.granted_by
    }

    /// Why this release would store the grant and never consult it, if it
    /// would: its action on its kind of resource ([`ENFORCEMENT`]). `None` —
    /// it is enforced. A condition changes nothing here: a session's policy
    /// evaluates it against the principal's whole attributes
    /// ([`Grant::applies_to`]), which a principal past their bounds never
    /// reaches.
    pub fn unenforced(&self) -> Option<Unenforced> {
        not_enforced(self.effect, self.action, self.resource.kind())
    }

    /// Whether the grant applies to `p` at `now_ms`: unexpired, and its
    /// condition satisfied — `True` for an allow, `True` or `Unknown` for a
    /// deny.
    pub fn applies_to(&self, p: &Principal, now_ms: u64) -> bool {
        if self.valid_until_ms.is_some_and(|u| now_ms >= u) {
            return false;
        }
        let mut unknown = false;
        for term in &self.condition {
            match term.eval(p) {
                Truth::True => {}
                Truth::False => return false,
                Truth::Unknown => unknown = true,
            }
        }
        !unknown || self.effect == Effect::Deny
    }
}

/// An administrative capability. The built-in roles hold fixed sets of these;
/// none of them is a read of tenant data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdminRight {
    /// Server configuration.
    ManageConfiguration,
    /// List and end sessions.
    ManageSessions,
    /// Trace statements server-wide.
    Trace,
    /// Declare namespaces.
    ManageNamespaces,
    /// Create and drop roles.
    ManageRoles,
    /// Grant and revoke on the server scope.
    ManageGrants,
    /// Bind identity-provider organisations to realms.
    ManageOrgBindings,
    /// `REVOKE SESSIONS FOR USER …`.
    RevokeSubjects,
    /// Create, rotate and destroy keys.
    ManageKeys,
    /// Bind a realm's keys to a custodian.
    BindCustodian,
    /// Read and export the audit chain.
    ReadAudit,
    /// `SHOW PRIVILEGES` everywhere.
    ShowPrivileges,
    /// Place and release legal holds on a realm's audit records (remediation
    /// plan M35).
    ManageLegalHolds,
    /// Erase a subject from the audit trail: `ERASE SUBJECT` (remediation
    /// plan M35).
    EraseSubjects,
    /// Back up the whole store and see its backups: `BACKUP STORE TO …`,
    /// `SHOW BACKUP` (ledger L-2180). A backup holds every tenant's data, so
    /// only a server role carries it, never a tenant's.
    BackupStore,
    /// Roles within one realm.
    TenantRoles(Realm),
    /// Grants within one realm.
    TenantGrants(Realm),
    /// Schema within one realm.
    TenantSchema(Realm),
    /// Replay the platform's committed writes into one realm exactly once:
    /// name a replay's position (`engram.follower` on BEGIN) and advance or
    /// list the replay record (`engram.follower.*`). It reads and writes no
    /// data; the replay's statements are held to the session's own grants.
    FollowerReplay(Realm),
}

/// The six built-in roles, separated by duty (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BuiltinRole {
    /// Configuration, sessions, tracing, namespaces, backups.
    ServerAdmin,
    /// Roles, grants, organisation bindings, subject revocation, legal holds,
    /// erasure from the audit trail.
    SecurityAdmin,
    /// Keys and their custodians.
    KeyAdmin,
    /// Roles, grants and schema within ONE realm.
    TenantAdmin(Realm),
    /// Reads and exports the audit chain; sees every privilege.
    Auditor,
    /// The platform's write follower for ONE realm: replays its committed
    /// writes exactly once. Conferred only by an account's roles or a token's
    /// role key, never by a statement.
    Follower(Realm),
}

impl BuiltinRole {
    /// The role's name in grants and bindings. A realm's roles are named for
    /// it: `tenant_admin:7`, `follower:7`.
    pub fn name(self) -> String {
        match self {
            BuiltinRole::ServerAdmin => "server_admin".into(),
            BuiltinRole::SecurityAdmin => "security_admin".into(),
            BuiltinRole::KeyAdmin => "key_admin".into(),
            BuiltinRole::TenantAdmin(r) => format!("tenant_admin:{}", r.0),
            BuiltinRole::Auditor => "auditor".into(),
            BuiltinRole::Follower(r) => format!("follower:{}", r.0),
        }
    }

    /// The built-in role a name denotes, if any.
    pub fn parse(name: &str) -> Option<BuiltinRole> {
        let realm = |prefix: &str| name.strip_prefix(prefix).and_then(|r| r.parse().ok()).map(Realm);
        match name {
            "server_admin" => Some(BuiltinRole::ServerAdmin),
            "security_admin" => Some(BuiltinRole::SecurityAdmin),
            "key_admin" => Some(BuiltinRole::KeyAdmin),
            "auditor" => Some(BuiltinRole::Auditor),
            _ => realm("tenant_admin:")
                .map(BuiltinRole::TenantAdmin)
                .or_else(|| realm("follower:").map(BuiltinRole::Follower)),
        }
    }

    /// The realm the role belongs to: `Some` for a realm's roles
    /// (`tenant_admin:<r>`, `follower:<r>`), `None` for the server's.
    pub fn realm(self) -> Option<Realm> {
        match self {
            BuiltinRole::TenantAdmin(r) | BuiltinRole::Follower(r) => Some(r),
            _ => None,
        }
    }

    /// Whether a name is reserved for a built-in role: one, or a realm's role
    /// prefix with something after it that is not a realm, so no declared
    /// role can look like one.
    pub fn reserved(name: &str) -> bool {
        BuiltinRole::parse(name).is_some() || name.starts_with("tenant_admin") || name.starts_with("follower:")
    }

    /// What the role may do. None of these reads tenant data: that is always a
    /// grant within the tenant's realm, which no built-in role carries.
    pub fn rights(self) -> BTreeSet<AdminRight> {
        use AdminRight::*;
        match self {
            BuiltinRole::ServerAdmin => [ManageConfiguration, ManageSessions, Trace, ManageNamespaces, BackupStore]
                .into_iter()
                .collect(),
            BuiltinRole::SecurityAdmin => {
                [
                    ManageRoles,
                    ManageGrants,
                    ManageOrgBindings,
                    RevokeSubjects,
                    ShowPrivileges,
                    ManageLegalHolds,
                    EraseSubjects,
                ]
                .into_iter()
                .collect()
            }
            BuiltinRole::KeyAdmin => [ManageKeys, BindCustodian].into_iter().collect(),
            BuiltinRole::TenantAdmin(r) => [TenantRoles(r), TenantGrants(r), TenantSchema(r)]
                .into_iter()
                .collect(),
            BuiltinRole::Auditor => [ReadAudit, ShowPrivileges].into_iter().collect(),
            BuiltinRole::Follower(r) => [FollowerReplay(r)].into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One resource of each kind.
    fn one(kind: ResourceKind) -> Resource {
        let (realm, ns) = (Realm(7), Namespace(1));
        match kind {
            ResourceKind::Server => Resource::Server,
            ResourceKind::Realm => Resource::Realm(realm),
            ResourceKind::Namespace => Resource::Namespace(realm, ns),
            ResourceKind::Label => Resource::Label { realm, ns, label: "L".into() },
            ResourceKind::RelType => Resource::RelType { realm, ns, rel_type: "T".into() },
            ResourceKind::Property => Resource::Property { realm, ns, property: "p".into() },
            ResourceKind::Procedure => Resource::Procedure("engram.checkpoint".into()),
        }
    }

    #[test]
    fn the_enforcement_matrix_lists_every_action_on_every_kind_of_resource_and_agrees_with_the_model() {
        // Every action has exactly one row, and a row is one entry per kind.
        for a in Action::ALL {
            assert_eq!(ENFORCEMENT.iter().filter(|(x, _)| *x == a).count(), 1, "{a:?} has one row");
        }
        assert_eq!(ENFORCEMENT.len(), Action::ALL.len(), "no row names an action twice or one that is gone");
        for (i, k) in ResourceKind::ALL.into_iter().enumerate() {
            assert_eq!(one(k).kind(), k);
            assert_eq!(ResourceKind::ALL.iter().position(|x| *x == k), Some(i), "{k:?} is listed once");
        }
        // Every action on every kind: what the model refuses is `Refused`, and
        // nothing else is; a grant the model takes is unenforced exactly when
        // the matrix says so, for each effect.
        let mut pairs = 0;
        for a in Action::ALL {
            for k in ResourceKind::ALL {
                pairs += 1;
                let e = enforcement(a, k);
                for effect in [Effect::Allow, Effect::Deny] {
                    let made = Grant::new("r", effect, a, one(k));
                    assert_eq!(made.is_err(), e == Enforcement::Refused, "{a:?} on {k:?}: the model and the matrix agree");
                    let Ok(g) = made else { continue };
                    let unenforced = match e {
                        Enforcement::Enforced => false,
                        Enforcement::DenyOnly => effect == Effect::Allow,
                        Enforcement::NotEnforced => true,
                        Enforcement::Refused => unreachable!("the model took it"),
                    };
                    assert_eq!(g.unenforced().is_some(), unenforced, "{effect:?} {a:?} on {k:?}");
                    assert_eq!(not_enforced(effect, a, k), g.unenforced());
                    if let Some(why) = g.unenforced() {
                        let said = why.to_string();
                        assert!(
                            said.contains(a.word()) && said.contains(k.describe()) && said.contains("not enforced"),
                            "the refusal names the action, the resource and that it is not enforced: {said}"
                        );
                        assert_ne!(why.hint(), "this release decides it nowhere", "{a:?} on {k:?} says what to do instead");
                    }
                }
            }
        }
        assert_eq!(pairs, Action::ALL.len() * ResourceKind::ALL.len());
    }

    #[test]
    fn every_kind_of_resource_has_its_column_in_the_matrix() {
        // One resource of every variant. The match is exhaustive, so a new
        // variant does not compile here until it is given a sample — and its
        // kind must then be one the matrix has a column for.
        let (realm, ns) = (Realm(7), Namespace(1));
        let every = [
            Resource::Server,
            Resource::Realm(realm),
            Resource::Namespace(realm, ns),
            Resource::Label { realm, ns, label: "L".into() },
            Resource::RelType { realm, ns, rel_type: "T".into() },
            Resource::Property { realm, ns, property: "p".into() },
            Resource::Procedure("engram.checkpoint".into()),
        ];
        let mut kinds = BTreeSet::new();
        for r in &every {
            match r {
                Resource::Server
                | Resource::Realm(_)
                | Resource::Namespace(..)
                | Resource::Label { .. }
                | Resource::RelType { .. }
                | Resource::Property { .. }
                | Resource::Procedure(_) => {}
            }
            assert!(ResourceKind::ALL.contains(&r.kind()), "{:?} has a column", r.kind());
            kinds.insert(r.kind());
        }
        assert_eq!(kinds.len(), ResourceKind::ALL.len(), "every kind in ALL is a resource's");
        // Each kind's column is its place in ALL: a READ of a realm is the
        // realm's entry, not another kind's.
        for (i, k) in ResourceKind::ALL.into_iter().enumerate() {
            for (a, row) in ENFORCEMENT {
                assert_eq!(enforcement(a, k), row[i], "{a:?} on {k:?}");
            }
        }
    }

    #[test]
    fn a_condition_leaves_a_grant_as_enforced_as_its_pair() {
        // A session's policy evaluates a condition (decision D16), so a
        // conditioned grant is enforced exactly when its pair is.
        let terms = vec![AttrPredicate::Eq("dept".into(), "hr".into())];
        for effect in [Effect::Allow, Effect::Deny] {
            let g = Grant::new("r", effect, Action::Read, Resource::Realm(Realm(7)))
                .expect("enforced")
                .when(terms.clone())
                .expect("one term");
            assert_eq!(g.unenforced(), None, "{effect:?}");
        }
        let g = Grant::new("r", Effect::Deny, Action::Traverse, Resource::Realm(Realm(7)))
            .expect("the model takes it")
            .when(terms)
            .expect("one term");
        assert!(matches!(g.unenforced(), Some(Unenforced::Pair { action: Action::Traverse, .. })));
    }

    /// The matrix's enforced entries, pinned: a change to them is a change
    /// to this list too, and each is asked by the check named beside it. That
    /// each check does what the matrix says is the G2 behaviour test's to
    /// show, table-driven from the matrix itself
    /// (`engram-bolt/tests/every_grant_is_enforced_or_refused.rs`).
    #[test]
    fn the_pairs_this_release_enforces_are_the_ones_its_checks_ask() {
        use Enforcement::*;
        use ResourceKind as K;
        // (pair, what asks it)
        let enforced = [
            ((Action::Read, K::Realm), "the statement authorization"),
            ((Action::Read, K::Namespace), "the statement authorization"),
            ((Action::Read, K::Label), "the read scope below the graph"),
            ((Action::Read, K::RelType), "the read scope below the graph"),
            ((Action::Write, K::Realm), "the statement authorization"),
            ((Action::Write, K::Namespace), "the statement authorization"),
            ((Action::Write, K::Label), "the write choke point"),
            ((Action::Write, K::RelType), "the write choke point"),
            ((Action::Delete, K::Realm), "the statement authorization"),
            ((Action::Delete, K::Namespace), "the statement authorization"),
            ((Action::SchemaWrite, K::Realm), "the statement authorization"),
            ((Action::SchemaWrite, K::Namespace), "the statement authorization"),
            ((Action::Decrypt, K::Property), "column encryption's grants"),
            ((Action::Search, K::Property), "column encryption's grants"),
            ((Action::Trace, K::Server), "the trace marker"),
            ((Action::Export, K::Realm), "the statement authorization"),
            ((Action::Export, K::Namespace), "the statement authorization"),
            ((Action::Import, K::Realm), "the statement authorization"),
            ((Action::Import, K::Namespace), "the statement authorization"),
        ];
        // A deny bites; an allow would grant nothing.
        let deny_only = [
            ((Action::Read, K::Property), "the read scope below the graph"),
            ((Action::Write, K::Property), "the write choke point"),
            ((Action::Execute, K::Server), "the statement authorization's procedure walk"),
            ((Action::Execute, K::Procedure), "the statement authorization's procedure walk"),
        ];
        for a in Action::ALL {
            for k in ResourceKind::ALL {
                let e = enforcement(a, k);
                if let Some((_, by)) = enforced.iter().find(|(p, _)| *p == (a, k)) {
                    assert_eq!(e, Enforced, "{a:?} on {k:?}, which {by} asks");
                } else if let Some((_, by)) = deny_only.iter().find(|(p, _)| *p == (a, k)) {
                    assert_eq!(e, DenyOnly, "a deny of {a:?} on {k:?}, which {by} asks");
                } else {
                    assert!(matches!(e, NotEnforced | Refused), "{a:?} on {k:?} is asked by nothing");
                }
            }
        }
    }
}
