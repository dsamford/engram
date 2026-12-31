//! The security catalogue's rows (security milestone §4.6), and dual control
//! (§4.7).
//!
//! Policy that administrative statements change — roles, grants, subject
//! bindings, organisation bindings, session revocations — is persisted one
//! row per fact, and the effective policy is the configuration's, with every
//! row applied to it in order. This module is the rows' codec and nothing
//! else: where the rows live, and under what capability they are written, is
//! the server's business, and neither needs a clock.
//!
//! A row's KEY is its [`CatalogueRow::identity`] — the fact without its
//! provenance — hashed by whoever stores it, so the store's keys name no role
//! and no subject; its VALUE is [`CatalogueRow::encode`], which is sealed at
//! rest like every other value.
//!
//! Decoding is strict: a version byte, bounded lengths, and no trailing
//! bytes. A row that does not decode is corruption, and the server refuses to
//! boot on it rather than serve a policy with a fact missing.

use engram_key::{Kind, Realm};

use crate::identity::Principal;
use crate::model::{Action, AdminRight, AttrPredicate, Effect, Grant, Resource, MAX_CONDITION_TERMS, MAX_CONDITION_VALUES, MAX_POLICY_STRING};
use crate::policy::{ColumnPhase, ColumnReseal, PolicyError, PolicySnapshot, ResealPhase};

/// The system namespace the catalogue's rows live in, under the system realm.
/// No session is ever routed to it: its rows are written only under the
/// system-write capability, and read only by the server that holds it.
pub const AUTHZ_NS: engram_key::Namespace = engram_key::Namespace(0xFFFF_FFFC);

/// The rows' format version.
const VERSION: u8 = 1;

/// A binding's format since role names were scoped to realms (remediation
/// plan M15): it names its role's realm. A binding of [`VERSION`] names its
/// role alone, and reads as a [`CatalogueRow::LegacyBinding`].
const BINDING_VERSION: u8 = 2;

/// The longest string a row holds: role names, subjects, issuers,
/// organisation ids, labels and properties all fit well inside it. A grant is
/// refused one longer when it is made ([`MAX_POLICY_STRING`], the same
/// bound), so the catalogue never stores a row it could not read back.
pub const MAX_ROW_STRING: usize = MAX_POLICY_STRING;

/// One catalogue fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueRow {
    /// `CREATE ROLE`.
    Role {
        /// The name.
        name: String,
        /// The realm it is confined to.
        realm: Option<Realm>,
    },
    /// `GRANT` or `DENY`.
    Grant(Grant),
    /// `GRANT ROLE … TO USER …`.
    Binding {
        /// The identity's issuer.
        issuer: String,
        /// The identity's subject.
        subject: String,
        /// The role.
        role: String,
        /// The realm the role belongs to; `None` — a role of the whole
        /// server, or a built-in one.
        realm: Option<Realm>,
    },
    /// A binding as a release before role names were scoped to realms wrote
    /// it: the role by its name alone, which was then unique. Read, never
    /// written — a boot rewrites each as a [`CatalogueRow::Binding`] naming
    /// the realm of the role its name resolves to.
    LegacyBinding {
        /// The identity's issuer.
        issuer: String,
        /// The identity's subject.
        subject: String,
        /// The role's name.
        role: String,
    },
    /// `BIND ORG`.
    Org {
        /// The issuer; empty for every trusted issuer.
        issuer: String,
        /// The organisation id.
        org: String,
        /// Its realm.
        realm: Realm,
    },
    /// `REVOKE SESSIONS FOR USER …`.
    Revocation {
        /// The identity's issuer.
        issuer: String,
        /// The identity's subject.
        subject: String,
        /// Sessions authenticated at or before this moment are refused.
        at_ms: u64,
    },
    /// A dual-control request awaiting its second principal.
    Request(PendingRequest),
    /// `CREATE NAMESPACE`: a namespace the registry serves — a system
    /// corpus (`owner` none) or an overlay of one realm. Not policy: the
    /// server replays it into the registry.
    Namespace {
        /// The namespace.
        ns: engram_key::Namespace,
        /// The realm whose overlay it is; `None` for a system corpus.
        owner: Option<Realm>,
    },
    /// `CREATE COLUMN KEY` (§6.5): a named column key of one graph, and its
    /// generations in the key ring, oldest first — the last is current.
    ColumnKey {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The key's name within the graph.
        name: String,
        /// Its key-ring generations, oldest first.
        generations: Vec<u32>,
    },
    /// `ALTER PROPERTY … ENCRYPT`: a property of one graph encrypted under a
    /// named column key. Policy, not a secret: it says a column is encrypted
    /// and how, never with what bytes.
    EncryptedProperty {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The property.
        property: String,
        /// `SEARCHABLE` rather than `RANDOMIZED`.
        searchable: bool,
        /// The column key's name.
        key: String,
        /// Each statement returning it decrypted is audited.
        audit_reads: bool,
        /// Encrypting, encrypted, shredded or being decrypted (remediation
        /// plan H13).
        state: ColumnPhase,
    },
    /// `ROTATE COLUMN KEY … RESEAL` (remediation plan NEW-7): a column key's
    /// reseal, written with each batch it rewrites and removed once its old
    /// generations are destroyed — what a boot resumes.
    ColumnReseal {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The column key's name within the graph.
        name: String,
        /// The generations being retired, oldest first.
        from: Vec<u32>,
        /// The generation every value is rewritten under.
        to: u32,
        /// How many values have been rewritten.
        cursor: u64,
        /// Rewriting, or done and its old generations retired.
        state: ResealPhase,
    },
    /// `SET LEGAL HOLD ON REALM r` (remediation plan M35): a realm whose
    /// audit records the trail keeps past their retention. Not policy: the
    /// server hands it to the audit trail at every boot, before the trail's
    /// first rotation.
    LegalHold {
        /// The realm.
        realm: Realm,
        /// When the hold was placed.
        since_ms: u64,
    },
}

/// Why a row did not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueError {
    /// A format this build does not read.
    UnknownVersion(u8),
    /// The row is not of a catalogue KIND.
    UnknownKind(u8),
    /// The bytes are not a row: what was being read when they ran out or
    /// made no sense.
    Malformed(&'static str),
    /// A grant or a deny of a right that came after this version: the
    /// right's number, and the role it is to.
    UnknownRight(u8, String),
}

impl std::fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CatalogueError::UnknownVersion(v) => write!(f, "catalogue row format {v} is not one this build reads"),
            CatalogueError::UnknownKind(k) => write!(f, "KIND 0x{k:02X} is not a catalogue row"),
            CatalogueError::Malformed(what) => write!(f, "a catalogue row is malformed at {what}"),
            CatalogueError::UnknownRight(n, role) => {
                write!(f, "a grant or a deny of right number {n}, which this version does not know, to role {role:?}")
            }
        }
    }
}

impl std::error::Error for CatalogueError {}

/// Every KIND a catalogue row is stored under, in the order a boot applies
/// them: roles before the grants and bindings that name them.
pub const CATALOGUE_KINDS: [Kind; 10] = [
    Kind::NAMESPACE_DECL,
    Kind::ROLE_DEF,
    Kind::GRANT,
    Kind::LATER_GRANT,
    Kind::SUBJECT_ROLE,
    Kind::ORG_BINDING,
    Kind::SUBJECT_REVOCATION,
    Kind::ADMIN_REQUEST,
    Kind::ENCRYPTED_PROPERTY,
    Kind::LEGAL_HOLD,
];

/// Under [`Kind::ENCRYPTED_PROPERTY`], which fact a row is: the column keys
/// and the encrypted properties share the KIND the milestone reserved for
/// column policy.
const COLUMN_KEY_ROW: u8 = 1;
const ENCRYPTED_PROPERTY_ROW: u8 = 2;
/// An encrypted property with its [`ColumnPhase`] — the form every row is
/// written in now. A row of the older form, which carries none, was written
/// only once its backfill had run, and reads as `Active`. The identity keeps
/// [`ENCRYPTED_PROPERTY_ROW`], so a change of state replaces the row.
const ENCRYPTED_PROPERTY_STATE_ROW: u8 = 3;
/// A column key's reseal.
const COLUMN_RESEAL_ROW: u8 = 4;

fn phase_byte(p: ColumnPhase) -> u8 {
    match p {
        ColumnPhase::Active => 0,
        ColumnPhase::Pending => 1,
        ColumnPhase::Shredded => 2,
        ColumnPhase::Decrypting => 3,
    }
}

impl CatalogueRow {
    /// The KIND the row is stored under.
    pub fn kind(&self) -> Kind {
        match self {
            CatalogueRow::Role { .. } => Kind::ROLE_DEF,
            CatalogueRow::Grant(g) if is_later_right(g.action()) => Kind::LATER_GRANT,
            CatalogueRow::Grant(_) => Kind::GRANT,
            CatalogueRow::Binding { .. } | CatalogueRow::LegacyBinding { .. } => Kind::SUBJECT_ROLE,
            CatalogueRow::Org { .. } => Kind::ORG_BINDING,
            CatalogueRow::Revocation { .. } => Kind::SUBJECT_REVOCATION,
            CatalogueRow::Request(_) => Kind::ADMIN_REQUEST,
            CatalogueRow::Namespace { .. } => Kind::NAMESPACE_DECL,
            CatalogueRow::ColumnKey { .. }
            | CatalogueRow::EncryptedProperty { .. }
            | CatalogueRow::ColumnReseal { .. } => Kind::ENCRYPTED_PROPERTY,
            CatalogueRow::LegalHold { .. } => Kind::LEGAL_HOLD,
        }
    }

    /// What makes two rows the same fact: the row's key is a hash of this.
    /// A grant's provenance is not part of it — granting one thing twice is
    /// one grant — and a revocation's moment is not either, so a later one
    /// replaces an earlier. A role, and a binding of one, is its realm's: two
    /// realms' roles of one name are two facts. A role of the whole server
    /// keeps the identity it had before role names were scoped to realms, and
    /// so does a binding of one. A tenant's overlay namespace is its realm's
    /// too, since one number is declared for any number of realms; a system
    /// corpus keeps the identity it had, its number alone.
    pub fn identity(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        match self {
            CatalogueRow::Role { name, realm } => {
                w.str(name);
                if let Some(r) = realm {
                    w.u32(r.0);
                }
            }
            CatalogueRow::Grant(g) => encode_grant(&mut w, g, false),
            CatalogueRow::Binding {
                issuer,
                subject,
                role,
                realm,
            } => {
                w.str(issuer);
                w.str(subject);
                w.str(role);
                if let Some(r) = realm {
                    w.u32(r.0);
                }
            }
            CatalogueRow::LegacyBinding { issuer, subject, role } => {
                w.str(issuer);
                w.str(subject);
                w.str(role);
            }
            CatalogueRow::Org { issuer, org, .. } => {
                w.str(issuer);
                w.str(org);
            }
            CatalogueRow::Revocation {
                issuer, subject, ..
            } => {
                w.str(issuer);
                w.str(subject);
            }
            CatalogueRow::Request(r) => w.str(&r.id),
            CatalogueRow::Namespace { ns, owner } => {
                w.u32(ns.0);
                if let Some(r) = owner {
                    w.u32(r.0);
                }
            }
            CatalogueRow::ColumnKey { realm, ns, name, .. } => {
                w.u8(COLUMN_KEY_ROW);
                w.u32(realm.0);
                w.u32(ns.0);
                w.str(name);
            }
            CatalogueRow::EncryptedProperty {
                realm, ns, property, ..
            } => {
                w.u8(ENCRYPTED_PROPERTY_ROW);
                w.u32(realm.0);
                w.u32(ns.0);
                w.str(property);
            }
            CatalogueRow::ColumnReseal { realm, ns, name, .. } => {
                w.u8(COLUMN_RESEAL_ROW);
                w.u32(realm.0);
                w.u32(ns.0);
                w.str(name);
            }
            CatalogueRow::LegalHold { realm, .. } => w.u32(realm.0),
        }
        w.0
    }

    /// The identity an earlier build keyed this row's fact by, where it is
    /// not [`CatalogueRow::identity`]: a realm's role, which a build before
    /// role names were scoped to realms keyed by its name alone — the
    /// identity a role of the whole server still has — and a tenant's
    /// overlay namespace, which a build before this one keyed by its number
    /// alone, as a system corpus still is. `None` for every other row, whose
    /// identity has not changed. A store that settles its rows under the key
    /// a statement computes needs it to know such a row for what it is.
    pub fn legacy_identity(&self) -> Option<Vec<u8>> {
        match self {
            CatalogueRow::Role { name, realm: Some(_) } => Some(
                CatalogueRow::Role {
                    name: name.clone(),
                    realm: None,
                }
                .identity(),
            ),
            CatalogueRow::Namespace { ns, owner: Some(_) } => {
                Some(CatalogueRow::Namespace { ns: *ns, owner: None }.identity())
            }
            _ => None,
        }
    }

    /// The row's stored value. A legacy binding's is the form its release
    /// wrote.
    pub fn encode(&self) -> Vec<u8> {
        let version = match self {
            CatalogueRow::Binding { .. } => BINDING_VERSION,
            _ => VERSION,
        };
        let mut w = Writer(vec![version]);
        match self {
            CatalogueRow::Role { name, realm } => {
                w.str(name);
                w.opt_u32(realm.map(|r| r.0));
            }
            CatalogueRow::Grant(g) => encode_grant(&mut w, g, true),
            CatalogueRow::Binding {
                issuer,
                subject,
                role,
                realm,
            } => {
                w.str(issuer);
                w.str(subject);
                w.str(role);
                w.opt_u32(realm.map(|r| r.0));
            }
            CatalogueRow::LegacyBinding { issuer, subject, role } => {
                w.str(issuer);
                w.str(subject);
                w.str(role);
            }
            CatalogueRow::Org { issuer, org, realm } => {
                w.str(issuer);
                w.str(org);
                w.u32(realm.0);
            }
            CatalogueRow::Revocation {
                issuer,
                subject,
                at_ms,
            } => {
                w.str(issuer);
                w.str(subject);
                w.u64(*at_ms);
            }
            CatalogueRow::Namespace { ns, owner } => {
                w.u32(ns.0);
                w.opt_u32(owner.map(|r| r.0));
            }
            CatalogueRow::Request(r) => {
                w.str(&r.id);
                match &r.op {
                    RequestOp::DestroyKeys(realm) => {
                        w.u8(1);
                        w.u32(realm.0);
                    }
                    RequestOp::UnbindKeys(realm) => {
                        w.u8(2);
                        w.u32(realm.0);
                    }
                    RequestOp::DropColumnKey { realm, ns, name } => {
                        w.u8(3);
                        w.u32(realm.0);
                        w.u32(ns.0);
                        w.str(name);
                    }
                    RequestOp::DecryptProperty { realm, ns, property } => {
                        w.u8(4);
                        w.u32(realm.0);
                        w.u32(ns.0);
                        w.str(property);
                    }
                    RequestOp::RebindKeys { realm, custodian } => {
                        w.u8(5);
                        w.u32(realm.0);
                        w.str(custodian);
                    }
                    RequestOp::BindOrg { issuer, org, realm } => {
                        w.u8(6);
                        w.str(issuer);
                        w.str(org);
                        w.u32(realm.0);
                    }
                    RequestOp::NoAuditReads { realm, ns, property } => {
                        w.u8(7);
                        w.u32(realm.0);
                        w.u32(ns.0);
                        w.str(property);
                    }
                    RequestOp::UnbindOrg { issuer, org, realm } => {
                        w.u8(8);
                        w.str(issuer);
                        w.str(org);
                        w.u32(realm.0);
                    }
                    RequestOp::DropNamespace { realm, ns } => {
                        w.u8(9);
                        w.u32(realm.0);
                        w.u32(ns.0);
                    }
                    RequestOp::ResealColumnKey { realm, ns, name } => {
                        w.u8(10);
                        w.u32(realm.0);
                        w.u32(ns.0);
                        w.str(name);
                    }
                    RequestOp::DropRealm(realm) => {
                        w.u8(11);
                        w.u32(realm.0);
                    }
                    RequestOp::ReleaseLegalHold(realm) => {
                        w.u8(12);
                        w.u32(realm.0);
                    }
                    RequestOp::EraseSubject { issuer, subject } => {
                        w.u8(13);
                        w.str(issuer);
                        w.str(subject);
                    }
                }
                w.str(&r.requester.0);
                w.str(&r.requester.1);
                w.u64(r.created_ms);
                w.u64(r.expires_ms);
            }
            CatalogueRow::ColumnKey {
                realm,
                ns,
                name,
                generations,
            } => {
                w.u8(COLUMN_KEY_ROW);
                w.u32(realm.0);
                w.u32(ns.0);
                w.str(name);
                w.u32(generations.len() as u32);
                for g in generations {
                    w.u32(*g);
                }
            }
            CatalogueRow::EncryptedProperty {
                realm,
                ns,
                property,
                searchable,
                key,
                audit_reads,
                state,
            } => {
                w.u8(ENCRYPTED_PROPERTY_STATE_ROW);
                w.u32(realm.0);
                w.u32(ns.0);
                w.str(property);
                w.u8(u8::from(*searchable));
                w.str(key);
                w.u8(u8::from(*audit_reads));
                w.u8(phase_byte(*state));
            }
            CatalogueRow::ColumnReseal {
                realm,
                ns,
                name,
                from,
                to,
                cursor,
                state,
            } => {
                w.u8(COLUMN_RESEAL_ROW);
                w.u32(realm.0);
                w.u32(ns.0);
                w.str(name);
                w.u32(from.len() as u32);
                for g in from {
                    w.u32(*g);
                }
                w.u32(*to);
                w.u64(*cursor);
                w.u8(match state {
                    ResealPhase::Resealing => 0,
                    ResealPhase::Retired => 1,
                });
            }
            CatalogueRow::LegalHold { realm, since_ms } => {
                w.u32(realm.0);
                w.u64(*since_ms);
            }
        }
        w.0
    }

    /// A row stored under `kind`, from its value.
    pub fn decode(kind: Kind, bytes: &[u8]) -> Result<CatalogueRow, CatalogueError> {
        let mut r = Reader(bytes);
        let v = r.u8("the version")?;
        let known = v == VERSION || (v == BINDING_VERSION && kind == Kind::SUBJECT_ROLE);
        if !known {
            return Err(CatalogueError::UnknownVersion(v));
        }
        let row = match kind {
            Kind::ROLE_DEF => CatalogueRow::Role {
                name: r.str("a role name")?,
                realm: r.opt_u32("a role's realm")?.map(Realm),
            },
            // Each under its own KIND, or a version that reads the one alone
            // would meet a right it does not know.
            Kind::GRANT | Kind::LATER_GRANT => match decode_grant(&mut r) {
                Ok(g) if is_later_right(g.action()) == (kind == Kind::LATER_GRANT) => CatalogueRow::Grant(g),
                Err(e) if kind == Kind::LATER_GRANT || !matches!(e, CatalogueError::UnknownRight(..)) => return Err(e),
                _ => return Err(CatalogueError::Malformed("a grant's action")),
            },
            Kind::SUBJECT_ROLE if v == BINDING_VERSION => CatalogueRow::Binding {
                issuer: r.str("a binding's issuer")?,
                subject: r.str("a binding's subject")?,
                role: r.str("a binding's role")?,
                realm: r.opt_u32("a binding's realm")?.map(Realm),
            },
            Kind::SUBJECT_ROLE => CatalogueRow::LegacyBinding {
                issuer: r.str("a binding's issuer")?,
                subject: r.str("a binding's subject")?,
                role: r.str("a binding's role")?,
            },
            Kind::ORG_BINDING => CatalogueRow::Org {
                issuer: r.str("an organisation's issuer")?,
                org: r.str("an organisation id")?,
                realm: Realm(r.u32("an organisation's realm")?),
            },
            Kind::SUBJECT_REVOCATION => CatalogueRow::Revocation {
                issuer: r.str("a revocation's issuer")?,
                subject: r.str("a revocation's subject")?,
                at_ms: r.u64("a revocation's moment")?,
            },
            Kind::NAMESPACE_DECL => CatalogueRow::Namespace {
                ns: engram_key::Namespace(r.u32("a namespace")?),
                owner: r.opt_u32("a namespace's owner")?.map(Realm),
            },
            Kind::ADMIN_REQUEST => {
                let id = r.str("a request id")?;
                let op = match r.u8("a request's operation")? {
                    1 => RequestOp::DestroyKeys(Realm(r.u32("a request's realm")?)),
                    2 => RequestOp::UnbindKeys(Realm(r.u32("a request's realm")?)),
                    3 => RequestOp::DropColumnKey {
                        realm: Realm(r.u32("a request's realm")?),
                        ns: engram_key::Namespace(r.u32("a request's namespace")?),
                        name: r.str("a request's column key")?,
                    },
                    4 => RequestOp::DecryptProperty {
                        realm: Realm(r.u32("a request's realm")?),
                        ns: engram_key::Namespace(r.u32("a request's namespace")?),
                        property: r.str("a request's property")?,
                    },
                    5 => RequestOp::RebindKeys {
                        realm: Realm(r.u32("a request's realm")?),
                        custodian: r.str("a request's customer-held key")?,
                    },
                    6 => RequestOp::BindOrg {
                        issuer: r.str("a request's issuer")?,
                        org: r.str("a request's organisation")?,
                        realm: Realm(r.u32("a request's realm")?),
                    },
                    7 => RequestOp::NoAuditReads {
                        realm: Realm(r.u32("a request's realm")?),
                        ns: engram_key::Namespace(r.u32("a request's namespace")?),
                        property: r.str("a request's property")?,
                    },
                    8 => RequestOp::UnbindOrg {
                        issuer: r.str("a request's issuer")?,
                        org: r.str("a request's organisation")?,
                        realm: Realm(r.u32("a request's realm")?),
                    },
                    9 => RequestOp::DropNamespace {
                        realm: Realm(r.u32("a request's realm")?),
                        ns: engram_key::Namespace(r.u32("a request's namespace")?),
                    },
                    10 => RequestOp::ResealColumnKey {
                        realm: Realm(r.u32("a request's realm")?),
                        ns: engram_key::Namespace(r.u32("a request's namespace")?),
                        name: r.str("a request's column key")?,
                    },
                    11 => RequestOp::DropRealm(Realm(r.u32("a request's realm")?)),
                    12 => RequestOp::ReleaseLegalHold(Realm(r.u32("a request's realm")?)),
                    13 => RequestOp::EraseSubject {
                        issuer: r.str("a request's issuer")?,
                        subject: r.str("a request's subject")?,
                    },
                    _ => return Err(CatalogueError::Malformed("a request's operation")),
                };
                CatalogueRow::Request(PendingRequest {
                    id,
                    op,
                    requester: (r.str("a requester's issuer")?, r.str("a requester's subject")?),
                    created_ms: r.u64("a request's creation")?,
                    expires_ms: r.u64("a request's expiry")?,
                })
            }
            Kind::ENCRYPTED_PROPERTY => {
                let what = r.u8("a column row's type")?;
                let realm = Realm(r.u32("a column row's realm")?);
                let ns = engram_key::Namespace(r.u32("a column row's namespace")?);
                match what {
                    COLUMN_KEY_ROW => {
                        let name = r.str("a column key's name")?;
                        let n = r.u32("a column key's generations")? as usize;
                        // Past the most while a reseal runs — the generation
                        // it rewrites under, and one more for each beginning
                        // again after a restore closed that one.
                        if n > MAX_RESEAL_GENERATIONS {
                            return Err(CatalogueError::Malformed("a column key's generations"));
                        }
                        let generations =
                            (0..n).map(|_| r.u32("a column key generation")).collect::<Result<_, _>>()?;
                        CatalogueRow::ColumnKey {
                            realm,
                            ns,
                            name,
                            generations,
                        }
                    }
                    ENCRYPTED_PROPERTY_ROW | ENCRYPTED_PROPERTY_STATE_ROW => CatalogueRow::EncryptedProperty {
                        realm,
                        ns,
                        property: r.str("an encrypted property")?,
                        searchable: r.bool("an encrypted property's mode")?,
                        key: r.str("an encrypted property's key")?,
                        audit_reads: r.bool("an encrypted property's auditing")?,
                        state: if what == ENCRYPTED_PROPERTY_ROW {
                            ColumnPhase::Active
                        } else {
                            match r.u8("an encrypted property's state")? {
                                0 => ColumnPhase::Active,
                                1 => ColumnPhase::Pending,
                                2 => ColumnPhase::Shredded,
                                3 => ColumnPhase::Decrypting,
                                _ => return Err(CatalogueError::Malformed("an encrypted property's state")),
                            }
                        },
                    },
                    COLUMN_RESEAL_ROW => {
                        let name = r.str("a reseal's column key")?;
                        let n = r.u32("a reseal's generations")? as usize;
                        // Every generation a reseal retires, begun again over
                        // a key holding the most a reseal holds.
                        if n > MAX_RESEAL_GENERATIONS {
                            return Err(CatalogueError::Malformed("a reseal's generations"));
                        }
                        let from = (0..n).map(|_| r.u32("a reseal's generation")).collect::<Result<_, _>>()?;
                        CatalogueRow::ColumnReseal {
                            realm,
                            ns,
                            name,
                            from,
                            to: r.u32("a reseal's new generation")?,
                            cursor: r.u64("a reseal's cursor")?,
                            state: match r.u8("a reseal's state")? {
                                0 => ResealPhase::Resealing,
                                1 => ResealPhase::Retired,
                                _ => return Err(CatalogueError::Malformed("a reseal's state")),
                            },
                        }
                    }
                    _ => return Err(CatalogueError::Malformed("a column row's type")),
                }
            }
            Kind::LEGAL_HOLD => CatalogueRow::LegalHold {
                realm: Realm(r.u32("a legal hold's realm")?),
                since_ms: r.u64("a legal hold's moment")?,
            },
            other => return Err(CatalogueError::UnknownKind(other.byte())),
        };
        if !r.0.is_empty() {
            return Err(CatalogueError::Malformed("trailing bytes"));
        }
        Ok(row)
    }
}

impl PolicySnapshot {
    /// Apply one catalogue row. A request, a namespace and a legal hold are
    /// not policy, and apply as nothing.
    pub fn apply(&mut self, row: &CatalogueRow) -> Result<(), PolicyError> {
        match row {
            CatalogueRow::Role { name, realm } => self.declare_role(name, *realm),
            CatalogueRow::Grant(g) => self.grant(g.clone()),
            CatalogueRow::Binding {
                issuer,
                subject,
                role,
                realm,
            } => self.bind_in(issuer, subject, *realm, role),
            CatalogueRow::LegacyBinding { issuer, subject, role } => self.bind(issuer, subject, role),
            CatalogueRow::Org { issuer, org, realm } => self.bind_org(issuer, org, *realm),
            CatalogueRow::Revocation {
                issuer,
                subject,
                at_ms,
            } => {
                self.revoke_sessions(issuer, subject, *at_ms);
                Ok(())
            }
            CatalogueRow::Request(_) | CatalogueRow::Namespace { .. } | CatalogueRow::LegalHold { .. } => Ok(()),
            CatalogueRow::ColumnKey {
                realm,
                ns,
                name,
                generations,
            } => {
                self.set_column_key(*realm, *ns, name, generations.clone());
                Ok(())
            }
            CatalogueRow::EncryptedProperty {
                realm,
                ns,
                property,
                searchable,
                key,
                audit_reads,
                state,
            } => self.encrypt_property(
                *realm,
                *ns,
                property,
                crate::policy::EncryptedColumn {
                    searchable: *searchable,
                    key: key.clone(),
                    audit_reads: *audit_reads,
                    state: *state,
                },
            ),
            CatalogueRow::ColumnReseal {
                realm,
                ns,
                name,
                from,
                to,
                cursor,
                state,
            } => {
                self.set_column_reseal(
                    *realm,
                    *ns,
                    name,
                    Some(ColumnReseal {
                        from: from.clone(),
                        to: *to,
                        cursor: *cursor,
                        state: *state,
                    }),
                );
                Ok(())
            }
        }
    }
}

/// The most generations one column key keeps: each `ROTATE COLUMN KEY` adds
/// one, and every one of them is asked when an equality is looked up. A
/// rotation without `RESEAL` stops one short of it. A reseal adds the
/// generation it rewrites under, so while it runs the key holds up to one
/// more than this, and one more again each time a restored key table closes
/// the generation it rewrites under and it is begun again beside it, up to
/// [`MAX_RESEAL_GENERATIONS`]; the reseal brings it back to one.
pub const MAX_COLUMN_GENERATIONS: usize = 64;

/// The most generations a column key holds while its reseal runs, and the
/// most a reseal retires (L-1532): the most a key keeps, and as many again
/// for a reseal begun again after that many restores, each closing the
/// generation it was rewriting under before it finished. Every one of them
/// is asked when an equality is looked up while the reseal runs. Past it a
/// reseal is not begun again; it was two past the most, and a third restore
/// left the key sealing nothing until it was dropped.
pub const MAX_RESEAL_GENERATIONS: usize = 2 * MAX_COLUMN_GENERATIONS;

// ─── Dual control ───────────────────────────────────────────────────────────

/// An irreversible operation, awaiting approval (§4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestOp {
    /// `DESTROY KEYS FOR REALM n` — the tenant shred.
    DestroyKeys(Realm),
    /// `UNBIND REALM n KEYS` — a tenant's keys taken back from the key it
    /// holds, which ends the tenant's power to take its realm offline.
    UnbindKeys(Realm),
    /// `DROP COLUMN KEY name ON GRAPH r/n CASCADE` — the per-column shred:
    /// every value under the key becomes unreadable, everywhere.
    DropColumnKey {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The column key.
        name: String,
    },
    /// `ALTER PROPERTY p ON GRAPH r/n DECRYPT FORCE` — a column returned to
    /// plaintext, which is a disclosure of every value in it.
    DecryptProperty {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The property.
        property: String,
    },
    /// `BIND REALM n KEYS TO 'name'` for a realm another customer-held key
    /// holds — which ends that key's power over the realm, as `UNBIND` does
    /// (remediation plan M11).
    RebindKeys {
        /// The realm.
        realm: Realm,
        /// The customer-held key it moves to, as `[[keys.tenant]]` names it.
        custodian: String,
    },
    /// `BIND ORG 'id' [ISSUER 'i'] TO REALM n` — which realm every member of
    /// an organisation reads, including, for an organisation the operator
    /// lists, its server administrators (remediation plan M13).
    BindOrg {
        /// The issuer; empty for every trusted issuer.
        issuer: String,
        /// The organisation id.
        org: String,
        /// The realm.
        realm: Realm,
    },
    /// `ALTER PROPERTY p ON GRAPH r/n NO AUDIT READS` — reads of an encrypted
    /// column taken off the record (remediation plan M12).
    NoAuditReads {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The property.
        property: String,
    },
    /// `UNBIND ORG 'id' ISSUER 'i'` where the organisation's binding for
    /// every issuer puts it in another realm: an issuer's own binding wins
    /// over that one, so taking it away moves the organisation's members, as
    /// a `BIND ORG` does (remediation plan M13).
    UnbindOrg {
        /// The issuer whose binding goes.
        issuer: String,
        /// The organisation id.
        org: String,
        /// The realm the organisation's members move to.
        realm: Realm,
    },
    /// `DROP NAMESPACE n FOR REALM r` — one namespace's crypto-shred
    /// (remediation plan NEW-3): its keys are destroyed, and nothing it
    /// sealed opens again.
    DropNamespace {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
    },
    /// `ROTATE COLUMN KEY name ON GRAPH r/n RESEAL` (remediation plan
    /// NEW-7): every value rewritten under a new generation, and the older
    /// ones destroyed — whatever a copy taken before still holds under them
    /// opens for no one.
    ResealColumnKey {
        /// The realm.
        realm: Realm,
        /// The namespace.
        ns: engram_key::Namespace,
        /// The column key.
        name: String,
    },
    /// `DROP REALM n` — the tenant retired whole: its keys destroyed, as
    /// `DESTROY KEYS` destroys them, and the namespaces declared for it by
    /// statement, with its graphs' column catalogue, gone.
    DropRealm(Realm),
    /// `RELEASE LEGAL HOLD ON REALM n` (remediation plan M35): after it, the
    /// audit trail's next rotation drops what the hold kept past its
    /// retention, and nothing brings that back.
    ReleaseLegalHold(Realm),
    /// `ERASE SUBJECT 'sub@iss'` (remediation plan M35): the subject's
    /// pseudonyms stop resolving in every realm of the audit trail, and
    /// nothing links them to it again.
    EraseSubject {
        /// The issuer that vouches for the subject.
        issuer: String,
        /// The subject.
        subject: String,
    },
}

impl RequestOp {
    /// The rights, any one of which the requester held and the approver must
    /// hold too: a key administrator's, a security administrator's for an
    /// organisation's realm and a column's record of reads, or — for one
    /// graph's columns — that realm's own administrator's.
    pub fn rights(&self) -> Vec<AdminRight> {
        match self {
            RequestOp::DestroyKeys(_) | RequestOp::DropNamespace { .. } | RequestOp::DropRealm(_) => {
                vec![AdminRight::ManageKeys]
            }
            RequestOp::UnbindKeys(_) | RequestOp::RebindKeys { .. } => vec![AdminRight::BindCustodian],
            RequestOp::BindOrg { .. } | RequestOp::UnbindOrg { .. } => vec![AdminRight::ManageOrgBindings],
            RequestOp::NoAuditReads { .. } => vec![AdminRight::ManageGrants],
            RequestOp::ReleaseLegalHold(_) => vec![AdminRight::ManageLegalHolds],
            RequestOp::EraseSubject { .. } => vec![AdminRight::EraseSubjects],
            RequestOp::DropColumnKey { realm, .. }
            | RequestOp::DecryptProperty { realm, .. }
            | RequestOp::ResealColumnKey { realm, .. } => {
                vec![AdminRight::ManageKeys, AdminRight::TenantSchema(*realm)]
            }
        }
    }

    /// The realm the operation acts on.
    pub fn realm(&self) -> Realm {
        match self {
            RequestOp::DestroyKeys(r)
            | RequestOp::UnbindKeys(r)
            | RequestOp::DropRealm(r)
            | RequestOp::ReleaseLegalHold(r) => *r,
            // A subject is erased from every realm, and the server's own
            // records are filed under the system realm.
            RequestOp::EraseSubject { .. } => crate::model::SYSTEM_REALM,
            RequestOp::DropColumnKey { realm, .. }
            | RequestOp::DecryptProperty { realm, .. }
            | RequestOp::RebindKeys { realm, .. }
            | RequestOp::BindOrg { realm, .. }
            | RequestOp::UnbindOrg { realm, .. }
            | RequestOp::NoAuditReads { realm, .. }
            | RequestOp::DropNamespace { realm, .. }
            | RequestOp::ResealColumnKey { realm, .. } => *realm,
        }
    }

    /// What the operation is, in the words of the statement that asked.
    pub fn describe(&self) -> String {
        match self {
            RequestOp::DestroyKeys(r) => format!("DESTROY KEYS FOR REALM {}", r.0),
            RequestOp::UnbindKeys(r) => format!("UNBIND REALM {} KEYS", r.0),
            RequestOp::DropColumnKey { realm, ns, name } => {
                format!("DROP COLUMN KEY {name} ON GRAPH {}/{} CASCADE", realm.0, ns.0)
            }
            RequestOp::DecryptProperty { realm, ns, property } => {
                format!("ALTER PROPERTY {property} ON GRAPH {}/{} DECRYPT FORCE", realm.0, ns.0)
            }
            RequestOp::RebindKeys { realm, custodian } => format!("BIND REALM {} KEYS TO '{custodian}'", realm.0),
            RequestOp::BindOrg { issuer, org, realm } if issuer.is_empty() => {
                format!("BIND ORG '{org}' TO REALM {}", realm.0)
            }
            RequestOp::BindOrg { issuer, org, realm } => format!("BIND ORG '{org}' ISSUER '{issuer}' TO REALM {}", realm.0),
            RequestOp::NoAuditReads { realm, ns, property } => {
                format!("ALTER PROPERTY {property} ON GRAPH {}/{} NO AUDIT READS", realm.0, ns.0)
            }
            RequestOp::UnbindOrg { issuer, org, .. } if issuer.is_empty() => format!("UNBIND ORG '{org}'"),
            RequestOp::UnbindOrg { issuer, org, .. } => format!("UNBIND ORG '{org}' ISSUER '{issuer}'"),
            RequestOp::DropNamespace { realm, ns } => format!("DROP NAMESPACE {} FOR REALM {}", ns.0, realm.0),
            RequestOp::ResealColumnKey { realm, ns, name } => {
                format!("ROTATE COLUMN KEY {name} ON GRAPH {}/{} RESEAL", realm.0, ns.0)
            }
            RequestOp::DropRealm(r) => format!("DROP REALM {}", r.0),
            RequestOp::ReleaseLegalHold(r) => format!("RELEASE LEGAL HOLD ON REALM {}", r.0),
            RequestOp::EraseSubject { issuer, subject } => format!("ERASE SUBJECT '{subject}' ISSUER '{issuer}'"),
        }
    }

    /// What the operation is on the audit record: [`RequestOp::describe`],
    /// but for an erasure, whose subject a record would keep in its sealed
    /// text for good — after the erasure, too. An erasure's record names no
    /// subject; the pseudonyms it unlinks are recorded by the trail.
    pub fn recorded(&self) -> String {
        match self {
            RequestOp::EraseSubject { .. } => "ERASE SUBJECT".into(),
            op => op.describe(),
        }
    }
}

/// A request one principal made and a second must approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequest {
    /// Its id, which `APPROVE REQUEST` names.
    pub id: String,
    /// What it will do.
    pub op: RequestOp,
    /// Who asked: `(issuer, subject)`.
    pub requester: (String, String),
    /// When.
    pub created_ms: u64,
    /// When it lapses unapproved.
    pub expires_ms: u64,
}

/// Why an approval was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    /// The request lapsed before it was approved.
    Expired,
    /// The approver is the requester — under any issuer: one person holding
    /// two identities is still one person, and the same subject from a
    /// second issuer is the likeliest shape of that.
    SamePrincipal,
}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApprovalError::Expired => f.write_str("the request expired before it was approved"),
            ApprovalError::SamePrincipal => f.write_str(
                "a request is approved by a second principal, never by the one who made it",
            ),
        }
    }
}

impl std::error::Error for ApprovalError {}

impl PendingRequest {
    /// Whether it has lapsed at `now_ms`.
    pub fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_ms
    }

    /// Whether `approver` may approve it at `now_ms`. Whether the approver
    /// holds one of [`RequestOp::rights`] is the caller's question: this is the rule
    /// that two people act, not one.
    pub fn check_approver(&self, approver: &Principal, now_ms: u64) -> Result<(), ApprovalError> {
        if self.expired(now_ms) {
            return Err(ApprovalError::Expired);
        }
        if approver.subject().eq_ignore_ascii_case(&self.requester.1) {
            return Err(ApprovalError::SamePrincipal);
        }
        Ok(())
    }
}

// ─── The codec ──────────────────────────────────────────────────────────────

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn opt_u32(&mut self, v: Option<u32>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.u32(v);
            }
            None => self.u8(0),
        }
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(v) => {
                self.u8(1);
                self.u64(v);
            }
            None => self.u8(0),
        }
    }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
    }
    fn set(&mut self, s: &std::collections::BTreeSet<String>) {
        self.u32(s.len() as u32);
        for v in s {
            self.str(v);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize, what: &'static str) -> Result<&[u8], CatalogueError> {
        if self.0.len() < n {
            return Err(CatalogueError::Malformed(what));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self, what: &'static str) -> Result<u8, CatalogueError> {
        Ok(self.take(1, what)?[0])
    }
    fn u32(&mut self, what: &'static str) -> Result<u32, CatalogueError> {
        let b = self.take(4, what)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self, what: &'static str) -> Result<u64, CatalogueError> {
        let b = self.take(8, what)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }
    fn bool(&mut self, what: &'static str) -> Result<bool, CatalogueError> {
        match self.u8(what)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CatalogueError::Malformed(what)),
        }
    }
    fn opt_u32(&mut self, what: &'static str) -> Result<Option<u32>, CatalogueError> {
        match self.u8(what)? {
            0 => Ok(None),
            1 => Ok(Some(self.u32(what)?)),
            _ => Err(CatalogueError::Malformed(what)),
        }
    }
    fn opt_u64(&mut self, what: &'static str) -> Result<Option<u64>, CatalogueError> {
        match self.u8(what)? {
            0 => Ok(None),
            1 => Ok(Some(self.u64(what)?)),
            _ => Err(CatalogueError::Malformed(what)),
        }
    }
    fn str(&mut self, what: &'static str) -> Result<String, CatalogueError> {
        let n = self.u32(what)? as usize;
        if n > MAX_ROW_STRING {
            return Err(CatalogueError::Malformed(what));
        }
        String::from_utf8(self.take(n, what)?.to_vec()).map_err(|_| CatalogueError::Malformed(what))
    }
    fn set(&mut self, what: &'static str) -> Result<std::collections::BTreeSet<String>, CatalogueError> {
        let n = self.u32(what)? as usize;
        if n > MAX_CONDITION_VALUES {
            return Err(CatalogueError::Malformed(what));
        }
        (0..n).map(|_| self.str(what)).collect()
    }
}

fn effect_code(e: Effect) -> u8 {
    match e {
        Effect::Allow => 1,
        Effect::Deny => 2,
    }
}

/// The rights the first version with a catalogue knew, whose grants every
/// version reads under [`Kind::GRANT`]. A right after them is stored under
/// [`Kind::LATER_GRANT`]; it is written at the end of [`Action::ALL`], since
/// its place there is its number, and there is nothing more to do for it.
const EARLIER_RIGHTS: u8 = 11;

/// Whether `a`'s grants are stored under [`Kind::LATER_GRANT`].
pub fn is_later_right(a: Action) -> bool {
    right_number(a) > EARLIER_RIGHTS
}

/// The number a grant of `a` is stored with.
pub fn right_number(a: Action) -> u8 {
    Action::ALL
        .iter()
        .position(|x| *x == a)
        .map_or(0, |i| i as u8 + 1)
}

fn encode_resource(w: &mut Writer, r: &Resource) {
    match r {
        Resource::Server => w.u8(1),
        Resource::Realm(r) => {
            w.u8(2);
            w.u32(r.0);
        }
        Resource::Namespace(r, n) => {
            w.u8(3);
            w.u32(r.0);
            w.u32(n.0);
        }
        Resource::Label { realm, ns, label } => {
            w.u8(4);
            w.u32(realm.0);
            w.u32(ns.0);
            w.str(label);
        }
        Resource::RelType {
            realm,
            ns,
            rel_type,
        } => {
            w.u8(5);
            w.u32(realm.0);
            w.u32(ns.0);
            w.str(rel_type);
        }
        Resource::Property {
            realm,
            ns,
            property,
        } => {
            w.u8(6);
            w.u32(realm.0);
            w.u32(ns.0);
            w.str(property);
        }
        Resource::Procedure(p) => {
            w.u8(7);
            w.str(p);
        }
    }
}

fn decode_resource(r: &mut Reader<'_>) -> Result<Resource, CatalogueError> {
    use engram_key::Namespace;
    const W: &str = "a grant's resource";
    Ok(match r.u8(W)? {
        1 => Resource::Server,
        2 => Resource::Realm(Realm(r.u32(W)?)),
        3 => Resource::Namespace(Realm(r.u32(W)?), Namespace(r.u32(W)?)),
        4 => Resource::Label {
            realm: Realm(r.u32(W)?),
            ns: Namespace(r.u32(W)?),
            label: r.str(W)?,
        },
        5 => Resource::RelType {
            realm: Realm(r.u32(W)?),
            ns: Namespace(r.u32(W)?),
            rel_type: r.str(W)?,
        },
        6 => Resource::Property {
            realm: Realm(r.u32(W)?),
            ns: Namespace(r.u32(W)?),
            property: r.str(W)?,
        },
        7 => Resource::Procedure(r.str(W)?),
        _ => return Err(CatalogueError::Malformed(W)),
    })
}

fn encode_grant(w: &mut Writer, g: &Grant, with_provenance: bool) {
    w.str(g.role());
    w.u8(effect_code(g.effect()));
    w.u8(right_number(g.action()));
    encode_resource(w, g.resource());
    w.u8(g.condition().len() as u8);
    for t in g.condition() {
        match t {
            AttrPredicate::Eq(k, v) => {
                w.u8(1);
                w.str(k);
                w.str(v);
            }
            AttrPredicate::NotEq(k, v) => {
                w.u8(2);
                w.str(k);
                w.str(v);
            }
            AttrPredicate::In(k, vs) => {
                w.u8(3);
                w.str(k);
                w.set(vs);
            }
            AttrPredicate::HasAll(k, vs) => {
                w.u8(4);
                w.str(k);
                w.set(vs);
            }
        }
    }
    w.opt_u64(g.valid_until_ms());
    if with_provenance {
        w.str(g.provenance());
    }
}

fn decode_grant(r: &mut Reader<'_>) -> Result<Grant, CatalogueError> {
    const W: &str = "a grant's condition";
    let role = r.str("a grant's role")?;
    let effect = match r.u8("a grant's effect")? {
        1 => Effect::Allow,
        2 => Effect::Deny,
        _ => return Err(CatalogueError::Malformed("a grant's effect")),
    };
    let action = match r.u8("a grant's action")? {
        n if (1..=Action::ALL.len() as u8).contains(&n) => Action::ALL[n as usize - 1],
        0 => return Err(CatalogueError::Malformed("a grant's action")),
        n => return Err(CatalogueError::UnknownRight(n, role)),
    };
    let resource = decode_resource(r)?;
    let terms = decode_condition(r)?;
    let until = r.opt_u64("a grant's expiry")?;
    let by = r.str("a grant's provenance")?;
    let mut g = Grant::new(role, effect, action, resource)
        .map_err(|_| CatalogueError::Malformed("a grant the model refuses"))?
        .when(terms)
        .map_err(|_| CatalogueError::Malformed(W))?
        .granted_by(by);
    if let Some(u) = until {
        g = g.valid_until(u);
    }
    Ok(g)
}

/// The identity of a grant or a deny of a right that came after this version
/// ([`CatalogueError::UnknownRight`]), as the version that knows it computes
/// it: `value` without its version and its provenance. `None` where more of
/// it is not known here.
pub fn passed_over_identity(value: &[u8]) -> Option<Vec<u8>> {
    const W: &str = "a grant of a right to come";
    let (_, id) = value.split_first()?;
    let mut r = Reader(id);
    r.str(W).ok()?;
    r.u8(W).ok()?;
    r.u8(W).ok()?;
    decode_resource(&mut r).ok()?;
    decode_condition(&mut r).ok()?;
    r.opt_u64(W).ok()?;
    Some(id[..id.len() - r.0.len()].to_vec())
}

fn decode_condition(r: &mut Reader<'_>) -> Result<Vec<AttrPredicate>, CatalogueError> {
    const W: &str = "a grant's condition";
    let n = r.u8(W)? as usize;
    if n > MAX_CONDITION_TERMS {
        return Err(CatalogueError::Malformed(W));
    }
    let mut terms = Vec::with_capacity(n);
    for _ in 0..n {
        terms.push(match r.u8(W)? {
            1 => AttrPredicate::Eq(r.str(W)?, r.str(W)?),
            2 => AttrPredicate::NotEq(r.str(W)?, r.str(W)?),
            3 => AttrPredicate::In(r.str(W)?, r.set(W)?),
            4 => AttrPredicate::HasAll(r.str(W)?, r.set(W)?),
            _ => return Err(CatalogueError::Malformed(W)),
        });
    }
    Ok(terms)
}
