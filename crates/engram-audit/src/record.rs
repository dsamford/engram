//! What an audit record says — and, structurally, what it cannot.
//!
//! Every field is typed. Labels that name what happened (`scheme`, `reason`,
//! `op`, `command`) are `&'static str` at construction, so they come from
//! code, never from a client. A statement is recorded as a
//! [`StatementDigest`] — never its text, because a literal is user data
//! (`MATCH (u {ssn: '123-45-6789'})`) and logging it would put the exact
//! secret the policy protects into the audit file. Schema names wear
//! [`SchemaName`], an explicit wrapper, so a value cannot become one by
//! accident. And this crate does not depend on the query layer, so a query
//! `Value` has no path into a record at all.

use engram_crypto::KeyRng;
use engram_key::{Kind, Namespace, Realm};

use crate::subjects::{Held, LetGo, SOURCE_ISSUER, Subjects, SubjectsError};

/// The class of an event: the routing kind of its chain entry, and the unit
/// of retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventClass {
    /// Sessions opening and closing.
    Session,
    /// Authentication, and transport identity.
    Auth,
    /// Administrative DDL.
    Ddl,
    /// Authorization denials and rate-limit refusals.
    Denial,
    /// Key lifecycle.
    Key,
    /// The effective configuration.
    Config,
    /// Privileged operations, the audit log's own lifecycle included.
    Privileged,
    /// Opt-in data access.
    DataAccess,
}

impl EventClass {
    /// Every class.
    pub const ALL: [EventClass; 8] = [
        EventClass::Session,
        EventClass::Auth,
        EventClass::Ddl,
        EventClass::Denial,
        EventClass::Key,
        EventClass::Config,
        EventClass::Privileged,
        EventClass::DataAccess,
    ];

    /// The chain routing kind.
    pub fn kind(self) -> Kind {
        match self {
            EventClass::Session => Kind::AUDIT_SESSION,
            EventClass::Auth => Kind::AUDIT_AUTH,
            EventClass::Ddl => Kind::AUDIT_DDL,
            EventClass::Denial => Kind::AUDIT_DENIAL,
            EventClass::Key => Kind::AUDIT_KEY,
            EventClass::Config => Kind::AUDIT_CONFIG,
            EventClass::Privileged => Kind::AUDIT_PRIVILEGED,
            EventClass::DataAccess => Kind::AUDIT_DATA_ACCESS,
        }
    }

    /// The class a routing kind names.
    pub fn from_kind(k: Kind) -> Option<EventClass> {
        EventClass::ALL.into_iter().find(|c| c.kind() == k)
    }

    /// Its name in exports and configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            EventClass::Session => "session",
            EventClass::Auth => "auth",
            EventClass::Ddl => "ddl",
            EventClass::Denial => "denial",
            EventClass::Key => "key",
            EventClass::Config => "config",
            EventClass::Privileged => "privileged",
            EventClass::DataAccess => "data_access",
        }
    }

    /// The class a configuration name denotes.
    pub fn parse(s: &str) -> Option<EventClass> {
        EventClass::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// BLAKE3 of a statement's normalised form and shape — computed by the engine,
/// which alone knows the statement. Lets two records be recognised as the same
/// statement without either holding its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatementDigest(pub [u8; 32]);

/// A subject as the audit chain knows it: a random 16-byte handle. Resolving
/// it to the subject goes through the subject table, and an erasure request
/// deletes that entry — the records stay, verifiable and unlinkable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pseudonym(pub [u8; 16]);

impl Pseudonym {
    /// Hex, for exports.
    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The most of a source's or a claimed principal's name a [`Party`] keeps,
/// in bytes: a claimed principal is the client's to choose, and whole, a
/// flood of long ones would choose how much the trail holds in memory and
/// how much its subject table keeps for good.
pub const PARTY_BYTES: usize = 256;

/// Someone an event names besides its actor (remediation plan M31): the
/// source a peer connected from, or the principal its credential claimed
/// before anything verified it — or a subject an administrative statement
/// names, the grantee of a role (L13). Whoever saw it makes it from its
/// name, in the clear; the log pseudonymises it as the record is appended,
/// in the subject table and under the record's realm, as it does an actor
/// ([`AuditLog::append_counted`]). So the chain holds only its
/// [`Pseudonym`], which resolves while the table holds its entry — the
/// parties it holds are bounded, and held so that a flood lets go only its
/// own kind's ([`PARTIES_HELD`](crate::PARTIES_HELD)) — and which an
/// erasure unlinks. A subject is no party of the table's: it is pseudonymised
/// as the subject itself ([`Party::subject`]).
/// A party not yet pseudonymised is never written: it encodes as absent,
/// and its debug form names nobody.
///
/// A source's or a claim's name is kept to its first [`PARTY_BYTES`] bytes.
/// Boxed: a failed login names two parties, and every queued record is
/// sized by the largest event.
///
/// [`AuditLog::append_counted`]: crate::AuditLog::append_counted
#[derive(Clone, PartialEq, Eq)]
pub struct Party(Box<Form>);

#[derive(Clone, PartialEq, Eq)]
enum Form {
    /// A peer's source: its address, or the name a connection with none is
    /// counted by.
    Source(String),
    /// A claimed principal: its issuer and subject.
    Claimed { issuer: String, subject: String },
    /// A subject the policy knows: its issuer and subject.
    Subject { issuer: String, subject: String },
    /// As the chain holds it.
    Pseudonymous(Pseudonym),
}

impl Party {
    /// The source a peer connected from: its address — an IPv4-mapped IPv6
    /// address as the IPv4 address it maps, so a peer has one pseudonym
    /// whichever listener it reached — or, for a connection with none, the
    /// name its source is counted by.
    pub fn source(address: &str) -> Party {
        let canonical = match address.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_canonical().to_string(),
            Err(_) => address.to_string(),
        };
        Party(Box::new(Form::Source(kept(canonical))))
    }

    /// A principal a credential claimed, by its issuer and subject.
    pub fn claimed(issuer: &str, subject: &str) -> Party {
        Party(Box::new(Form::Claimed {
            issuer: kept(issuer.to_string()),
            subject: kept(subject.to_string()),
        }))
    }

    /// A subject the policy knows, by its issuer and subject: the identity
    /// an administrative statement binds a role to, or unbinds it from
    /// (remediation plan L13). Pseudonymised as the subject itself under the
    /// record's realm, so its pseudonym is the one the subject's own records
    /// carry wherever they are pseudonymised under that realm — the server
    /// pseudonymises an actor under the realm it acted in when it belongs to
    /// it — and an erasure of the subject there unlinks both. Kept whole: an
    /// administrator named it, not a client, and cut short it would be some
    /// other subject; the statement naming it bounds how long it may be.
    pub fn subject(issuer: &str, subject: &str) -> Party {
        Party(Box::new(Form::Subject {
            issuer: issuer.to_string(),
            subject: subject.to_string(),
        }))
    }

    /// A party as the chain holds it.
    pub fn pseudonymous(p: Pseudonym) -> Party {
        Party(Box::new(Form::Pseudonymous(p)))
    }

    /// Its pseudonym, once the log has made it — `None` before.
    pub fn pseudonym(&self) -> Option<Pseudonym> {
        match *self.0 {
            Form::Pseudonymous(p) => Some(p),
            _ => None,
        }
    }

    /// Its name, as `(issuer, subject)`, before the log pseudonymised it —
    /// a source's issuer is [`SOURCE_ISSUER`] and its subject the address.
    /// `None` once it is a pseudonym, which only the subject table resolves.
    pub fn named(&self) -> Option<(&str, &str)> {
        match &*self.0 {
            Form::Source(a) => Some((SOURCE_ISSUER, a)),
            Form::Claimed { issuer, subject } | Form::Subject { issuer, subject } => Some((issuer, subject)),
            Form::Pseudonymous(_) => None,
        }
    }

    /// Pseudonymise it in `subjects` under `realm`, unless it is already: a
    /// source held as `held` says, a claim beside the parties of the source
    /// it came `from` — or, with none named, by its own subject — and a
    /// subject as the subject.
    pub(crate) fn pseudonymise(
        &mut self,
        subjects: &mut Subjects,
        realm: Realm,
        held: Held,
        from: Option<&str>,
        rng: &dyn KeyRng,
    ) -> Result<(), SubjectsError> {
        let p = match &*self.0 {
            Form::Pseudonymous(_) => return Ok(()),
            Form::Source(a) => subjects.source_pseudonym(realm, a, held, rng)?,
            Form::Claimed { issuer, subject } => {
                subjects.claimed_pseudonym(realm, issuer, subject, from.unwrap_or(subject), rng)?
            }
            Form::Subject { issuer, subject } => subjects.pseudonym(realm, issuer, subject, rng)?,
        };
        *self.0 = Form::Pseudonymous(p);
        Ok(())
    }
}

impl std::fmt::Debug for Party {
    /// Never the name: a record's debug form reaches test output and log
    /// lines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &*self.0 {
            Form::Source(_) => f.write_str("Party(a source, not yet pseudonymised)"),
            Form::Claimed { .. } => f.write_str("Party(a claimed principal, not yet pseudonymised)"),
            Form::Subject { .. } => f.write_str("Party(a subject, not yet pseudonymised)"),
            Form::Pseudonymous(p) => write!(f, "Party({})", p.to_hex()),
        }
    }
}

/// `s` cut to [`PARTY_BYTES`] at a character boundary, marked as cut. A name
/// cut once is cut no further.
pub(crate) fn kept(mut s: String) -> String {
    if s.len() > PARTY_BYTES {
        let mut end = PARTY_BYTES;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    s
}

/// A label, relationship type or property name — schema, which an operator
/// declared, as distinct from a value a client supplied.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaName(pub String);

/// What happened. Construct with the functions below; see the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    /// A connection opened.
    SessionOpened {
        /// Over TLS.
        tls: bool,
        /// Where it came from, as the server names its origins — `socket`,
        /// `in-process` or `forwarded` — or `None` on a record written before
        /// origins were named. The kind only: a peer's address, or the label
        /// a forwarded connection was given, is on the record only as
        /// `source`.
        origin: Option<String>,
        /// The source it came from, pseudonymised (remediation plan M31) —
        /// or `None` on a record written before sessions named one.
        source: Option<Party>,
    },
    /// A connection closed.
    SessionClosed,
    /// A principal authenticated.
    AuthSucceeded {
        /// How: `local`, `certificate`, `oidc`, `bootstrap`.
        method: String,
        /// How many entries of its credential's metadata its authenticator
        /// left out — past the cap on what it takes, or unreadable — so a
        /// logon that lost attributes a grant's condition may read says so
        /// on the record. A count only, never which entries or what they
        /// held: 0 for a logon that lost none, and on a record written
        /// before logons counted them.
        metadata_not_taken: u32,
    },
    /// Authentication failed.
    AuthFailed {
        /// The scheme presented.
        scheme: String,
        /// Why, for the operator — the client was told less.
        reason: String,
        /// The source the attempt came from, pseudonymised (remediation
        /// plan M31) — or `None` on a record written before failed logins
        /// named one.
        source: Option<Party>,
        /// The principal its credential claimed, before anything verified
        /// it, pseudonymised — or `None` for a credential that claims
        /// nobody or was too long to be read, a session's own credential
        /// failing it later (its actor says who), and a record written
        /// before failed logins named one.
        claimed: Option<Party>,
    },
    /// A TLS connection was refused: at its handshake (no certificate,
    /// unknown authority, revoked, version below the floor), or after it,
    /// for a client chain that admits no connection now.
    TlsRefused {
        /// Why, in the server's words — the handshake refused, a chain that
        /// expired, a revocation list naming a certificate on it, a chain
        /// this server cannot read — and whether the connection resumed a
        /// TLS session; never the client's text. `None` on a record written
        /// before refusals named their cause.
        cause: Option<String>,
    },
    /// Logins throttled for a source or principal, aggregated.
    LoginThrottled {
        /// Refusals in the interval.
        refusals: u64,
        /// The source they came from, pseudonymised — the latest's, for a
        /// count — or `None` on a record written before throttled logins
        /// named one.
        source: Option<Party>,
        /// The principal the throttled credential claimed, pseudonymised,
        /// as [`AuditEvent::AuthFailed`]'s.
        claimed: Option<Party>,
    },
    /// An authorization denial.
    Denied {
        /// The action refused.
        action: String,
        /// What it was refused on.
        resource: SchemaName,
        /// The statement.
        statement: StatementDigest,
    },
    /// A rate-limit refusal, aggregated per principal per interval.
    RateLimited {
        /// The bucket.
        bucket: String,
        /// Refusals in the interval.
        refusals: u64,
    },
    /// Administrative DDL.
    Ddl {
        /// The command keyword.
        command: String,
        /// The statement.
        statement: StatementDigest,
        /// What it acted on (remediation plan L13): the role, grant or
        /// binding of a statement on one, and the realm, graph,
        /// organisation, column key or property of a statement on those.
        /// `None` for a statement that names none of them — a listing — and
        /// on a record written before DDL records named a target. Boxed:
        /// most records are not DDL, and every queued record is sized by the
        /// largest event.
        target: Option<Box<DdlTarget>>,
    },
    /// A key lifecycle event.
    Key {
        /// `create`, `rotate`, `destroy`, `bind`, `unwrap`, `drop namespace`,
        /// `create column key`…, and `unavailable`: a statement refused
        /// because the realm's keys could not be produced.
        op: String,
        /// The realm the key belongs to.
        key_realm: Realm,
        /// The namespace of the realm whose key it is — `DROP NAMESPACE`'s
        /// target, beside its realm, and the graph a column key belongs to —
        /// or `None` for a key of the realm itself, and on a record written
        /// before key records named one.
        namespace: Option<Namespace>,
        /// The column key it is, by the name its graph gives it, so the
        /// trail says which of a tenant's column keys was made, rotated,
        /// resealed or destroyed — or `None` for a key that is no column
        /// key, and on a record written before column key records named
        /// theirs. A name an administrator declared, never a client's value.
        column_key: Option<SchemaName>,
        /// The reference the client of a refusal for unavailable keys was
        /// told, as the server's log line for the outage carries it
        /// (remediation plan M36), so the record, the line and the client's
        /// report of the refusal name the same outage — or `None` for any
        /// other key event, and on a record written before refusals carried
        /// it. Random, and naming nothing of the custodian's answer.
        reference: Option<[u8; 6]>,
        /// How many values a column key's drop deletes that were left in the
        /// clear — the values of its properties a backfill never reached —
        /// on the record of a drop the server's next start goes on with,
        /// which counts them before it deletes them; `None` for any other
        /// key event, and on a record written before such records counted
        /// them.
        values_deleted: Option<u64>,
        /// The generation: 0 for an event of no one generation — a
        /// destruction of all of them, a reseal's start, a refusal.
        epoch: u32,
    },
    /// The effective configuration, at boot or reload.
    Config {
        /// Where it came from.
        source: String,
        /// Its digest.
        digest: String,
        /// Every weakened default, by name.
        weakened: Vec<String>,
        /// What else it was built from, each by name with its digest: a
        /// certificate reload's client-certificate authorities and
        /// revocation lists. Empty for a configuration file's record, and on
        /// a record written before records named any.
        inputs: Vec<(String, String)>,
    },
    /// A privileged operation.
    Privileged {
        /// What.
        op: String,
        /// What it acts on, in the words of the statement — a request and
        /// its approval name the operation as `SHOW REQUESTS` lists it — or
        /// `None` for an operation that names no target, and on a record
        /// written before privileged records named one.
        target: Option<SchemaName>,
    },
    /// A statement returned an audited column decrypted.
    DataAccess {
        /// The column.
        property: SchemaName,
        /// Rows returned.
        rows: u64,
        /// The statement.
        statement: StatementDigest,
    },
    /// A statement exported a label's nodes — to the client, or to a file on
    /// the server (the security plan's NEW-11): a data access, recorded
    /// whatever the columns' own auditing, naming where the rows went and
    /// the encrypted properties that left decrypted. Boxed: the rarest event
    /// is not what every queued record is sized by.
    Export(Box<ExportAccess>),
    /// A statement opened a CSV file of the server's (`LOAD CSV`), or was
    /// refused one, however often: which, how much of it was read and how that ended, and
    /// nothing of what it holds. Boxed, as an export is.
    Import(Box<ImportAccess>),
    /// The chain is about to be rotated below `below`. Written BEFORE the
    /// rotation, in a record the rotation keeps, so a chain file that starts
    /// at `below` names its own start (see [`AuditLog::open`]'s anchor
    /// check), and a crash between the two cannot leave a start that no
    /// record names.
    ///
    /// [`AuditLog::open`]: crate::AuditLog::open
    Rotated {
        /// The first retained sequence number.
        below: u64,
    },
    /// A subject's pseudonym was made unresolvable.
    Erased {
        /// The pseudonym.
        pseudonym: Pseudonym,
    },
    /// A legal hold was placed on or lifted from a realm.
    LegalHold {
        /// The realm.
        realm: Realm,
        /// On or off.
        on: bool,
    },
    /// An operator set a chain the server refused aside and started this one
    /// in its place — the new chain's first record, which names the start it
    /// was anchored at, so the open accepts that start.
    Quarantined {
        /// The name the refused chain was given, beside this one.
        file: String,
        /// Where it broke — the first record that failed and its byte offset
        /// — or `None` when every record verified and it was refused for its
        /// beacon or its start.
        broken: Option<(u64, u64)>,
        /// The hash of the last record that verified (the refused chain's
        /// own anchor when none did, and for a missing chain the head its
        /// highest authentic beacon attests): the hash this chain continues.
        last_good_hash: [u8; 32],
        /// The sequence this chain resumes at.
        resumes_at: u64,
        /// Whether the refused chain was missing — deleted from under its
        /// beacons — so nothing was set aside: `file` is then the name it
        /// had. A quarantine of a chain that was there is written as earlier
        /// builds wrote it.
        missing: bool,
    },
    /// An export target failed to deliver for longer than its threshold
    /// (remediation plan M34) — recorded once per outage, as it passes the
    /// threshold — or delivered again after one. Export is downstream of the
    /// chain, so the outage is on the chain whether or not the target ever
    /// receives this record.
    ExportOutage {
        /// The target, by its place among the trail's exports, from 0.
        target: u32,
        /// How long it had been failing to deliver, in milliseconds, when
        /// this was recorded.
        out_ms: u64,
        /// Whether it delivers again: the outage's end, not its start.
        recovered: bool,
    },
    /// The chain is about to be rotated past records an export target was not
    /// sent (ledger L-2766): the oldest of them, let go of because what waits
    /// for the target past its retention came to the bound it may take.
    /// Written BEFORE the rotation, as [`AuditEvent::Rotated`] is, once for
    /// each target that was not sent them.
    ExportLost {
        /// The target, by its place among the trail's exports, from 0.
        target: u32,
        /// The first record let go of that it was not sent.
        from: u64,
        /// The first record the rotation keeps: every one from `from` up to
        /// it is let go of.
        below: u64,
    },
    /// A quarantine started this chain past numbers the chain it set aside
    /// never held (ledger L-2766): its exports may have sent some of them on,
    /// and none is given twice. The record after the quarantine's own, which
    /// names the chain's start and so stays one every build reads.
    NumbersSkipped {
        /// The first number the old chain, and what attested it, did not
        /// hold: where the new one would have begun.
        from: u64,
        /// The new chain's first number: none from `from` up to it is used.
        below: u64,
    },
    /// The subject table let parties go for room (remediation plan M31):
    /// sources and claimed principals whose pseudonyms, on the records
    /// before this one, no longer resolve — not erased, and not lost
    /// unseen. Filed under the realm that held them.
    PartiesLetGo {
        /// Sources only sessions' openings named.
        sessions: u64,
        /// Parties logins named: the sources and claimed principals of failed
        /// and throttled logins, and of sessions whose credentials failed
        /// them later.
        logins: u64,
    },
}

/// What an [`AuditEvent::Ddl`] acted on (remediation plan L13), so who
/// granted what to whom is on the record: the role, what a grant, a deny or
/// a revoke gives or takes away and on what, for whom and until when a grant
/// or a deny holds, and the subject a role is bound to; and the realm, the
/// graph, the organisation's binding, the column key and the property a
/// statement on keys, namespaces, organisations or columns acted on. Each is
/// `None` where the statement names none. The names are what an
/// administrator declared — a role, a label, a property, a column key, an
/// organisation, a condition's attributes and the values it asks of them —
/// never a value a client supplied, and the grantee is a [`Party`], on the
/// chain only as its pseudonym.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DdlTarget {
    /// The role it creates, drops, grants to, revokes from or binds.
    pub role: Option<SchemaName>,
    /// That role's realm, for a tenant's role: `None` for the server's.
    pub role_realm: Option<Realm>,
    /// What a grant gives or a revoke takes away: `GRANT` or `DENY` —
    /// `None` for a revoke of both.
    pub effect: Option<String>,
    /// The action granted, denied or revoked: `READ`, `WRITE`…
    pub action: Option<String>,
    /// What it is granted, denied or revoked on, as `SHOW PRIVILEGES` and a
    /// denial's record name it: `graph 7/1 nodes Payroll`.
    pub resource: Option<SchemaName>,
    /// The condition a grant or a deny holds under, on the principal's
    /// attributes, as `SHOW PRIVILEGES` lists it: `attr.team = 'x'`. `None`
    /// for one that holds for every holder of its role, and for a revoke,
    /// which takes away every condition's.
    pub condition: Option<String>,
    /// When a grant stops working, in Unix milliseconds: its `VALID UNTIL`.
    /// `None` for one that does not expire, and for a revoke.
    pub valid_until_ms: Option<u64>,
    /// The subject its role is bound to or unbound from: a
    /// [`Party::subject`] until the log pseudonymises it.
    pub grantee: Option<Party>,
    /// The realm it acts on: the one whose keys it rotates or destroys,
    /// whose records a legal hold keeps, an organisation is bound to, or a
    /// namespace or a column's graph belongs to.
    pub realm: Option<Realm>,
    /// The namespace of that realm it acts on: the one it declares or
    /// drops, or the graph a column statement's key or property is of.
    pub namespace: Option<Namespace>,
    /// The organisation whose binding it makes or takes away, as its issuer
    /// names it.
    pub organisation: Option<SchemaName>,
    /// The issuer that organisation is of — `None` for an unbinding of one
    /// an earlier release bound for every issuer.
    pub org_issuer: Option<String>,
    /// The column key it makes, rotates, reseals or drops, or encrypts a
    /// property under.
    pub column_key: Option<SchemaName>,
    /// The property it encrypts, returns to plaintext, or puts the reads of
    /// on the record or takes them off it.
    pub property: Option<SchemaName>,
}

impl DdlTarget {
    /// A statement on `realm` — its keys, or a legal hold on its records.
    pub fn realm(realm: Realm) -> Self {
        DdlTarget {
            realm: Some(realm),
            ..DdlTarget::default()
        }
    }

    /// A statement on graph `ns` of `realm`: its declaration or its drop,
    /// or a column statement's graph.
    pub fn graph(realm: Realm, ns: Namespace) -> Self {
        DdlTarget {
            realm: Some(realm),
            namespace: Some(ns),
            ..DdlTarget::default()
        }
    }

    /// A binding of `organisation` of `issuer` to `realm`, or, with no
    /// realm, its unbinding. An empty issuer is the binding an earlier
    /// release made for every issuer, and names none.
    pub fn organisation(organisation: &str, issuer: &str, realm: Option<Realm>) -> Self {
        DdlTarget {
            organisation: Some(SchemaName(organisation.to_string())),
            org_issuer: (!issuer.is_empty()).then(|| issuer.to_string()),
            realm,
            ..DdlTarget::default()
        }
    }

    /// This target acting on column key `name`.
    pub fn column_key(self, name: &str) -> Self {
        DdlTarget {
            column_key: Some(SchemaName(name.to_string())),
            ..self
        }
    }

    /// This target acting on property `name`.
    pub fn property(self, name: &str) -> Self {
        DdlTarget {
            property: Some(SchemaName(name.to_string())),
            ..self
        }
    }

    /// A statement on role `name` — of `realm`, for a tenant's role.
    pub fn role(name: &str, realm: Option<Realm>) -> Self {
        DdlTarget {
            role: Some(SchemaName(name.to_string())),
            role_realm: realm,
            ..DdlTarget::default()
        }
    }

    /// This target granting, denying or revoking `action` on `resource`:
    /// `effect` is what it gives or takes away, `GRANT` or `DENY`, or
    /// `None` for a revoke of both.
    pub fn privilege(self, effect: Option<&'static str>, action: &'static str, resource: SchemaName) -> Self {
        DdlTarget {
            effect: effect.map(str::to_string),
            action: Some(action.to_string()),
            resource: Some(resource),
            ..self
        }
    }

    /// This target's grant or deny holding only under `condition`, as
    /// `SHOW PRIVILEGES` lists it, and only until `valid_until_ms`: each
    /// `None` where the grant has none.
    pub fn limited(self, condition: Option<String>, valid_until_ms: Option<u64>) -> Self {
        DdlTarget {
            condition,
            valid_until_ms,
            ..self
        }
    }

    /// This target binding its role to, or unbinding it from, `grantee`.
    pub fn grantee(self, grantee: Party) -> Self {
        DdlTarget {
            grantee: Some(grantee),
            ..self
        }
    }

    /// Whether it names nothing a record writes: a grantee not yet
    /// pseudonymised is written as none.
    fn names_nothing(&self) -> bool {
        self.role.is_none()
            && self.role_realm.is_none()
            && self.effect.is_none()
            && self.action.is_none()
            && self.resource.is_none()
            && self.condition.is_none()
            && self.valid_until_ms.is_none()
            && written(&self.grantee).is_none()
            && self.names_no_object()
    }

    /// Whether it names none of what a statement on keys, a namespace, an
    /// organisation or a column acts on: such a target is written in the
    /// layout every build that reads targets reads.
    fn names_no_object(&self) -> bool {
        self.realm.is_none()
            && self.namespace.is_none()
            && self.organisation.is_none()
            && self.org_issuer.is_none()
            && self.column_key.is_none()
            && self.property.is_none()
    }
}

/// What an [`AuditEvent::Export`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportAccess {
    /// The graph, `realm/namespace`.
    pub graph: SchemaName,
    /// The label exported, or `[:TYPE]` for a relationship type's export.
    pub label: SchemaName,
    /// Nodes exported, or relationships for a relationship type's export.
    pub rows: u64,
    /// Where they went: `client`, or the file and how it was written.
    pub to: String,
    /// The encrypted properties that left decrypted.
    pub decrypted: Vec<SchemaName>,
    /// The statement.
    pub statement: StatementDigest,
}

/// What an [`AuditEvent::Import`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportAccess {
    /// The graph, `realm/namespace`.
    pub graph: SchemaName,
    /// The file's name; empty where the statement gave none that is one.
    pub file: String,
    /// How often it was opened, or refused, with this end.
    pub openings: u64,
    /// The bytes read of it, all openings together, as the records are.
    pub bytes: u64,
    /// The records read of it.
    pub records: u64,
    /// How many of them had more fields than the headers.
    pub left_out: u64,
    /// How many headers are the same as a later one.
    pub same_headers: u64,
    /// How it ended.
    pub ended: String,
    /// The statement.
    pub statement: StatementDigest,
}

impl AuditEvent {
    /// A connection opened, from an origin the record does not name.
    pub fn session_opened(tls: bool) -> Self {
        AuditEvent::SessionOpened {
            tls,
            origin: None,
            source: None,
        }
    }
    /// A connection opened from `origin` (see [`AuditEvent::SessionOpened`]).
    pub fn session_opened_from(tls: bool, origin: &'static str) -> Self {
        AuditEvent::SessionOpened {
            tls,
            origin: Some(origin.into()),
            source: None,
        }
    }
    /// An authentication succeeded.
    pub fn auth_succeeded(method: &'static str) -> Self {
        Self::auth_succeeded_omitting(method, 0)
    }
    /// An authentication succeeded, its authenticator having left out
    /// `metadata_not_taken` of the entries its credential's metadata carried.
    pub fn auth_succeeded_omitting(method: &'static str, metadata_not_taken: u32) -> Self {
        AuditEvent::AuthSucceeded {
            method: method.into(),
            metadata_not_taken,
        }
    }
    /// An authentication failed.
    pub fn auth_failed(scheme: &'static str, reason: &'static str) -> Self {
        AuditEvent::AuthFailed {
            scheme: scheme.into(),
            reason: reason.into(),
            source: None,
            claimed: None,
        }
    }
    /// A TLS connection refused, naming no cause.
    pub fn tls_refused() -> Self {
        AuditEvent::TlsRefused { cause: None }
    }
    /// A TLS connection refused for `cause`, in the server's words (see
    /// [`AuditEvent::TlsRefused`]).
    pub fn tls_refused_because(cause: &'static str) -> Self {
        AuditEvent::TlsRefused {
            cause: Some(cause.into()),
        }
    }
    /// Parties the subject table let go for room.
    pub fn parties_let_go(n: LetGo) -> Self {
        AuditEvent::PartiesLetGo {
            sessions: n.sessions,
            logins: n.logins,
        }
    }
    /// Logins throttled: `refusals` of them.
    pub fn login_throttled(refusals: u64) -> Self {
        AuditEvent::LoginThrottled {
            refusals,
            source: None,
            claimed: None,
        }
    }
    /// This event naming `source` and `claimed` ([`Party`]) where it names
    /// either — a failed or a throttled login both, a session's opening its
    /// source alone — each in place of what it named before. Any other event
    /// comes back as it was.
    pub fn naming(mut self, source: Option<Party>, claimed: Option<Party>) -> Self {
        match &mut self {
            AuditEvent::AuthFailed { source: s, claimed: c, .. }
            | AuditEvent::LoginThrottled { source: s, claimed: c, .. } => {
                *s = source;
                *c = claimed;
            }
            AuditEvent::SessionOpened { source: s, .. } => *s = source,
            _ => {}
        }
        self
    }
    /// The source it names, if it names one.
    pub fn source(&self) -> Option<&Party> {
        match self {
            AuditEvent::SessionOpened { source, .. }
            | AuditEvent::AuthFailed { source, .. }
            | AuditEvent::LoginThrottled { source, .. } => source.as_ref(),
            _ => None,
        }
    }
    /// The principal it names as claimed, if it names one.
    pub fn claimed(&self) -> Option<&Party> {
        match self {
            AuditEvent::AuthFailed { claimed, .. } | AuditEvent::LoginThrottled { claimed, .. } => claimed.as_ref(),
            _ => None,
        }
    }
    /// Every party it names, for the log to pseudonymise.
    pub(crate) fn parties_mut(&mut self) -> [Option<&mut Party>; 2] {
        match self {
            AuditEvent::AuthFailed { source, claimed, .. } | AuditEvent::LoginThrottled { source, claimed, .. } => {
                [source.as_mut(), claimed.as_mut()]
            }
            AuditEvent::SessionOpened { source, .. } => [source.as_mut(), None],
            AuditEvent::Ddl { target: Some(t), .. } => [t.grantee.as_mut(), None],
            _ => [None, None],
        }
    }
    /// A denial.
    pub fn denied(action: &'static str, resource: SchemaName, statement: StatementDigest) -> Self {
        AuditEvent::Denied {
            action: action.into(),
            resource,
            statement,
        }
    }
    /// Rate-limit refusals.
    pub fn rate_limited(bucket: &'static str, refusals: u64) -> Self {
        AuditEvent::RateLimited {
            bucket: bucket.into(),
            refusals,
        }
    }
    /// DDL.
    pub fn ddl(command: &'static str, statement: StatementDigest) -> Self {
        AuditEvent::Ddl {
            command: command.into(),
            statement,
            target: None,
        }
    }
    /// DDL acting on `target` (remediation plan L13).
    pub fn ddl_on(command: &'static str, statement: StatementDigest, target: DdlTarget) -> Self {
        AuditEvent::Ddl {
            command: command.into(),
            statement,
            target: Some(Box::new(target)),
        }
    }
    /// A key event.
    pub fn key(op: &'static str, key_realm: Realm, epoch: u32) -> Self {
        AuditEvent::Key {
            op: op.into(),
            key_realm,
            namespace: None,
            column_key: None,
            reference: None,
            values_deleted: None,
            epoch,
        }
    }
    /// A key event of namespace `ns` of `key_realm` — its drop, which names
    /// the namespace as well as the realm, so the trail says which of a
    /// tenant's namespaces was destroyed.
    pub fn namespace_key(op: &'static str, key_realm: Realm, ns: Namespace, epoch: u32) -> Self {
        AuditEvent::Key {
            op: op.into(),
            key_realm,
            namespace: Some(ns),
            column_key: None,
            reference: None,
            values_deleted: None,
            epoch,
        }
    }
    /// A key event of column key `name` of graph `ns` of `key_realm` — its
    /// creation, rotation, reseal or destruction — naming the graph and the
    /// key, so the trail says which of a tenant's column keys it was.
    pub fn column_key(op: &'static str, key_realm: Realm, ns: Namespace, name: &str, epoch: u32) -> Self {
        AuditEvent::Key {
            op: op.into(),
            key_realm,
            namespace: Some(ns),
            column_key: Some(SchemaName(name.to_string())),
            reference: None,
            values_deleted: None,
            epoch,
        }
    }
    /// The drop of column key `name` of graph `ns` of `key_realm` — a
    /// statement's, run alone or approved, or one the server's next start
    /// goes on with after a stop interrupted it: like
    /// [`AuditEvent::column_key`]'s, with `values_deleted`, the values of
    /// its properties left in the clear that it deletes, counted before it
    /// goes on, since the record is durable before the drop's change.
    pub fn column_key_deleting(op: &'static str, key_realm: Realm, ns: Namespace, name: &str, values_deleted: u64) -> Self {
        AuditEvent::Key {
            op: op.into(),
            key_realm,
            namespace: Some(ns),
            column_key: Some(SchemaName(name.to_string())),
            reference: None,
            values_deleted: Some(values_deleted),
            epoch: 0,
        }
    }
    /// A statement refused because `key_realm`'s keys could not be
    /// produced, its client told `reference` (remediation plan M36): the
    /// refusal that opened that outage, which the ones after it share.
    pub fn keys_unavailable(key_realm: Realm, reference: [u8; 6]) -> Self {
        AuditEvent::Key {
            op: "unavailable".into(),
            key_realm,
            namespace: None,
            column_key: None,
            reference: Some(reference),
            values_deleted: None,
            epoch: 0,
        }
    }
    /// A request refused because generation `epoch` of `key_realm`'s key
    /// could not be produced — the server's bookmark key, a generation a
    /// bookmark or a position a client handed back names — its client told
    /// `reference`: the refusal that opened that outage, as
    /// [`AuditEvent::keys_unavailable`] records one of a realm's keys.
    pub fn key_generation_unavailable(key_realm: Realm, epoch: u32, reference: [u8; 6]) -> Self {
        AuditEvent::Key {
            op: "unavailable".into(),
            key_realm,
            namespace: None,
            column_key: None,
            reference: Some(reference),
            values_deleted: None,
            epoch,
        }
    }
    /// A key event of key `id` as the key ring names it — `create` or
    /// `unwrap`, for a key the ring made or unwrapped because it did not hold
    /// it — naming the namespace of a namespace's own key. The generation is
    /// `id`'s: a stable key's or a namespace's own key's is
    /// [`engram_crypto::STABLE_EPOCH`], a column key's in
    /// [`engram_crypto::COLUMN_EPOCHS`].
    pub fn ring_key(op: &'static str, id: engram_crypto::KeyId) -> Self {
        AuditEvent::Key {
            op: op.into(),
            key_realm: id.realm,
            namespace: id.ns,
            column_key: None,
            reference: None,
            values_deleted: None,
            epoch: id.epoch.0,
        }
    }
    /// The effective configuration — its strings are the server's own report.
    pub fn config(source: String, digest: String, weakened: Vec<String>) -> Self {
        AuditEvent::Config {
            source,
            digest,
            weakened,
            inputs: Vec::new(),
        }
    }
    /// The effective configuration, naming beside its digest what else it
    /// was built from, each by name with its own digest.
    pub fn config_built_from(source: String, digest: String, inputs: Vec<(String, String)>) -> Self {
        AuditEvent::Config {
            source,
            digest,
            weakened: Vec::new(),
            inputs,
        }
    }
    /// A privileged operation.
    pub fn privileged(op: &'static str) -> Self {
        AuditEvent::Privileged {
            op: op.into(),
            target: None,
        }
    }
    /// A privileged operation on `target` — a request, or its approval,
    /// naming what it asks.
    pub fn privileged_on(op: &'static str, target: SchemaName) -> Self {
        AuditEvent::Privileged {
            op: op.into(),
            target: Some(target),
        }
    }

    /// The class.
    pub fn class(&self) -> EventClass {
        match self {
            AuditEvent::SessionOpened { .. } | AuditEvent::SessionClosed => EventClass::Session,
            AuditEvent::AuthSucceeded { .. }
            | AuditEvent::AuthFailed { .. }
            | AuditEvent::TlsRefused { .. }
            | AuditEvent::LoginThrottled { .. } => EventClass::Auth,
            AuditEvent::Denied { .. } | AuditEvent::RateLimited { .. } => EventClass::Denial,
            AuditEvent::Ddl { .. } => EventClass::Ddl,
            AuditEvent::Key { .. } => EventClass::Key,
            AuditEvent::Config { .. } => EventClass::Config,
            AuditEvent::Privileged { .. }
            | AuditEvent::Rotated { .. }
            | AuditEvent::Erased { .. }
            | AuditEvent::LegalHold { .. }
            | AuditEvent::Quarantined { .. }
            | AuditEvent::ExportOutage { .. }
            | AuditEvent::ExportLost { .. }
            | AuditEvent::NumbersSkipped { .. }
            | AuditEvent::PartiesLetGo { .. } => EventClass::Privileged,
            AuditEvent::DataAccess { .. } | AuditEvent::Export(_) | AuditEvent::Import(_) => EventClass::DataAccess,
        }
    }

    /// Its name in exports.
    pub fn name(&self) -> &'static str {
        match self {
            AuditEvent::SessionOpened { .. } => "session_opened",
            AuditEvent::SessionClosed => "session_closed",
            AuditEvent::AuthSucceeded { .. } => "auth_succeeded",
            AuditEvent::AuthFailed { .. } => "auth_failed",
            AuditEvent::TlsRefused { .. } => "tls_refused",
            AuditEvent::LoginThrottled { .. } => "login_throttled",
            AuditEvent::Denied { .. } => "denied",
            AuditEvent::RateLimited { .. } => "rate_limited",
            AuditEvent::Ddl { .. } => "ddl",
            AuditEvent::Key { .. } => "key",
            AuditEvent::Config { .. } => "config",
            AuditEvent::Privileged { .. } => "privileged",
            AuditEvent::DataAccess { .. } => "data_access",
            AuditEvent::Export(_) => "export",
            AuditEvent::Import(_) => "import",
            AuditEvent::Rotated { .. } => "rotated",
            AuditEvent::Erased { .. } => "erased",
            AuditEvent::LegalHold { .. } => "legal_hold",
            AuditEvent::Quarantined { .. } => "quarantined",
            AuditEvent::ExportOutage { .. } => "export_outage",
            AuditEvent::ExportLost { .. } => "export_lost",
            AuditEvent::NumbersSkipped { .. } => "numbers_skipped",
            AuditEvent::PartiesLetGo { .. } => "parties_let_go",
        }
    }
}

/// Events a trail dropped — lazy ones, and under `fail_open` records it
/// could not take — as the record written after them reports them
/// (remediation plan M34): `events` events dropped since record `since`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    /// How many, at least one.
    pub events: u64,
    /// The last record that was durable when the first of them was dropped:
    /// every one of them was dropped after it, and before the record that
    /// reports them.
    pub since: u64,
}

/// One record: when, whose realm, whose (pseudonymous) act, which connection,
/// what, and how many times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// When, in wall-clock milliseconds — an argument; this crate has no clock.
    pub at_ms: u64,
    /// The realm the act was in — which, for a principal of several realms,
    /// is not merely the first of them — and the system realm for
    /// server-level acts.
    pub realm: Realm,
    /// Who, pseudonymously.
    pub actor: Option<Pseudonym>,
    /// The connection, if one was involved.
    pub connection: Option<u64>,
    /// How many events the record stands for, at least one. More than one
    /// for a refusal a client repeated within its interval (remediation plan
    /// M28): the interval's first is a record of its own, and the ones after
    /// it are counted into one record carrying the latest of them — when, on
    /// which connection and what — so a flood is on the record without the
    /// recording becoming the flood.
    pub count: u64,
    /// Events the trail dropped before this record, for want of room for
    /// them, or `None` when it dropped none (remediation plan M34). A
    /// dropped event takes no sequence number, so this is how a loss shows
    /// on the chain: the first record the trail writes after one reports it.
    pub dropped: Option<Dropped>,
    /// What.
    pub event: AuditEvent,
}

// ─── Encoding ───────────────────────────────────────────────────────────────

/// A record of one event — every record before counted ones existed, and
/// still every record of one event, byte for byte.
const FORMAT: u8 = 1;
/// A record counting more than one event: [`FORMAT`]'s layout with the count
/// after the connection.
const FORMAT_COUNTED: u8 = 2;
/// A record reporting events dropped before it: [`FORMAT_COUNTED`]'s
/// layout, its count here at least one, with the events dropped — at least
/// one — and the record they were dropped since after the count. A record
/// that reports none is written as one of the formats above, byte for byte.
const FORMAT_DROPPED: u8 = 3;

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    /// A party's pseudonym, or that there is none.
    fn party(&mut self, p: Option<Pseudonym>) {
        match p {
            Some(p) => {
                self.u8(1);
                self.0.extend_from_slice(&p.0);
            }
            None => self.u8(0),
        }
    }
    /// A string, or that there is none.
    fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(s) => {
                self.u8(1);
                self.str(s);
            }
            None => self.u8(0),
        }
    }
}

/// The pseudonym a party is written as: none for a party not yet
/// pseudonymised, whose name is never written.
fn written(p: &Option<Party>) -> Option<Pseudonym> {
    p.as_ref().and_then(Party::pseudonym)
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes(b.try_into().expect("4")))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|b| u64::from_be_bytes(b.try_into().expect("8")))
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N).map(|b| b.try_into().expect("N"))
    }
    fn string(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn party(&mut self) -> Option<Option<Party>> {
        Some(match self.bool()? {
            false => None,
            true => Some(Party::pseudonymous(Pseudonym(self.arr()?))),
        })
    }
    /// A source and a claimed principal, of which a record written so names
    /// at least one: none is written as the layout before parties.
    fn parties(&mut self) -> Option<(Option<Party>, Option<Party>)> {
        let (source, claimed) = (self.party()?, self.party()?);
        if source.is_none() && claimed.is_none() {
            return None;
        }
        Some((source, claimed))
    }
    /// A field that may be absent, read by `f` when it is present.
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        Some(match self.bool()? {
            false => None,
            true => Some(f(self)?),
        })
    }
    /// A DDL record's target, which a record written so names something
    /// of: one naming nothing is written as the layout before targets. With
    /// `objects`, in the layout that names what a statement on keys, a
    /// namespace, an organisation or a column acted on, which a record
    /// written so names something of: one naming none of it is written in
    /// the layout before.
    fn target(&mut self, objects: bool) -> Option<DdlTarget> {
        let mut t = DdlTarget {
            role: self.opt(|r| r.string().map(SchemaName))?,
            role_realm: self.opt(|r| r.u32().map(Realm))?,
            effect: self.opt(Rd::string)?,
            action: self.opt(Rd::string)?,
            resource: self.opt(|r| r.string().map(SchemaName))?,
            condition: self.opt(Rd::string)?,
            valid_until_ms: self.opt(Rd::u64)?,
            grantee: self.party()?,
            ..DdlTarget::default()
        };
        if objects {
            t.realm = self.opt(|r| r.u32().map(Realm))?;
            t.namespace = self.opt(|r| r.u32().map(Namespace))?;
            t.organisation = self.opt(|r| r.string().map(SchemaName))?;
            t.org_issuer = self.opt(Rd::string)?;
            t.column_key = self.opt(|r| r.string().map(SchemaName))?;
            t.property = self.opt(|r| r.string().map(SchemaName))?;
            if t.names_no_object() {
                return None;
            }
        }
        (!t.names_nothing()).then_some(t)
    }
}

impl AuditRecord {
    /// The payload bytes (sealed before they reach the chain). A record of
    /// one event is written as every earlier build wrote it; only a counted
    /// one carries its count, and only one reporting a loss carries that.
    /// Likewise an event naming no [`Party`], a DDL record naming no
    /// [`DdlTarget`] — or one naming none of what a statement on keys, a
    /// namespace, an organisation or a column acted on — a refused TLS
    /// connection naming no cause, a login that lost no metadata, and a key
    /// record naming no column key, no reference and no count — and a party
    /// not yet pseudonymised is written as none, never by its name.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W(Vec::with_capacity(96));
        let counted = self.count > 1;
        // A report of no events is no report, and is written as none.
        let dropped = self.dropped.filter(|d| d.events > 0);
        w.u8(match (dropped, counted) {
            (Some(_), _) => FORMAT_DROPPED,
            (None, true) => FORMAT_COUNTED,
            (None, false) => FORMAT,
        });
        w.u64(self.at_ms);
        w.u32(self.realm.0);
        match self.actor {
            Some(p) => {
                w.u8(1);
                w.0.extend_from_slice(&p.0);
            }
            None => w.u8(0),
        }
        match self.connection {
            Some(c) => {
                w.u8(1);
                w.u64(c);
            }
            None => w.u8(0),
        }
        if let Some(d) = dropped {
            w.u64(self.count.max(1));
            w.u64(d.events);
            w.u64(d.since);
        } else if counted {
            w.u64(self.count);
        }
        match &self.event {
            AuditEvent::SessionOpened { tls, origin, source } => match (origin, written(source)) {
                // Written as every earlier build wrote it when it names no
                // origin, so a chain those builds wrote reads the same.
                (None, None) => {
                    w.u8(1);
                    w.u8(u8::from(*tls));
                }
                (Some(origin), None) => {
                    w.u8(18);
                    w.u8(u8::from(*tls));
                    w.str(origin);
                }
                // One naming its source (remediation plan M31) is tag 26:
                // its origin, if it names one, and the source's pseudonym.
                (origin, Some(p)) => {
                    w.u8(26);
                    w.u8(u8::from(*tls));
                    match origin {
                        Some(o) => {
                            w.u8(1);
                            w.str(o);
                        }
                        None => w.u8(0),
                    }
                    w.0.extend_from_slice(&p.0);
                }
            },
            AuditEvent::SessionClosed => w.u8(2),
            // Written as every earlier build wrote it when it lost nothing;
            // one that left metadata out is tag 29, the count after the
            // method.
            AuditEvent::AuthSucceeded {
                method,
                metadata_not_taken: 0,
            } => {
                w.u8(3);
                w.str(method);
            }
            AuditEvent::AuthSucceeded {
                method,
                metadata_not_taken,
            } => {
                w.u8(29);
                w.str(method);
                w.u32(*metadata_not_taken);
            }
            // As above: one naming neither party is written as before, and
            // one naming either is tag 24, the parties after the reason.
            AuditEvent::AuthFailed {
                scheme,
                reason,
                source,
                claimed,
            } => {
                let parties = (written(source), written(claimed));
                let named = parties != (None, None);
                w.u8(if named { 24 } else { 4 });
                w.str(scheme);
                w.str(reason);
                if named {
                    w.party(parties.0);
                    w.party(parties.1);
                }
            }
            // Written as every earlier build wrote it when it names no cause;
            // one naming its cause is tag 32, the cause after it.
            AuditEvent::TlsRefused { cause: None } => w.u8(5),
            AuditEvent::TlsRefused { cause: Some(cause) } => {
                w.u8(32);
                w.str(cause);
            }
            // And a throttled login naming either is tag 25.
            AuditEvent::LoginThrottled {
                refusals,
                source,
                claimed,
            } => {
                let parties = (written(source), written(claimed));
                let named = parties != (None, None);
                w.u8(if named { 25 } else { 6 });
                w.u64(*refusals);
                if named {
                    w.party(parties.0);
                    w.party(parties.1);
                }
            }
            AuditEvent::Denied {
                action,
                resource,
                statement,
            } => {
                w.u8(7);
                w.str(action);
                w.str(&resource.0);
                w.0.extend_from_slice(&statement.0);
            }
            AuditEvent::RateLimited { bucket, refusals } => {
                w.u8(8);
                w.str(bucket);
                w.u64(*refusals);
            }
            // As above: one naming no target is written as before, and one
            // naming one (remediation plan L13) is tag 28, each of the
            // target's fields after the statement, present or not — or, for
            // one naming a realm, a graph, an organisation, a column key or
            // a property a statement acted on, tag 33: tag 28's layout with
            // each of those after it, present or not.
            AuditEvent::Ddl {
                command,
                statement,
                target,
            } => match target.as_deref().filter(|t| !t.names_nothing()) {
                None => {
                    w.u8(9);
                    w.str(command);
                    w.0.extend_from_slice(&statement.0);
                }
                Some(t) => {
                    let objects = !t.names_no_object();
                    w.u8(if objects { 33 } else { 28 });
                    w.str(command);
                    w.0.extend_from_slice(&statement.0);
                    w.opt_str(t.role.as_ref().map(|r| r.0.as_str()));
                    match t.role_realm {
                        Some(r) => {
                            w.u8(1);
                            w.u32(r.0);
                        }
                        None => w.u8(0),
                    }
                    w.opt_str(t.effect.as_deref());
                    w.opt_str(t.action.as_deref());
                    w.opt_str(t.resource.as_ref().map(|r| r.0.as_str()));
                    w.opt_str(t.condition.as_deref());
                    match t.valid_until_ms {
                        Some(ms) => {
                            w.u8(1);
                            w.u64(ms);
                        }
                        None => w.u8(0),
                    }
                    w.party(written(&t.grantee));
                    if objects {
                        match t.realm {
                            Some(r) => {
                                w.u8(1);
                                w.u32(r.0);
                            }
                            None => w.u8(0),
                        }
                        match t.namespace {
                            Some(ns) => {
                                w.u8(1);
                                w.u32(ns.0);
                            }
                            None => w.u8(0),
                        }
                        w.opt_str(t.organisation.as_ref().map(|o| o.0.as_str()));
                        w.opt_str(t.org_issuer.as_deref());
                        w.opt_str(t.column_key.as_ref().map(|k| k.0.as_str()));
                        w.opt_str(t.property.as_ref().map(|p| p.0.as_str()));
                    }
                }
            },
            // Written as every earlier build wrote it when it names no
            // namespace, so a chain those builds wrote reads the same.
            AuditEvent::Key {
                op,
                key_realm,
                namespace: None,
                column_key: None,
                reference: None,
                values_deleted: None,
                epoch,
            } => {
                w.u8(10);
                w.str(op);
                w.u32(key_realm.0);
                w.u32(*epoch);
            }
            AuditEvent::Key {
                op,
                key_realm,
                namespace: Some(ns),
                column_key: None,
                reference: None,
                values_deleted: None,
                epoch,
            } => {
                w.u8(20);
                w.str(op);
                w.u32(key_realm.0);
                w.u32(ns.0);
                w.u32(*epoch);
            }
            // One naming a column key, a reference or a count is tag 30: its
            // namespace, column key, reference and count, each present or
            // not, before the generation.
            AuditEvent::Key {
                op,
                key_realm,
                namespace,
                column_key,
                reference,
                values_deleted,
                epoch,
            } => {
                w.u8(30);
                w.str(op);
                w.u32(key_realm.0);
                match namespace {
                    Some(ns) => {
                        w.u8(1);
                        w.u32(ns.0);
                    }
                    None => w.u8(0),
                }
                w.opt_str(column_key.as_ref().map(|k| k.0.as_str()));
                match reference {
                    Some(r) => {
                        w.u8(1);
                        w.0.extend_from_slice(r);
                    }
                    None => w.u8(0),
                }
                match values_deleted {
                    Some(n) => {
                        w.u8(1);
                        w.u64(*n);
                    }
                    None => w.u8(0),
                }
                w.u32(*epoch);
            }
            // One naming no input is written as every earlier build wrote
            // it; one naming inputs is tag 31, the same layout with them
            // after it.
            AuditEvent::Config {
                source,
                digest,
                weakened,
                inputs,
            } => {
                w.u8(if inputs.is_empty() { 11 } else { 31 });
                w.str(source);
                w.str(digest);
                w.u32(weakened.len() as u32);
                for x in weakened {
                    w.str(x);
                }
                if !inputs.is_empty() {
                    w.u32(inputs.len() as u32);
                    for (name, digest) in inputs {
                        w.str(name);
                        w.str(digest);
                    }
                }
            }
            // As above: one naming no target is written as before.
            AuditEvent::Privileged { op, target: None } => {
                w.u8(12);
                w.str(op);
            }
            AuditEvent::Privileged { op, target: Some(target) } => {
                w.u8(21);
                w.str(op);
                w.str(&target.0);
            }
            AuditEvent::DataAccess {
                property,
                rows,
                statement,
            } => {
                w.u8(13);
                w.str(&property.0);
                w.u64(*rows);
                w.0.extend_from_slice(&statement.0);
            }
            AuditEvent::Rotated { below } => {
                w.u8(14);
                w.u64(*below);
            }
            AuditEvent::Export(x) => {
                let ExportAccess {
                    graph,
                    label,
                    rows,
                    to,
                    decrypted,
                    statement,
                } = &**x;
                w.u8(19);
                w.str(&graph.0);
                w.str(&label.0);
                w.u64(*rows);
                w.str(to);
                w.u32(decrypted.len() as u32);
                for p in decrypted {
                    w.str(&p.0);
                }
                w.0.extend_from_slice(&statement.0);
            }
            AuditEvent::Import(x) => {
                let ImportAccess { graph, file, openings, bytes, records, left_out, same_headers, ended, statement } = &**x;
                w.u8(36);
                w.str(&graph.0);
                w.str(file);
                for n in [openings, bytes, records, left_out, same_headers] {
                    w.u64(*n);
                }
                w.str(ended);
                w.0.extend_from_slice(&statement.0);
            }
            AuditEvent::Erased { pseudonym } => {
                w.u8(15);
                w.0.extend_from_slice(&pseudonym.0);
            }
            AuditEvent::LegalHold { realm, on } => {
                w.u8(16);
                w.u32(realm.0);
                w.u8(u8::from(*on));
            }
            // A quarantine of a chain that was there is written as every
            // earlier build wrote it; one of a missing chain is tag 23, in
            // the same layout.
            AuditEvent::Quarantined {
                file,
                broken,
                last_good_hash,
                resumes_at,
                missing,
            } => {
                w.u8(if *missing { 23 } else { 17 });
                w.str(file);
                match broken {
                    Some((seq, offset)) => {
                        w.u8(1);
                        w.u64(*seq);
                        w.u64(*offset);
                    }
                    None => w.u8(0),
                }
                w.0.extend_from_slice(last_good_hash);
                w.u64(*resumes_at);
            }
            AuditEvent::ExportOutage {
                target,
                out_ms,
                recovered,
            } => {
                w.u8(22);
                w.u32(*target);
                w.u64(*out_ms);
                w.u8(u8::from(*recovered));
            }
            AuditEvent::ExportLost { target, from, below } => {
                w.u8(34);
                w.u32(*target);
                w.u64(*from);
                w.u64(*below);
            }
            AuditEvent::NumbersSkipped { from, below } => {
                w.u8(35);
                w.u64(*from);
                w.u64(*below);
            }
            AuditEvent::PartiesLetGo { sessions, logins } => {
                w.u8(27);
                w.u64(*sessions);
                w.u64(*logins);
            }
        }
        w.0
    }

    /// Decode payload bytes. `None` for anything this build did not write —
    /// never a partial record. A counted record whose count is below two,
    /// a report of a loss whose count or loss is below one, a failed or
    /// throttled login in the layout that names parties naming none, a DDL
    /// record in the layout that names a target naming nothing, or in the
    /// layout that names what a statement acted on naming none of it, a
    /// refused TLS connection in the layout that names a cause naming none,
    /// a successful login in the layout that counts lost metadata counting
    /// none, a key record in the layout that names a column key, a
    /// reference or a count naming none of them, and a configuration record
    /// in the layout that names inputs naming none, are ones no build
    /// writes, and are refused with the rest.
    pub fn decode(b: &[u8]) -> Option<AuditRecord> {
        let mut r = Rd(b);
        let format = r.u8()?;
        if !matches!(format, FORMAT | FORMAT_COUNTED | FORMAT_DROPPED) {
            return None;
        }
        let at_ms = r.u64()?;
        let realm = Realm(r.u32()?);
        let actor = match r.u8()? {
            0 => None,
            1 => Some(Pseudonym(r.arr()?)),
            _ => return None,
        };
        let connection = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return None,
        };
        let count = match format {
            FORMAT => 1,
            _ => {
                let n = r.u64()?;
                if n < if format == FORMAT_COUNTED { 2 } else { 1 } {
                    return None;
                }
                n
            }
        };
        let dropped = if format == FORMAT_DROPPED {
            let events = r.u64()?;
            if events < 1 {
                return None;
            }
            Some(Dropped {
                events,
                since: r.u64()?,
            })
        } else {
            None
        };
        let event = match r.u8()? {
            1 => AuditEvent::SessionOpened {
                tls: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
                origin: None,
                source: None,
            },
            18 => AuditEvent::SessionOpened {
                tls: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
                origin: Some(r.string()?),
                source: None,
            },
            26 => AuditEvent::SessionOpened {
                tls: r.bool()?,
                origin: match r.bool()? {
                    false => None,
                    true => Some(r.string()?),
                },
                source: Some(Party::pseudonymous(Pseudonym(r.arr()?))),
            },
            2 => AuditEvent::SessionClosed,
            3 => AuditEvent::AuthSucceeded {
                method: r.string()?,
                metadata_not_taken: 0,
            },
            // A count of none is written as tag 3, and is one no build
            // writes here.
            29 => {
                let method = r.string()?;
                match r.u32()? {
                    0 => return None,
                    metadata_not_taken => AuditEvent::AuthSucceeded {
                        method,
                        metadata_not_taken,
                    },
                }
            }
            4 => AuditEvent::AuthFailed {
                scheme: r.string()?,
                reason: r.string()?,
                source: None,
                claimed: None,
            },
            24 => {
                let (scheme, reason) = (r.string()?, r.string()?);
                let (source, claimed) = r.parties()?;
                AuditEvent::AuthFailed {
                    scheme,
                    reason,
                    source,
                    claimed,
                }
            }
            5 => AuditEvent::TlsRefused { cause: None },
            // A cause of nothing is written as tag 5, and is one no build
            // writes here.
            32 => match r.string()? {
                cause if cause.is_empty() => return None,
                cause => AuditEvent::TlsRefused { cause: Some(cause) },
            },
            6 => AuditEvent::LoginThrottled {
                refusals: r.u64()?,
                source: None,
                claimed: None,
            },
            25 => {
                let refusals = r.u64()?;
                let (source, claimed) = r.parties()?;
                AuditEvent::LoginThrottled {
                    refusals,
                    source,
                    claimed,
                }
            }
            7 => AuditEvent::Denied {
                action: r.string()?,
                resource: SchemaName(r.string()?),
                statement: StatementDigest(r.arr()?),
            },
            8 => AuditEvent::RateLimited {
                bucket: r.string()?,
                refusals: r.u64()?,
            },
            9 => AuditEvent::Ddl {
                command: r.string()?,
                statement: StatementDigest(r.arr()?),
                target: None,
            },
            tag @ (28 | 33) => AuditEvent::Ddl {
                command: r.string()?,
                statement: StatementDigest(r.arr()?),
                target: Some(Box::new(r.target(tag == 33)?)),
            },
            10 => AuditEvent::Key {
                op: r.string()?,
                key_realm: Realm(r.u32()?),
                namespace: None,
                column_key: None,
                reference: None,
                values_deleted: None,
                epoch: r.u32()?,
            },
            20 => AuditEvent::Key {
                op: r.string()?,
                key_realm: Realm(r.u32()?),
                namespace: Some(Namespace(r.u32()?)),
                column_key: None,
                reference: None,
                values_deleted: None,
                epoch: r.u32()?,
            },
            // Naming none of a column key, a reference and a count, it is
            // written as tag 10 or 20, and is one no build writes here.
            30 => {
                let (op, key_realm) = (r.string()?, Realm(r.u32()?));
                let namespace = r.opt(|r| r.u32().map(Namespace))?;
                let column_key = r.opt(|r| r.string().map(SchemaName))?;
                let reference = r.opt(Rd::arr)?;
                let values_deleted = r.opt(Rd::u64)?;
                if column_key.is_none() && reference.is_none() && values_deleted.is_none() {
                    return None;
                }
                AuditEvent::Key {
                    op,
                    key_realm,
                    namespace,
                    column_key,
                    reference,
                    values_deleted,
                    epoch: r.u32()?,
                }
            }
            tag @ (11 | 31) => {
                let source = r.string()?;
                let digest = r.string()?;
                let n = r.u32()? as usize;
                if n > r.0.len() / 4 {
                    return None;
                }
                let mut weakened = Vec::with_capacity(n);
                for _ in 0..n {
                    weakened.push(r.string()?);
                }
                let mut inputs = Vec::new();
                if tag == 31 {
                    let n = r.u32()? as usize;
                    if n == 0 || n > r.0.len() / 8 {
                        return None;
                    }
                    for _ in 0..n {
                        inputs.push((r.string()?, r.string()?));
                    }
                }
                AuditEvent::Config {
                    source,
                    digest,
                    weakened,
                    inputs,
                }
            }
            12 => AuditEvent::Privileged {
                op: r.string()?,
                target: None,
            },
            21 => AuditEvent::Privileged {
                op: r.string()?,
                target: Some(SchemaName(r.string()?)),
            },
            13 => AuditEvent::DataAccess {
                property: SchemaName(r.string()?),
                rows: r.u64()?,
                statement: StatementDigest(r.arr()?),
            },
            14 => AuditEvent::Rotated { below: r.u64()? },
            19 => {
                let graph = SchemaName(r.string()?);
                let label = SchemaName(r.string()?);
                let rows = r.u64()?;
                let to = r.string()?;
                let n = r.u32()? as usize;
                if n > r.0.len() / 4 {
                    return None;
                }
                let mut decrypted = Vec::with_capacity(n);
                for _ in 0..n {
                    decrypted.push(SchemaName(r.string()?));
                }
                AuditEvent::Export(Box::new(ExportAccess {
                    graph,
                    label,
                    rows,
                    to,
                    decrypted,
                    statement: StatementDigest(r.arr()?),
                }))
            }
            36 => AuditEvent::Import(Box::new(ImportAccess {
                graph: SchemaName(r.string()?),
                file: r.string()?,
                openings: r.u64()?,
                bytes: r.u64()?,
                records: r.u64()?,
                left_out: r.u64()?,
                same_headers: r.u64()?,
                ended: r.string()?,
                statement: StatementDigest(r.arr()?),
            })),
            15 => AuditEvent::Erased {
                pseudonym: Pseudonym(r.arr()?),
            },
            16 => AuditEvent::LegalHold {
                realm: Realm(r.u32()?),
                on: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            },
            tag @ (17 | 23) => AuditEvent::Quarantined {
                file: r.string()?,
                broken: match r.u8()? {
                    0 => None,
                    1 => Some((r.u64()?, r.u64()?)),
                    _ => return None,
                },
                last_good_hash: r.arr()?,
                resumes_at: r.u64()?,
                missing: tag == 23,
            },
            22 => AuditEvent::ExportOutage {
                target: r.u32()?,
                out_ms: r.u64()?,
                recovered: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            },
            // A loss of none is one no build writes.
            34 => match (r.u32()?, r.u64()?, r.u64()?) {
                (_, from, below) if below <= from => return None,
                (target, from, below) => AuditEvent::ExportLost { target, from, below },
            },
            35 => match (r.u64()?, r.u64()?) {
                (from, below) if below <= from => return None,
                (from, below) => AuditEvent::NumbersSkipped { from, below },
            },
            // A report of none is one no build writes.
            27 => match (r.u64()?, r.u64()?) {
                (0, 0) => return None,
                (sessions, logins) => AuditEvent::PartiesLetGo { sessions, logins },
            },
            _ => return None,
        };
        if !r.0.is_empty() {
            return None;
        }
        Some(AuditRecord {
            at_ms,
            realm,
            actor,
            connection,
            count,
            dropped,
            event,
        })
    }
}
