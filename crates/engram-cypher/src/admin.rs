//! Administrative statements (security milestone §4.6): the catalogue's DDL.
//!
//! **Not a `SchemaCmd`.** Every schema command is an index or a constraint
//! over the tenant's own graph, executed by the graph against the session's
//! own realm. These write the SECURITY catalogue — roles, grants, bindings,
//! revocations, keys — under a capability the graph never holds, so they
//! are a type of their own, executed by the server's administration and
//! never by the graph (`run_stmt` refuses one).
//!
//! **Top level only.** An administrative statement is recognised by
//! `parse_any` at the start of a statement and nowhere else, so none can be
//! smuggled inside a subquery, a `CALL {}` or a `UNION`.
//!
//! The words are not reserved: `ROLE`, `GRANT`, `PRIVILEGES` and the rest are
//! matched here as identifiers, so a property called `role` means what it
//! always meant.

use crate::parser::{ParseError, Parser};
use crate::token::TokenKind;

pub mod databases;

/// What a grant is ON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminResource {
    /// The server itself: tracing, configuration, sessions.
    Server,
    /// Every graph of one realm.
    Realm(u32),
    /// One graph: `GRAPH realm/namespace`.
    Graph {
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
    },
    /// One label's nodes in one graph.
    Label {
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// The label.
        label: String,
    },
    /// One relationship type in one graph.
    RelType {
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// The type.
        reltype: String,
    },
    /// One property in one graph.
    Property {
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// The property.
        property: String,
    },
    /// One procedure.
    Procedure(String),
    /// The same of a database of the graph it names: `GRAPH realm/namespace
    /// DATABASE name`, with what follows a graph after it.
    InDatabase {
        /// The database's name, as written.
        name: String,
        /// What it is of the graph, or the graph.
        of: Box<AdminResource>,
    },
}

/// An identity a statement names: a subject, and the issuer that vouches for
/// it — `local` for a local account, `cert` for a certificate, an issuer URL
/// for a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUser {
    /// The subject.
    pub subject: String,
    /// The issuer; `None` — `local`.
    pub issuer: Option<String>,
}

/// One term of a grant's condition on the principal's attributes (decision
/// D16) — the closed grammar, joined by `AND`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCondition {
    /// `attr.key = 'value'`: the attribute has exactly this one value.
    Eq {
        /// The attribute.
        key: String,
        /// Its value.
        value: String,
    },
    /// `attr.key IN ['a', 'b']`: the attribute has exactly one value, and it
    /// is one of these.
    In {
        /// The attribute.
        key: String,
        /// The values it may take.
        values: Vec<String>,
    },
}

/// An administrative statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCmd {
    /// `CREATE NAMESPACE n AS SYSTEM` or `CREATE NAMESPACE n AS OVERLAY FOR
    /// REALM r`: a namespace the server serves from now on (§4.6, §7).
    CreateNamespace {
        /// The namespace.
        ns: u32,
        /// The realm whose overlay it is; `None` for a system corpus.
        owner: Option<u32>,
    },
    /// `SHOW NAMESPACES`: every coordinate the server serves.
    ShowNamespaces,
    /// `SHOW ENCRYPTED PROPERTIES ON GRAPH r/n DATABASE name`, or another
    /// column statement whose graph a database's name follows: the statement
    /// on that database, and not on the home the graph is.
    OnDatabase {
        /// The database's name, as written.
        name: String,
        /// The statement.
        of: Box<AdminCmd>,
    },
    /// `CREATE DATABASE name`, `DROP DATABASE name`, `START DATABASE name`,
    /// `STOP DATABASE name`, `ALTER DATABASE name SET ACCESS READ ONLY` and
    /// `SHOW DATABASES`: the databases of a namespace beside its home, each
    /// found by its name.
    Database(databases::DatabaseCmd),
    /// `BACKUP STORE TO '<directory>'`: an online backup of the server's
    /// paged store into a directory (ledger L-2180), taken in the background.
    BackupStore {
        /// The directory the backup is written into: absent or empty.
        to: String,
    },
    /// `SHOW BACKUP`: the backup running, or the last one and how it ended.
    ShowBackup,
    /// `DROP NAMESPACE n FOR REALM r` — one namespace's crypto-shred, under
    /// dual control (remediation plan NEW-3): its keys are destroyed and its
    /// rows and files go, while the realm's other namespaces are untouched.
    DropNamespace {
        /// The namespace.
        ns: u32,
        /// Its realm.
        realm: u32,
    },
    /// `DROP REALM r` — a tenant retired whole, under dual control: its
    /// keys are destroyed as `DESTROY KEYS FOR REALM r` destroys them, and
    /// the namespaces declared for it by statement, with its graphs' column
    /// catalogue, go too.
    DropRealm {
        /// The realm.
        realm: u32,
    },
    /// `CREATE ROLE name [IF NOT EXISTS] [FOR REALM n]`
    CreateRole {
        /// The role.
        name: String,
        /// Confined to one realm.
        realm: Option<u32>,
        /// Succeed quietly if it exists.
        if_not_exists: bool,
    },
    /// `DROP ROLE name [IF EXISTS] [FOR REALM n]`
    DropRole {
        /// The role.
        name: String,
        /// Succeed quietly if it does not exist.
        if_exists: bool,
        /// The realm whose role of the name is meant, when roles of more than
        /// one realm the session administers hold it.
        realm: Option<u32>,
    },
    /// `GRANT ROLE role [FOR REALM n] TO USER 'subject' [ISSUER 'issuer']`
    GrantRole {
        /// The role.
        role: String,
        /// The realm whose role of the name is meant, as for `DROP ROLE`.
        realm: Option<u32>,
        /// Whom to.
        user: AdminUser,
    },
    /// `REVOKE ROLE role [FOR REALM n] FROM USER 'subject' [ISSUER 'issuer']`
    RevokeRole {
        /// The role.
        role: String,
        /// The realm whose role of the name is meant, as for `DROP ROLE`.
        realm: Option<u32>,
        /// From whom.
        user: AdminUser,
    },
    /// `GRANT action ON resource TO role [WHERE condition] [VALID UNTIL
    /// 'rfc3339']` and `DENY action ON resource TO role [WHERE condition]`
    Grant {
        /// A deny rather than an allow.
        deny: bool,
        /// The action, as written (`READ`, `WRITE`, …).
        action: String,
        /// On what.
        resource: AdminResource,
        /// To which role.
        role: String,
        /// Only for principals whose attributes satisfy every term; empty —
        /// for every holder of the role.
        condition: Vec<AdminCondition>,
        /// When the grant stops working, as written.
        valid_until: Option<String>,
    },
    /// `REVOKE [GRANT | DENY] action ON resource FROM role`
    Revoke {
        /// `Some(true)` — only the deny; `Some(false)` — only the allow;
        /// `None` — both.
        deny: Option<bool>,
        /// The action.
        action: String,
        /// On what.
        resource: AdminResource,
        /// From which role.
        role: String,
    },
    /// `SHOW ROLES`
    ShowRoles,
    /// `SHOW PRIVILEGES [ON resource | FOR ROLE r | FOR USER 'u' [ISSUER 'i']]`
    ShowPrivileges {
        /// Who may act on this resource — the access review.
        on: Option<AdminResource>,
        /// Only this role's grants.
        role: Option<String>,
        /// Only what this identity's roles hold.
        user: Option<AdminUser>,
    },
    /// `REVOKE SESSIONS FOR USER 'subject' [ISSUER 'issuer']`
    RevokeSessions {
        /// Whose.
        user: AdminUser,
    },
    /// `BIND ORG 'id' [ISSUER 'issuer'] TO REALM n`
    BindOrg {
        /// The identity provider's organisation id.
        org: String,
        /// The issuer whose tokens carry it. It parses without one, and the
        /// server refuses that by name: a binding for every issuer would let
        /// any of them put members in the realm.
        issuer: Option<String>,
        /// The realm its members belong to.
        realm: u32,
    },
    /// `UNBIND ORG 'id' [ISSUER 'issuer']`
    UnbindOrg {
        /// The organisation id.
        org: String,
        /// Its issuer.
        issuer: Option<String>,
    },
    /// `BIND REALM n KEYS TO 'name'` — a customer-held key.
    BindRealmKeys {
        /// The realm.
        realm: u32,
        /// The customer-held key the configuration names.
        custodian: String,
    },
    /// `UNBIND REALM n KEYS` — back to the server's own custodian, under dual
    /// control.
    UnbindRealmKeys {
        /// The realm.
        realm: u32,
    },
    /// `ROTATE KEYS FOR REALM n`
    RotateKeys {
        /// The realm.
        realm: u32,
    },
    /// `DESTROY KEYS FOR REALM n` — the tenant shred, under dual control.
    DestroyKeys {
        /// The realm.
        realm: u32,
    },
    /// `APPROVE REQUEST 'id'`
    ApproveRequest {
        /// The pending request.
        id: String,
    },
    /// `SHOW REQUESTS`
    ShowRequests,
    /// `CREATE COLUMN KEY name ON GRAPH r/n`
    CreateColumnKey {
        /// The key's name within the graph.
        name: String,
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
    },
    /// `ROTATE COLUMN KEY name ON GRAPH r/n [RESEAL]`
    RotateColumnKey {
        /// The key.
        name: String,
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// Written with `RESEAL`: every value is rewritten under the new
        /// generation and the older ones destroyed, under dual control.
        reseal: bool,
    },
    /// `DROP COLUMN KEY name ON GRAPH r/n CASCADE` — the per-column shred,
    /// under dual control.
    DropColumnKey {
        /// The key.
        name: String,
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
    },
    /// `ALTER PROPERTY p ON GRAPH r/n ENCRYPT WITH KEY k [MODE RANDOMIZED | SEARCHABLE]`
    EncryptProperty {
        /// The property.
        property: String,
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// The column key.
        key: String,
        /// `true` — `SEARCHABLE`; the default is `RANDOMIZED`.
        searchable: bool,
    },
    /// `ALTER PROPERTY p ON GRAPH r/n DECRYPT [FORCE]` — back to plaintext,
    /// refused without `FORCE`, and under dual control with it.
    DecryptProperty {
        /// The property.
        property: String,
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// Written with `FORCE`.
        force: bool,
    },
    /// `ALTER PROPERTY p ON GRAPH r/n [NO] AUDIT READS`
    AuditReads {
        /// The property.
        property: String,
        /// The realm.
        realm: u32,
        /// The namespace.
        ns: u32,
        /// `false` for `NO AUDIT READS`.
        on: bool,
    },
    /// `ALTER LABEL L ON GRAPH r/n ENCRYPT p …` — parsed so it can be refused
    /// by name: a per-label column needs label-scoped change streams.
    EncryptLabelProperty {
        /// The label.
        label: String,
        /// The property.
        property: String,
    },
    /// `SHOW ENCRYPTED PROPERTIES [ON GRAPH r/n]`
    ShowEncrypted {
        /// Only this graph.
        graph: Option<(u32, u32)>,
    },
    /// `SET LEGAL HOLD ON REALM r` (remediation plan M35): the audit trail
    /// keeps realm `r`'s records past their retention until the hold is
    /// released.
    SetLegalHold {
        /// The realm.
        realm: u32,
    },
    /// `RELEASE LEGAL HOLD ON REALM r` — the hold lifted, under dual
    /// control: what it kept past retention goes at the trail's next
    /// rotation.
    ReleaseLegalHold {
        /// The realm.
        realm: u32,
    },
    /// `SHOW LEGAL HOLDS`: the legal holds in force — each held realm, when
    /// its hold was placed, and the release of it that waits for approval.
    ShowLegalHolds,
    /// `ERASE SUBJECT 'sub@iss'`, or `ERASE SUBJECT 'sub' ISSUER 'iss'` for
    /// an issuer that holds an `@` (remediation plan M35): the audit trail's
    /// erasure of a subject, under dual control — its pseudonyms stop
    /// resolving in every realm, and its records stay, verifiable.
    EraseSubject {
        /// The subject.
        subject: String,
        /// The issuer that vouches for it: `local`, `cert`, or an issuer's
        /// URL. Never defaulted: an erasure is for good.
        issuer: String,
    },
}

/// Whether `t` is the word `w`, whatever its case: a name or a keyword.
fn word_is(t: &TokenKind, w: &str) -> bool {
    match t {
        TokenKind::Ident(s) => s.eq_ignore_ascii_case(w),
        TokenKind::Keyword(k) => k.eq_ignore_ascii_case(w),
        _ => false,
    }
}

/// Whether the statement at `p`'s cursor is an administrative one.
pub(crate) fn starts_admin(p: &Parser<'_>) -> bool {
    if databases::starts(p) {
        return true;
    }
    let word = |t: &TokenKind, w: &str| matches!(t, TokenKind::Ident(s) if s.eq_ignore_ascii_case(w));
    let first = p.peek();
    let second = p.peek_at(1);
    let alter = word(first, "ALTER") || matches!(first, TokenKind::Keyword(k) if k.eq_ignore_ascii_case("ALTER"));
    ["GRANT", "DENY", "REVOKE", "BIND", "UNBIND", "ROTATE", "DESTROY", "APPROVE"]
        .iter()
        .any(|w| word(first, w))
        || (matches!(first, TokenKind::Keyword("CREATE" | "DROP"))
            && (word(second, "ROLE") || word(second, "COLUMN")))
        || (matches!(first, TokenKind::Keyword("CREATE" | "DROP")) && word(second, "NAMESPACE"))
        || (matches!(first, TokenKind::Keyword("DROP")) && word(second, "REALM"))
        || (alter && (word(second, "PROPERTY") || word(second, "LABEL")))
        || (matches!(first, TokenKind::Keyword("SHOW"))
            && ["ROLES", "PRIVILEGES", "REQUESTS", "ENCRYPTED", "NAMESPACES", "LEGAL"].iter().any(|w| word(second, w)))
        // No query begins with a SET clause or a name, so `SET LEGAL` and
        // `RELEASE LEGAL` take nothing from the query language.
        || ((matches!(first, TokenKind::Keyword("SET")) || word(first, "RELEASE")) && word(second, "LEGAL"))
        || (word(first, "ERASE") && word(second, "SUBJECT"))
        // No query begins with a name, so `BACKUP STORE` takes nothing from
        // the query language (ledger L-2180).
        || (word(first, "BACKUP") && word(second, "STORE"))
        || (matches!(first, TokenKind::Keyword("SHOW")) && word(second, "BACKUP"))
}

/// Whether `src` opens as an administrative statement: the test `parse_any`
/// makes before it parses one. A statement this says is administrative and
/// `parse_any` refuses is one the grammar does not take, not a query it
/// never claimed — how the book's statements are held to the grammar.
pub fn is_administrative(src: &str) -> bool {
    Parser::of_statement(src).is_ok_and(|p| starts_admin(&p))
}

impl Parser<'_> {
    /// Eat a word matched case-insensitively — an identifier, never reserved.
    fn eat_word(&mut self, w: &str) -> bool {
        let hit = match self.peek() {
            TokenKind::Ident(s) => s.eq_ignore_ascii_case(w),
            TokenKind::Keyword(k) => k.eq_ignore_ascii_case(w),
            _ => false,
        };
        if hit {
            self.bump();
        }
        hit
    }

    fn expect_word(&mut self, w: &str) -> Result<(), ParseError> {
        if self.eat_word(w) { Ok(()) } else { self.refuse(w) }
    }

    fn admin_string(&mut self, what: &str) -> Result<String, ParseError> {
        match self.peek().clone() {
            TokenKind::Str(s) => {
                self.bump();
                Ok(s)
            }
            _ => self.refuse(what),
        }
    }

    fn admin_u32(&mut self, what: &str) -> Result<u32, ParseError> {
        match self.peek().clone() {
            TokenKind::Int(n) if (0..=i64::from(u32::MAX)).contains(&n) => {
                self.bump();
                Ok(n as u32)
            }
            _ => self.refuse(what),
        }
    }

    /// `[FOR REALM n]` after a role's name: which realm's role of the name.
    fn role_realm(&mut self) -> Result<Option<u32>, ParseError> {
        if !self.eat_kw("FOR") {
            return Ok(None);
        }
        self.expect_word("REALM")?;
        Ok(Some(self.admin_u32("a realm number")?))
    }

    fn admin_user(&mut self) -> Result<AdminUser, ParseError> {
        self.expect_word("USER")?;
        let subject = self.admin_string("the user's subject, as a string")?;
        let issuer = if self.eat_word("ISSUER") {
            Some(self.admin_string("the issuer, as a string")?)
        } else {
            None
        };
        Ok(AdminUser { subject, issuer })
    }

    fn admin_action(&mut self) -> Result<String, ParseError> {
        const ACTIONS: [&str; 12] =
            ["READ", "WRITE", "DELETE", "SCHEMA", "TRAVERSE", "EXECUTE", "ADMIN", "DECRYPT", "SEARCH", "TRACE", "EXPORT", "IMPORT"];
        for a in ACTIONS {
            if self.eat_word(a) {
                return Ok(a.to_string());
            }
        }
        self.refuse("an action: READ, WRITE, DELETE, SCHEMA, TRAVERSE, EXECUTE, ADMIN, DECRYPT, SEARCH, TRACE, EXPORT or IMPORT")
    }

    /// A dotted procedure name: `engram.algo.pagerank`.
    fn dotted_name(&mut self, what: &str) -> Result<String, ParseError> {
        let mut name = self.name_token(what)?;
        while self.eat(&TokenKind::Dot) {
            name.push('.');
            name.push_str(&self.name_token(what)?);
        }
        Ok(name)
    }

    fn admin_resource(&mut self) -> Result<AdminResource, ParseError> {
        if self.eat_word("SERVER") {
            return Ok(AdminResource::Server);
        }
        if self.eat_word("REALM") {
            return Ok(AdminResource::Realm(self.admin_u32("a realm number")?));
        }
        if self.eat_word("PROCEDURE") {
            return Ok(AdminResource::Procedure(self.dotted_name("a procedure name")?));
        }
        if !self.eat_word("GRAPH") {
            return self.refuse("a resource: SERVER, REALM n, GRAPH realm/namespace, or PROCEDURE name");
        }
        let realm = self.admin_u32("the graph's realm")?;
        self.expect(&TokenKind::Slash, "`/` between the graph's realm and namespace")?;
        let ns = self.admin_u32("the graph's namespace")?;
        let database = self.in_database()?;
        if self.eat_word("NODES") {
            let label = self.name_token("a label")?;
            return Ok(AdminResource::Label { realm, ns, label }.of_database(database));
        }
        if self.eat_word("RELATIONSHIPS") {
            let reltype = self.name_token("a relationship type")?;
            return Ok(AdminResource::RelType { realm, ns, reltype }.of_database(database));
        }
        if self.eat_word("PROPERTIES") {
            let property = self.name_token("a property")?;
            return Ok(AdminResource::Property { realm, ns, property }.of_database(database));
        }
        Ok(AdminResource::Graph { realm, ns }.of_database(database))
    }

    /// `WHERE attr.k = 'v' [AND attr.k IN ['a', …]]…` after a grant's role:
    /// the closed condition grammar (decision D16), equality and membership
    /// on one attribute each, joined by `AND`. Nothing — an unconditioned
    /// grant. How many terms a grant may carry is the model's to say.
    fn grant_condition(&mut self) -> Result<Vec<AdminCondition>, ParseError> {
        let mut terms = Vec::new();
        if !self.eat_kw("WHERE") {
            return Ok(terms);
        }
        loop {
            if !self.eat_word("attr") {
                return self.refuse("attr.name: a grant's condition is on one of the principal's attributes");
            }
            self.expect(&TokenKind::Dot, "`.` between attr and the attribute's name")?;
            let key = self.name_token("an attribute's name")?;
            if self.eat(&TokenKind::Eq) {
                let value = self.admin_string("the attribute's value, as a string")?;
                terms.push(AdminCondition::Eq { key, value });
            } else if self.eat_kw("IN") {
                self.expect(&TokenKind::LBracket, "`[` and a list of the values, as strings")?;
                let mut values = vec![self.admin_string("a value, as a string")?];
                while self.eat(&TokenKind::Comma) {
                    values.push(self.admin_string("a value, as a string")?);
                }
                self.expect(&TokenKind::RBracket, "`]` after the values")?;
                terms.push(AdminCondition::In { key, values });
            } else {
                return self.refuse("`=` or IN: a condition compares an attribute with a string or a list of them");
            }
            if !self.eat_kw("AND") {
                return Ok(terms);
            }
        }
    }

    /// `ON GRAPH realm/namespace`.
    fn on_graph(&mut self) -> Result<(u32, u32), ParseError> {
        if !self.eat_kw("ON") {
            return self.refuse("ON GRAPH realm/namespace");
        }
        self.expect_word("GRAPH")?;
        let realm = self.admin_u32("the graph's realm")?;
        self.expect(&TokenKind::Slash, "`/` between the graph's realm and namespace")?;
        let ns = self.admin_u32("the graph's namespace")?;
        Ok((realm, ns))
    }

    /// After `CREATE`/`ROTATE`/`DROP`: `COLUMN KEY name ON GRAPH r/n`.
    fn column_key(&mut self) -> Result<(String, u32, u32, Option<String>), ParseError> {
        self.expect_word("KEY")?;
        let name = self.name_token("a column key name")?;
        let (realm, ns) = self.on_graph()?;
        let database = self.in_database()?;
        Ok((name, realm, ns, database))
    }

    /// `ALTER PROPERTY …` and `ALTER LABEL …`, after `ALTER`.
    fn alter(&mut self) -> Result<AdminCmd, ParseError> {
        if self.eat_word("LABEL") {
            let label = self.name_token("a label")?;
            if self.eat_kw("ON") {
                self.expect_word("GRAPH")?;
                self.admin_u32("the graph's realm")?;
                self.expect(&TokenKind::Slash, "`/` between the graph's realm and namespace")?;
                self.admin_u32("the graph's namespace")?;
            }
            self.expect_word("ENCRYPT")?;
            let property = self.name_token("a property")?;
            // The rest — WITH KEY k [MODE m] — is read so the statement is
            // refused for what it asks, not for a parse error.
            while !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
                self.bump();
            }
            return Ok(AdminCmd::EncryptLabelProperty { label, property });
        }
        self.expect_word("PROPERTY")?;
        let property = self.name_token("a property")?;
        let (realm, ns) = self.on_graph()?;
        let database = self.in_database()?;
        if self.eat_word("ENCRYPT") {
            if !self.eat_word("WITH") {
                return self.refuse("WITH KEY name");
            }
            self.expect_word("KEY")?;
            let key = self.name_token("a column key name")?;
            let searchable = if self.eat_word("MODE") {
                if self.eat_word("SEARCHABLE") {
                    true
                } else if self.eat_word("RANDOMIZED") {
                    false
                } else {
                    return self.refuse("RANDOMIZED or SEARCHABLE: there is no other mode");
                }
            } else {
                false
            };
            return Ok(AdminCmd::EncryptProperty { property, realm, ns, key, searchable }.of_database(database));
        }
        if self.eat_word("DECRYPT") {
            let force = self.eat_word("FORCE");
            return Ok(AdminCmd::DecryptProperty { property, realm, ns, force }.of_database(database));
        }
        let on = !self.eat_word("NO");
        self.expect_word("AUDIT")?;
        self.expect_word("READS")?;
        Ok(AdminCmd::AuditReads { property, realm, ns, on }.of_database(database))
    }

    /// An administrative statement. `starts_admin` said the cursor is on one.
    pub(crate) fn admin_cmd(&mut self) -> Result<AdminCmd, ParseError> {
        if databases::starts(self) {
            return self.database_cmd();
        }
        if self.eat_word("ALTER") || self.eat_kw("ALTER") {
            return self.alter();
        }
        if self.eat_kw("CREATE") {
            if self.eat_word("NAMESPACE") {
                let ns = self.admin_u32("a namespace number")?;
                self.expect_word("AS")?;
                if self.eat_word("SYSTEM") {
                    return Ok(AdminCmd::CreateNamespace { ns, owner: None });
                }
                if !self.eat_word("OVERLAY") {
                    return self.refuse("SYSTEM or OVERLAY FOR REALM n");
                }
                self.expect_word("FOR")?;
                self.expect_word("REALM")?;
                let owner = self.admin_u32("a realm number")?;
                return Ok(AdminCmd::CreateNamespace { ns, owner: Some(owner) });
            }
            if self.eat_word("COLUMN") {
                let (name, realm, ns, database) = self.column_key()?;
                return Ok(AdminCmd::CreateColumnKey { name, realm, ns }.of_database(database));
            }
            self.expect_word("ROLE")?;
            let name = self.name_token("a role name")?;
            let if_not_exists = if self.eat_kw("IF") {
                if !(self.eat_kw("NOT") && self.eat_kw("EXISTS")) {
                    return self.refuse("NOT EXISTS after IF");
                }
                true
            } else {
                false
            };
            let realm = if self.eat_kw("FOR") {
                self.expect_word("REALM")?;
                Some(self.admin_u32("a realm number")?)
            } else {
                None
            };
            return Ok(AdminCmd::CreateRole { name, realm, if_not_exists });
        }
        if self.eat_kw("DROP") {
            if self.eat_word("NAMESPACE") {
                let ns = self.admin_u32("a namespace number")?;
                if !self.eat_word("FOR") {
                    return self.refuse("FOR REALM r: a namespace is dropped in the realm the statement names");
                }
                self.expect_word("REALM")?;
                let realm = self.admin_u32("a realm number")?;
                return Ok(AdminCmd::DropNamespace { ns, realm });
            }
            if self.eat_word("REALM") {
                return Ok(AdminCmd::DropRealm { realm: self.admin_u32("a realm number")? });
            }
            if self.eat_word("COLUMN") {
                let (name, realm, ns, database) = self.column_key()?;
                if !self.eat_word("CASCADE") {
                    return self.refuse(
                        "CASCADE: dropping a column key destroys every value encrypted under it, and the statement must say so",
                    );
                }
                return Ok(AdminCmd::DropColumnKey { name, realm, ns }.of_database(database));
            }
            self.expect_word("ROLE")?;
            let name = self.name_token("a role name")?;
            let if_exists = if self.eat_kw("IF") {
                if !self.eat_kw("EXISTS") {
                    return self.refuse("EXISTS after IF");
                }
                true
            } else {
                false
            };
            let realm = self.role_realm()?;
            return Ok(AdminCmd::DropRole { name, if_exists, realm });
        }
        if self.eat_kw("SHOW") {
            if self.eat_word("ROLES") {
                return Ok(AdminCmd::ShowRoles);
            }
            if self.eat_word("REQUESTS") {
                return Ok(AdminCmd::ShowRequests);
            }
            if self.eat_word("NAMESPACES") {
                return Ok(AdminCmd::ShowNamespaces);
            }
            if self.eat_word("BACKUP") {
                return Ok(AdminCmd::ShowBackup);
            }
            if self.eat_word("LEGAL") {
                self.expect_word("HOLDS")?;
                return Ok(AdminCmd::ShowLegalHolds);
            }
            if self.eat_word("ENCRYPTED") {
                self.expect_word("PROPERTIES")?;
                let graph = if matches!(self.peek(), TokenKind::Keyword(k) if k.eq_ignore_ascii_case("ON")) {
                    Some(self.on_graph()?)
                } else {
                    None
                };
                let database = if graph.is_some() { self.in_database()? } else { None };
                return Ok(AdminCmd::ShowEncrypted { graph }.of_database(database));
            }
            self.expect_word("PRIVILEGES")?;
            let (mut on, mut role, mut user) = (None, None, None);
            if self.eat_kw("ON") {
                on = Some(self.admin_resource()?);
            } else if self.eat_kw("FOR") {
                if self.eat_word("ROLE") {
                    role = Some(self.name_token("a role name")?);
                } else {
                    user = Some(self.admin_user()?);
                }
            }
            return Ok(AdminCmd::ShowPrivileges { on, role, user });
        }
        let grant = self.eat_word("GRANT");
        let deny = !grant && self.eat_word("DENY");
        if grant || deny {
            if grant && self.eat_word("ROLE") {
                let role = self.name_token("a role name")?;
                let realm = self.role_realm()?;
                self.expect_word("TO")?;
                let user = self.admin_user()?;
                return Ok(AdminCmd::GrantRole { role, realm, user });
            }
            let action = self.admin_action()?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            let resource = self.admin_resource()?;
            self.expect_word("TO")?;
            let role = self.name_token("a role name")?;
            let condition = self.grant_condition()?;
            let valid_until = if !deny && self.eat_word("VALID") {
                self.expect_word("UNTIL")?;
                Some(self.admin_string("a time, as an RFC 3339 string")?)
            } else {
                None
            };
            return Ok(AdminCmd::Grant { deny, action, resource, role, condition, valid_until });
        }
        if self.eat_word("REVOKE") {
            if self.eat_word("SESSIONS") {
                if !self.eat_kw("FOR") {
                    return self.refuse("FOR");
                }
                return Ok(AdminCmd::RevokeSessions { user: self.admin_user()? });
            }
            if self.eat_word("ROLE") {
                let role = self.name_token("a role name")?;
                let realm = self.role_realm()?;
                self.expect_word("FROM")?;
                let user = self.admin_user()?;
                return Ok(AdminCmd::RevokeRole { role, realm, user });
            }
            let deny = if self.eat_word("GRANT") {
                Some(false)
            } else if self.eat_word("DENY") {
                Some(true)
            } else {
                None
            };
            let action = self.admin_action()?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            let resource = self.admin_resource()?;
            self.expect_word("FROM")?;
            let role = self.name_token("a role name")?;
            return Ok(AdminCmd::Revoke { deny, action, resource, role });
        }
        if self.eat_word("BIND") {
            if self.eat_word("REALM") {
                let realm = self.admin_u32("a realm number")?;
                self.expect_word("KEYS")?;
                self.expect_word("TO")?;
                let custodian = self.admin_string("the customer-held key's name, as a string")?;
                return Ok(AdminCmd::BindRealmKeys { realm, custodian });
            }
            self.expect_word("ORG")?;
            let org = self.admin_string("the organisation id, as a string")?;
            let issuer = if self.eat_word("ISSUER") {
                Some(self.admin_string("the issuer, as a string")?)
            } else {
                None
            };
            self.expect_word("TO")?;
            self.expect_word("REALM")?;
            let realm = self.admin_u32("a realm number")?;
            return Ok(AdminCmd::BindOrg { org, issuer, realm });
        }
        if self.eat_word("UNBIND") {
            if self.eat_word("REALM") {
                let realm = self.admin_u32("a realm number")?;
                self.expect_word("KEYS")?;
                return Ok(AdminCmd::UnbindRealmKeys { realm });
            }
            self.expect_word("ORG")?;
            let org = self.admin_string("the organisation id, as a string")?;
            let issuer = if self.eat_word("ISSUER") {
                Some(self.admin_string("the issuer, as a string")?)
            } else {
                None
            };
            return Ok(AdminCmd::UnbindOrg { org, issuer });
        }
        let rotate = self.eat_word("ROTATE");
        if rotate && self.eat_word("COLUMN") {
            let (name, realm, ns, database) = self.column_key()?;
            let reseal = self.eat_word("RESEAL");
            return Ok(AdminCmd::RotateColumnKey { name, realm, ns, reseal }.of_database(database));
        }
        let destroy = !rotate && self.eat_word("DESTROY");
        if rotate || destroy {
            self.expect_word("KEYS")?;
            if !self.eat_kw("FOR") {
                return self.refuse("FOR");
            }
            self.expect_word("REALM")?;
            let realm = self.admin_u32("a realm number")?;
            return Ok(if destroy { AdminCmd::DestroyKeys { realm } } else { AdminCmd::RotateKeys { realm } });
        }
        if self.eat_word("APPROVE") {
            self.expect_word("REQUEST")?;
            return Ok(AdminCmd::ApproveRequest { id: self.admin_string("the request id, as a string")? });
        }
        let set = self.eat_kw("SET");
        if set || self.eat_word("RELEASE") {
            self.expect_word("LEGAL")?;
            self.expect_word("HOLD")?;
            if !self.eat_kw("ON") {
                return self.refuse("ON REALM r: a legal hold is on one realm's records");
            }
            self.expect_word("REALM")?;
            let realm = self.admin_u32("a realm number")?;
            return Ok(if set {
                AdminCmd::SetLegalHold { realm }
            } else {
                AdminCmd::ReleaseLegalHold { realm }
            });
        }
        if self.eat_word("BACKUP") {
            self.expect_word("STORE")?;
            self.expect_word("TO")?;
            let to = self.admin_string("the directory to back the store up into, as a string")?;
            if to.trim().is_empty() {
                return self.refuse("a directory to back the store up into");
            }
            return Ok(AdminCmd::BackupStore { to });
        }
        if self.eat_word("ERASE") {
            self.expect_word("SUBJECT")?;
            let named = self.admin_string("the subject and its issuer, as a string: 'subject@issuer'")?;
            // Split at the last `@`: an issuer is `local`, `cert` or a URL,
            // and a subject may be an address that holds one.
            let (subject, issuer) = if self.eat_word("ISSUER") {
                (named, self.admin_string("the issuer, as a string")?)
            } else {
                match named.rsplit_once('@') {
                    Some((s, i)) => (s.to_string(), i.to_string()),
                    None => {
                        return self.refuse(
                            "'subject@issuer', or 'subject' ISSUER 'issuer': an erasure is for good, so it names \
                             the issuer that vouches for its subject",
                        );
                    }
                }
            };
            if subject.is_empty() || issuer.is_empty() {
                return self.refuse("a subject and an issuer, neither of them empty");
            }
            return Ok(AdminCmd::EraseSubject { subject, issuer });
        }
        self.refuse("an administrative statement")
    }
}
