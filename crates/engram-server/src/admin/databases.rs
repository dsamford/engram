//! The statements that make and list a namespace's databases.
//!
//! | statement | needs |
//! |---|---|
//! | `CREATE DATABASE` | `TenantSchema(r)`: the realm's own administrator |
//! | `CREATE OR REPLACE DATABASE` over one that exists, `DROP DATABASE` | the same, and under dual control a second principal: another administrator of the realm, or a key administrator |
//! | `START DATABASE`, `STOP DATABASE`, `ALTER DATABASE … SET ACCESS` | `TenantSchema(r)`; each is undone by its opposite, so one principal is enough |
//! | `DROP NAMESPACE n` of a database that is closed | a key administrator, and a second principal likewise |
//! | `SHOW DATABASES` | nothing: it lists what its session may open |
//! | a grant `ON GRAPH r/n DATABASE name` | what a grant on the graph needs |
//!
//! **The right is asked before the name is looked up.** Whoever may not make
//! a database is told so whether or not there is one of the name, and whoever
//! may not see one finds it as absent as one there never was. Only the
//! realm's own administrator is told that a name is taken or that the
//! namespace is full.
//!
//! **A drop is a namespace's.** The list says first that the database is
//! going, which takes its name and closes its number; then its keys are
//! destroyed, its graph is let go of, its files are removed and its rows are
//! dropped, by what does that for `DROP NAMESPACE`. A stop between any two
//! leaves it named in the list as going, and the next start goes on. On a
//! store that does not seal there is no key to destroy: the rows are what
//! there is, and each start asks for them again until none is held.
//!
//! **A home takes its databases with it.** `DROP NAMESPACE` of a namespace
//! that has some drops each of them, on the record, before it answers, and so
//! do `DESTROY KEYS` and `DROP REALM` for those of every namespace of the
//! realm. Whoever approves one is told how many go, and none of their names.
//!
//! A drop that waits for its second principal is filed as the request for a
//! namespace's drop, by the number: the one form of it that every release
//! reads.
//!
//! **A name is its tenant's text.** Whoever runs the server is told of a
//! database by its home and by the identity it was given when it was made,
//! which its tenant finds in `SHOW DATABASES YIELD databaseID`: so on the
//! audit record, in `SHOW REQUESTS`, and in `SHOW PRIVILEGES` to whoever
//! administers no realm.
//!
//! A grant on a database is stored as one on the graph `realm/number`, which
//! a release without databases reads, and which reaches nothing there.

use engram_audit::{DdlTarget, SchemaName};
use engram_authz::{AdminRight, PolicySnapshot, RequestOp, Resource};
use engram_bolt::server::may_see;
use engram_bolt::{AdminContext, AdminRefusal};
use engram_cypher::admin::databases::{DatabaseChange, DatabaseCmd, ShowDatabases, WhichDatabases};
use engram_cypher::{AdminCmd, AdminResource, Value};
use engram_graph::QueryResult;
use engram_key::{Namespace, Realm};
use engram_store::{NamespaceRegistry, SYSTEM_REALM, Store, SystemWriteCap};

use super::{
    Administration, Gone, ddl_on, deny, describe, done, failed, failed_over, invalid, listed, record, reserved_realm,
    table, text,
};
use super::format_rfc3339;
use crate::databases::{Database, Databases, HOME, NewDatabase, NotMade, State};

/// What a `CREATE DATABASE` answers for a database in the state its name
/// asks for: Neo4j's columns for a statement that waited, and in `message`
/// who reaches the database.
fn made(name: &str, how: &str) -> QueryResult {
    table(
        &["address", "state", "message", "success"],
        vec![vec![
            Value::Null,
            text("CaughtUp"),
            text(format!(
                "database {name} {how}. A role granted ON REALM reaches every database of the realm, this one \
                 too; a grant or a deny ON GRAPH holds for the one database it names, and for no other"
            )),
            Value::Bool(true),
        ]],
    )
}

/// Why no database was made, as its client is told.
fn not_made(e: NotMade) -> AdminRefusal {
    match e {
        NotMade::Name(why) => invalid(why),
        NotMade::Exists => AdminRefusal::new(
            "Neo.ClientError.Database.ExistingDatabaseFound",
            "the namespace has a database of this name",
        ),
        NotMade::Full(0) => AdminRefusal::new(
            "Neo.ClientError.Database.DatabaseLimitReached",
            "this server makes no databases: its configuration gives a namespace room for none beside its home",
        ),
        NotMade::Full(most) => AdminRefusal::new(
            "Neo.ClientError.Database.DatabaseLimitReached",
            format!("the namespace has room for {most} databases beside its home, and has no more left"),
        ),
        NotMade::Closed => failed(
            "a database of this namespace is closed, because its row in the list of databases cannot be read or \
             contradicts another: no other is made here until it is dropped for good. The server's log says which, \
             and how"
                .into(),
        ),
        NotMade::NoNumber => failed("no free number was drawn for the database; retry".into()),
        NotMade::Keys(e) => failed_over(SYSTEM_REALM, "the key table could not be read", &e),
        NotMade::Store(e) => failed_over(SYSTEM_REALM, "the list of databases could not be written", &e),
        // Its caller holds the refusal, and answers with that.
        NotMade::Unrecorded => AdminRefusal::audit_unavailable(),
        NotMade::DropsHeld { most, next_ms } => AdminRefusal::new(
            "Neo.ClientError.Database.DatabaseLimitReached",
            match next_ms {
                Some(ms) => format!(
                    "the realm has dropped the {most} databases it may in a day, and may drop the next at {}: a \
                     CREATE OR REPLACE over a database that exists drops one too",
                    format_rfc3339(ms)
                ),
                None => "this server lets no realm drop a database itself: ask a key administrator".to_string(),
            },
        ),
        NotMade::NotThere => AdminRefusal::new(
            "Neo.ClientError.Database.DatabaseNotFound",
            "the namespace has no database of this name",
        ),
    }
}

/// The words of the statement that makes a database `to`.
pub(super) fn change_word(to: DatabaseChange) -> &'static str {
    match to {
        DatabaseChange::Start => "START DATABASE",
        DatabaseChange::Stop => "STOP DATABASE",
        DatabaseChange::ReadOnly | DatabaseChange::ReadWrite => "ALTER DATABASE",
    }
}

/// Why the database a statement changes is not one of the list, where its
/// name says so: the home is the namespace itself, which has no row to say
/// that it is stopped, and `system` has no graph.
fn changes_none(name: &str) -> Result<(), AdminRefusal> {
    if name.eq_ignore_ascii_case(HOME) {
        return Err(invalid(
            "`neo4j` is the namespace's home database, which is always online and takes writes: it is not stopped, \
             started, nor set READ ONLY. To keep a role out of it, or from writing there, take its right away: \
             REVOKE READ or REVOKE WRITE ON GRAPH realm/namespace FROM role",
        ));
    }
    if name.eq_ignore_ascii_case("system") {
        return Err(invalid(
            "`system` has no graph, and is not stopped, started, nor set READ ONLY: it is where administrative \
             statements are sent",
        ));
    }
    Ok(())
}

/// `d` as whoever runs the server is told of it: by its home and its
/// identity, and never by its name.
fn unnamed(d: &Database) -> String {
    format!("graph {}/{} databaseID {}", d.realm.0, d.home.0, d.identity())
}

/// What the record of a statement on `d` names.
fn database_target(d: &Database) -> DdlTarget {
    DdlTarget {
        resource: Some(SchemaName(unnamed(d))),
        ..DdlTarget::graph(d.realm, d.number)
    }
}

/// `CREATE DATABASE`, once its caller may: the database made, or what stands
/// in its way. `record` is asked with the database as it will be, before it
/// is written.
fn create(
    databases: &Databases,
    store: &Store,
    registry: &NamespaceRegistry,
    cap: &SystemWriteCap,
    new: NewDatabase<'_>,
    (or_replace, if_not_exists): (bool, bool),
    record: &mut dyn FnMut(&Database) -> bool,
) -> Result<QueryResult, AdminRefusal> {
    let rng = engram_crypto::SystemKeyRng::new();
    let made_now = databases.make_recorded(
        store,
        registry,
        cap,
        new,
        &mut |b| engram_crypto::KeyRng::fill(&rng, b),
        record,
    );
    match made_now {
        Ok(d) => Ok(made(&d.name, "is made and online")),
        Err(NotMade::Exists) if if_not_exists => Ok(made(&new.name.to_ascii_lowercase(), "was there and is left as it is")),
        // The one there was is dropped already: this is another, made since.
        Err(NotMade::Exists) if or_replace => Err(failed(
            "a database of this name was made while the one before it was dropped; run the statement again".into(),
        )),
        Err(e) => Err(not_made(e)),
    }
}

/// `answer`, a `CREATE OR REPLACE`'s, where the database there was, under
/// `(realm, number)`, is dropped and none has its name: a refusal says so, or
/// whoever asked takes it that the old one stands.
fn telling_what_is_gone(
    databases: &Databases,
    (realm, home, name): (Realm, Namespace, &str),
    number: Namespace,
    answer: Result<QueryResult, AdminRefusal>,
) -> Result<QueryResult, AdminRefusal> {
    answer.map_err(|mut refused| {
        if databases.at(realm, number).is_none() && databases.find(realm, home, name).is_none() {
            refused.message = format!(
                "The database there was is dropped, and the new one was not made: run CREATE DATABASE. {}",
                refused.message
            );
        }
        refused
    })
}

/// The listing `show` asks for: the home, those of `databases`, and `system`,
/// which is a name for the administrative statements and has no graph.
///
/// Every column there is, where a `YIELD` follows; those Neo4j shows of
/// itself, where none does. One this server knows nothing of is null.
fn show(show: &ShowDatabases, databases: &[std::sync::Arc<Database>]) -> QueryResult {
    let which = &show.which;
    let all = show.tail.as_ref().is_some_and(|t| t.yields);
    let mut columns = vec![
        "name",
        "type",
        "aliases",
        "access",
        "databaseID",
        "serverID",
        "address",
        "role",
        "writer",
        "requestedStatus",
        "currentStatus",
        "statusMessage",
        "default",
        "home",
        "currentPrimariesCount",
        "currentSecondariesCount",
        "requestedPrimariesCount",
        "requestedSecondariesCount",
        "creationTime",
        "lastStartTime",
        "lastStopTime",
        "store",
        "lastCommittedTxn",
        "replicationLag",
        "constituents",
        "options",
    ];
    // Shown only where a `YIELD` asks.
    const ASKED_FOR: [&str; 13] = [
        "options",
        "databaseID",
        "serverID",
        "currentPrimariesCount",
        "currentSecondariesCount",
        "requestedPrimariesCount",
        "requestedSecondariesCount",
        "creationTime",
        "lastStartTime",
        "lastStopTime",
        "store",
        "lastCommittedTxn",
        "replicationLag",
    ];
    fn said(column: &str) -> bool {
        column == "default" || column == "home"
    }
    let row = |name: &str, kind: &str, of: Option<&Database>| {
        let read_only = of.is_some_and(|d| d.read_only);
        let online = of.is_none_or(|d| d.state == State::Online);
        let status = if online { "online" } else { "offline" };
        let home = name == HOME;
        vec![
            text(name),
            text(kind),
            Value::List(std::sync::Arc::default()),
            text(if read_only { "read-only" } else { "read-write" }),
            of.map_or(Value::Null, |d| text(d.identity())),
            Value::Null,
            Value::Null,
            text("primary"),
            Value::Bool(true),
            text(status),
            text(status),
            text(""),
            Value::Bool(home),
            Value::Bool(home),
            Value::Int(1),
            Value::Int(0),
            Value::Null,
            Value::Null,
            of.map_or(Value::Null, Database::made_at),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::List(std::sync::Arc::default()),
            Value::Map(std::collections::BTreeMap::new()),
        ]
    };
    let mut rows = vec![row(HOME, "standard", None)];
    rows.extend(databases.iter().map(|d| row(&d.name, "standard", Some(d.as_ref()))));
    rows.push(row("system", "system", None));
    let only = match which {
        WhichDatabases::All => None,
        WhichDatabases::Named(name) => Some(name.to_ascii_lowercase()),
        WhichDatabases::Home | WhichDatabases::Default => Some(HOME.to_string()),
    };
    if let Some(only) = only {
        rows.retain(|r| r[0] == text(only.as_str()));
    } else {
        // In the order of their names, as Neo4j lists them.
        rows.sort_by(|a, b| match (&a[0], &b[0]) {
            (Value::Str(a), Value::Str(b)) => a.cmp(b),
            _ => std::cmp::Ordering::Equal,
        });
    }
    // One asked for as the home, or as the default, is not told that it is.
    let as_home = matches!(which, WhichDatabases::Home | WhichDatabases::Default);
    let left_out = |c: &str| (as_home && said(c)) || (!all && ASKED_FOR.contains(&c));
    if as_home || !all {
        let at: Vec<usize> = (0..columns.len()).filter(|i| !left_out(columns[*i])).collect();
        rows = rows.into_iter().map(|r| at.iter().map(|i| r[*i].clone()).collect()).collect();
        columns.retain(|c| !left_out(c));
    }
    table(&columns, rows)
}

impl Administration {
    /// A statement on databases.
    pub(super) fn database_statement(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        cmd: &DatabaseCmd,
    ) -> Result<QueryResult, AdminRefusal> {
        // What a replacement stands to destroy, told to nobody who may not.
        let databases = self.registry.databases();
        let replaces = match cmd {
            DatabaseCmd::Create { name, or_replace: true, graph, .. } => graph
                .map(|(r, n)| (Realm(r), Namespace(n)))
                .or(cx.home())
                .filter(|(realm, _)| cx.caller.policy.has_right(AdminRight::TenantSchema(*realm)))
                .and_then(|(realm, home)| databases.find(realm, home, name).map(|d| ((realm, home, name.as_str()), d.number))),
            _ => None,
        };
        let answer = self.on_databases(cx, word, cmd);
        match replaces {
            Some((of, number)) => telling_what_is_gone(databases, of, number, answer),
            None => answer,
        }
    }

    fn on_databases(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        cmd: &DatabaseCmd,
    ) -> Result<QueryResult, AdminRefusal> {
        match cmd {
            DatabaseCmd::Create {
                name,
                or_replace,
                if_not_exists,
                graph,
            } => {
                let named = graph.map(|(r, n)| (Realm(r), Namespace(n)));
                let Some((realm, home)) = named.or(cx.home()) else {
                    return Err(invalid(
                        "this session is bound to no graph: say which namespace the database is of, with ON GRAPH \
                         realm/namespace after its name",
                    ));
                };
                // The right first: whoever has none learns nothing of the
                // name, nor of the namespace.
                if !cx.caller.policy.has_right(AdminRight::TenantSchema(realm)) {
                    let on = format!("{}/{}", realm.0, home.0);
                    return Err(deny(cx, word, on, "this session may not make databases".into()));
                }
                self.may_have_databases(realm, home)?;
                // Over one that exists it destroys what a drop destroys, and
                // waits for whom a drop waits for.
                if *or_replace {
                    if let Some(there) = self.registry.databases().find(realm, home, name) {
                        self.registry.databases().may_replace(realm, home).map_err(not_made)?;
                        self.may_drop_one(realm, cx.caller.now_ms)?;
                        if self.options.dual_control {
                            let mut asked = self.request(
                                cx,
                                RequestOp::DropNamespace {
                                    realm,
                                    ns: there.number,
                                },
                                "request DROP DATABASE for CREATE OR REPLACE",
                            )?;
                            // What is filed is the drop alone: whoever asked
                            // is told that the rest is still to be done.
                            asked.columns.push("message".to_string());
                            for row in &mut asked.rows {
                                row.push(text(
                                    "the drop of the database there is waits for a second principal, and makes none in \
                                     its place: once it is approved, run CREATE DATABASE",
                                ));
                            }
                            return Ok(asked);
                        }
                        self.drop_now(cx, "DROP DATABASE", &there)?;
                        self.test_point("replace: the old one dropped, the new one not made");
                    }
                }
                let new = NewDatabase {
                    realm,
                    home,
                    name,
                    now_ms: cx.caller.now_ms,
                };
                // Under the lock namespaces are declared, dropped and
                // shredded under, and asked again there: the home is not
                // dropped between the check and the row.
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                self.may_have_databases(realm, home)?;
                let mut unrecorded = None;
                let answer = create(
                    self.registry.databases(),
                    &self.store,
                    &self.registry.load(),
                    &self.cap,
                    new,
                    (*or_replace, *if_not_exists),
                    &mut |d| {
                        // Grants and column keys outlive a drop, as the
                        // record of what was. One that names this number is
                        // of a database whose own row is gone, and would be
                        // this one's too.
                        let live = self.live.load();
                        let named = |r: &Resource| {
                            matches!(r, Resource::Namespace(r, n)
                                | Resource::Label { realm: r, ns: n, .. }
                                | Resource::RelType { realm: r, ns: n, .. }
                                | Resource::Property { realm: r, ns: n, .. } if (*r, *n) == (d.realm, d.number))
                        };
                        if live.grants().iter().any(|g| named(g.resource())) || live.columns_of(d.realm, d.number).is_some() {
                            unrecorded = Some(failed("the number drawn for the database was another's; retry".into()));
                            return false;
                        }
                        let target = database_target(d);
                        match ddl_on(cx, word, target) {
                            Ok(()) => true,
                            Err(e) => {
                                unrecorded = Some(e);
                                false
                            }
                        }
                    },
                );
                match unrecorded {
                    Some(e) => Err(e),
                    None => answer,
                }
            }
            DatabaseCmd::Drop { name, if_exists, graph } => {
                let named = graph.map(|(r, n)| (Realm(r), Namespace(n)));
                let Some((realm, home)) = named.or(cx.home()) else {
                    return Err(invalid(
                        "this session is bound to no graph: say which namespace the database is of, with ON GRAPH \
                         realm/namespace after its name",
                    ));
                };
                if !cx.caller.policy.has_right(AdminRight::TenantSchema(realm)) {
                    let on = format!("{}/{}", realm.0, home.0);
                    return Err(deny(cx, word, on, "this session may not drop databases".into()));
                }
                if name.eq_ignore_ascii_case(HOME) || name.eq_ignore_ascii_case("system") {
                    return Err(invalid(
                        "a namespace's home database and `system` are not dropped by this statement: DROP NAMESPACE \
                         drops the namespace itself, which is its home",
                    ));
                }
                let Some(there) = self.registry.databases().find(realm, home, name) else {
                    if *if_exists {
                        return Ok(done());
                    }
                    return Err(AdminRefusal::new(
                        "Neo.ClientError.Database.DatabaseNotFound",
                        "the namespace has no database of this name",
                    ));
                };
                self.may_drop_one(realm, cx.caller.now_ms)?;
                if self.options.dual_control {
                    return self.request(
                        cx,
                        RequestOp::DropNamespace {
                            realm,
                            ns: there.number,
                        },
                        "request DROP DATABASE",
                    );
                }
                self.drop_now(cx, word, &there)?;
                Ok(done())
            }
            DatabaseCmd::Change {
                name,
                to,
                if_exists,
                graph,
            } => {
                let named = graph.map(|(r, n)| (Realm(r), Namespace(n)));
                let Some((realm, home)) = named.or(cx.home()) else {
                    return Err(invalid(
                        "this session is bound to no graph: say which namespace the database is of, with ON GRAPH \
                         realm/namespace after what is changed",
                    ));
                };
                if !cx.caller.policy.has_right(AdminRight::TenantSchema(realm)) {
                    let on = format!("{}/{}", realm.0, home.0);
                    return Err(deny(cx, word, on, "this session may not change databases".into()));
                }
                changes_none(name)?;
                // Under the lock databases are made and dropped under.
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut unrecorded = None;
                let changed = self.registry.databases().change(
                    &self.store,
                    &self.registry.load(),
                    &self.cap,
                    (realm, home, name),
                    *to,
                    &mut |d| {
                        unrecorded = ddl_on(cx, word, database_target(d)).err();
                        unrecorded.is_none()
                    },
                );
                match (unrecorded, changed) {
                    (Some(e), _) => Err(e),
                    (None, Err(NotMade::NotThere)) if *if_exists => Ok(done()),
                    (None, changed) => changed.map(|()| done()).map_err(not_made),
                }
            }
            DatabaseCmd::Show(which) => {
                let Some((realm, home)) = cx.home() else {
                    return Err(invalid(
                        "this session is bound to no graph, and SHOW DATABASES lists those of its session's namespace",
                    ));
                };
                listed(cx, word)?;
                let policy = cx.caller.policy;
                let mut databases = self.registry.databases().of(realm, home);
                // Whoever is shown one here is told by its name that it is
                // stopped, where they would use it.
                databases.retain(|d| may_see(policy, d.realm, d.number));
                Ok(show(which, &databases))
            }
        }
    }

    /// Drop `there`, on nobody's word but its caller's: on the record first.
    fn drop_now(&self, cx: &mut AdminContext<'_>, word: &'static str, there: &Database) -> Result<(), AdminRefusal> {
        ddl_on(cx, word, database_target(there))?;
        record(cx, engram_audit::AuditEvent::namespace_key("drop database", there.realm, there.number, 0))?;
        self.drop_database(there.realm, there.number, cx.caller.now_ms)
    }

    /// Drop the database under `(realm, number)`, whether it has a name, is
    /// closed or is going already: the list says so first, then its keys and
    /// all that is its go. Asked again for one that is gone, it changes
    /// nothing. An error after the list says that it is going leaves the rest
    /// to the next start ([`Administration::finish_database_drops`]). A
    /// tenant's drop, held to its realm's bound for a day.
    pub(super) fn drop_database(&self, realm: Realm, number: Namespace, now_ms: u64) -> Result<(), AdminRefusal> {
        self.drop_one(realm, number, now_ms, true)
    }

    /// Whether `realm` may drop one more database itself today: asked before
    /// its drop goes on the record.
    fn may_drop_one(&self, realm: Realm, now_ms: u64) -> Result<(), AdminRefusal> {
        self.registry.databases().may_drop(realm, now_ms).map_err(not_made)
    }

    /// Whether the drop of `(realm, number)`, approved by a second principal,
    /// may be carried out today. One that is closed is a key administrator's
    /// to drop, and one going already goes on: neither is held. Any other is
    /// refused in a build that serves no databases, and its request stays for
    /// one that does, or to its end.
    pub(super) fn may_drop_approved(&self, realm: Realm, number: Namespace, now_ms: u64) -> Result<(), AdminRefusal> {
        match self.registry.databases().at(realm, number) {
            Some(_) if !engram_bolt::server::databases_are_served() => Err(AdminRefusal::new(
                "Neo.ClientError.Statement.NotSupported",
                "this build serves no databases, and drops none on its own: the request is left as it was, for a build \
                 that serves them",
            )),
            Some(_) => self.may_drop_one(realm, now_ms),
            None => Ok(()),
        }
    }

    /// The drop [`Administration::may_drop_approved`] was asked of.
    pub(super) fn drop_approved(&self, realm: Realm, number: Namespace, now_ms: u64) -> Result<(), AdminRefusal> {
        let held = self.registry.databases().at(realm, number).is_some();
        self.drop_one(realm, number, now_ms, held)
    }

    /// [`Administration::drop_database`] of one that no bound holds: it goes with its home or its
    /// realm, or on a key administrator's word, or its drop began before.
    fn drop_unheld(&self, realm: Realm, number: Namespace, now_ms: u64) -> Result<(), AdminRefusal> {
        self.drop_one(realm, number, now_ms, false)
    }

    fn drop_one(&self, realm: Realm, number: Namespace, now_ms: u64, held: bool) -> Result<(), AdminRefusal> {
        let databases = self.registry.databases();
        {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            let declared = self.registry.load();
            let begun = if held {
                databases.begin_drop(&self.store, &declared, &self.cap, realm, number, now_ms)
            } else {
                databases.begin_drop_unheld(&self.store, &declared, &self.cap, realm, number, now_ms)
            };
            begun.map_err(not_made)?;
        }
        // The list says that it goes, so it does, whatever stops here: every
        // handle on its graph is marked before the first of its keys goes, a
        // batch of a statement under way asks the mark as it commits, and the
        // mark is never taken back.
        let _going = engram_graph::going::begins(&self.store, engram_graph::going::What::Graph(realm, number));
        // A shredded realm's keys are destroyed already, this one's with
        // them.
        if self.store.at_rest().is_some() && !self.live.load().is_shredded(realm) {
            if let Err(e) = self.shred_namespace(realm, number, now_ms) {
                // It goes all the same, and nobody opens it again: what stands on it ends
                // now, whatever the next start has to finish.
                self.end_what_stands_on(engram_graph::going::What::Graph(realm, number));
                return Err(e);
            }
        } else {
            {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut next = PolicySnapshot::clone(&self.live.load());
                next.drop_namespace(realm, number);
                self.registry.retire(&next);
                self.live.store(std::sync::Arc::new(next));
            }
            (self.evict)(Gone::Database(realm, number));
            self.end_what_stands_on(engram_graph::going::What::Graph(realm, number));
        }
        databases.await_purge(&self.store, realm, number, now_ms);
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        databases
            .settle(&self.store, &self.registry.load(), &self.cap, now_ms, false)
            .map_err(not_made)
    }

    /// Drop the namespace `(realm, home)` and every database it has, those
    /// first: a stop between leaves the home standing, for the same
    /// statement to go on with. Each is on the record before any is touched.
    /// Asked for once more after the home is gone, since one could be made
    /// until then and none can from then on. How many keys of the home's own
    /// were destroyed.
    pub(super) fn drop_with_its_databases(
        &self,
        cx: &mut AdminContext<'_>,
        realm: Realm,
        home: Namespace,
    ) -> Result<usize, AdminRefusal> {
        let recorded = self.record_databases_of(cx, realm, Some(home))?;
        self.drop_databases_of(cx, realm, Some(home), &recorded)?;
        self.test_point("drop a home: its databases gone, itself not yet");
        let keys = self.shred_namespace(realm, home, cx.caller.now_ms);
        // A CREATE looks whether its home stands, and lists what it made,
        // under one hold of `lock`; the policy takes this drop under another.
        // So whatever a CREATE made before is listed by now, and one after
        // finds the home dropped. The keys gone and the rest stopped, the
        // home is dropped all the same.
        let gone = if self.live.load().is_dropped(realm, home) {
            self.drop_databases_of(cx, realm, Some(home), &recorded)
        } else {
            Ok(())
        };
        let keys = keys?;
        // Its home's drop has a purge of its own where the home held a row;
        // what the databases held goes with that one, and where the home was
        // empty with this.
        if !recorded.is_empty() {
            self.store.purge_dropped_rows();
        }
        gone.map(|()| keys)
    }

    /// Run `shred`, which destroys the keys of `realm`, and drop every
    /// database of its namespaces: each on the record before, and each off
    /// the list after, since its key goes with the realm's. A shred that is
    /// recorded and stopped has destroyed them all the same.
    pub(super) fn shred_with_its_databases<T>(
        &self,
        cx: &mut AdminContext<'_>,
        realm: Realm,
        shred: impl FnOnce() -> Result<T, AdminRefusal>,
    ) -> Result<T, AdminRefusal> {
        let recorded = self.record_databases_of(cx, realm, None)?;
        let shredded = shred();
        let gone = if self.live.load().is_shredded(realm) {
            self.drop_databases_of(cx, realm, None, &recorded)
        } else {
            Ok(())
        };
        let shredded = shredded?;
        gone.map(|()| shredded)
    }

    /// Put the drop of every database that stands there on the record: their
    /// numbers.
    fn record_databases_of(
        &self,
        cx: &mut AdminContext<'_>,
        realm: Realm,
        home: Option<Namespace>,
    ) -> Result<Vec<Namespace>, AdminRefusal> {
        let numbers = self.registry.databases().standing_of(realm, home);
        for number in &numbers {
            record(cx, engram_audit::AuditEvent::namespace_key("drop database", realm, *number, 0))?;
        }
        Ok(numbers)
    }

    /// Drop every database that stands there, and record those `recorded`
    /// does not hold.
    fn drop_databases_of(
        &self,
        cx: &mut AdminContext<'_>,
        realm: Realm,
        home: Option<Namespace>,
        recorded: &[Namespace],
    ) -> Result<(), AdminRefusal> {
        for number in self.registry.databases().standing_of(realm, home) {
            if !recorded.contains(&number) {
                record(cx, engram_audit::AuditEvent::namespace_key("drop database", realm, number, 0))?;
            }
            self.drop_unheld(realm, number, cx.caller.now_ms)?;
        }
        Ok(())
    }

    /// `op` as whoever may approve it is told it: with how many databases go
    /// with it, by their number and by no name.
    pub(super) fn asked_for(&self, op: &RequestOp) -> String {
        let databases = self.registry.databases();
        let with = match op {
            RequestOp::DropNamespace { realm, ns } if databases.hides(*realm, *ns) => {
                // By what its tenant knows it by too, so whoever approves
                // can ask which it is. One that is closed has its number
                // alone.
                return databases.at(*realm, *ns).map_or_else(|| op.describe(), |d| format!("DROP DATABASE of {}", unnamed(&d)));
            }
            RequestOp::DropNamespace { realm, ns } => databases.standing_of(*realm, Some(*ns)),
            RequestOp::DropColumnKey { realm, ns, .. }
            | RequestOp::DecryptProperty { realm, ns, .. }
            | RequestOp::NoAuditReads { realm, ns, .. }
            | RequestOp::ResealColumnKey { realm, ns, .. } => {
                let numbers = format!("GRAPH {}/{}", realm.0, ns.0);
                return databases.at(*realm, *ns).map_or_else(
                    || op.describe(),
                    |d| op.describe().replacen(&numbers, &unnamed(&d).replacen("graph", "GRAPH", 1), 1),
                );
            }
            RequestOp::DestroyKeys(realm) | RequestOp::DropRealm(realm) => databases.standing_of(*realm, None),
            _ => Vec::new(),
        };
        match with.len() {
            0 => op.describe(),
            1 => format!("{}, and 1 database with it", op.describe()),
            n => format!("{}, and {n} databases with it", op.describe()),
        }
    }

    /// At a start, before anything is served: go on with every drop a stop
    /// left, and with those of databases whose home a release that does not
    /// know of them dropped. What the operator is told of one that stops
    /// again.
    pub fn finish_database_drops(&self, now_ms: u64) -> Vec<String> {
        let databases = self.registry.databases();
        let mut said = Vec::new();
        for (realm, number) in databases.unfinished() {
            if let Err(e) = self.drop_unheld(realm, number, now_ms) {
                said.push(format!(
                    "the drop of database {} of realm {} stopped again, and the next start goes on with it: {}",
                    number.0, realm.0, e.message
                ));
            }
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = databases.settle(&self.store, &self.registry.load(), &self.cap, now_ms, true) {
            said.push(format!("the rows of dropped databases could not be settled: {}", not_made(e).message));
        }
        said
    }

    /// `DROP NAMESPACE number` of a database that is closed, whose row gives
    /// it no name to be dropped by. Its caller holds the right to it.
    pub(super) fn drop_closed_database(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        realm: Realm,
        number: Namespace,
    ) -> Result<QueryResult, AdminRefusal> {
        if self.options.dual_control {
            return self.request(cx, RequestOp::DropNamespace { realm, ns: number }, "request DROP NAMESPACE");
        }
        ddl_on(cx, word, DdlTarget::graph(realm, number))?;
        record(cx, engram_audit::AuditEvent::namespace_key("drop database", realm, number, 0))?;
        self.drop_unheld(realm, number, cx.caller.now_ms)?;
        Ok(done())
    }

    /// Whether `op` is a database's drop, and this session one who may ask
    /// for it: its realm's own administrator, beside whoever may approve a
    /// namespace's.
    pub(super) fn may_approve_a_database_drop(&self, cx: &AdminContext<'_>, op: &RequestOp) -> bool {
        matches!(op, RequestOp::DropNamespace { realm, ns }
            if self.registry.databases().hides(*realm, *ns)
                && cx.caller.policy.has_right(AdminRight::TenantSchema(*realm)))
    }

    /// Whether `(realm, home)` is a namespace a database can be of: one of a
    /// tenant, served now.
    fn may_have_databases(&self, realm: Realm, home: Namespace) -> Result<(), AdminRefusal> {
        let live = self.live.load();
        let served = !reserved_realm(realm)
            && self.registry.load().serves(realm, home)
            && !self.registry.databases().hides(realm, home)
            && !live.is_dropped(realm, home)
            && !live.is_shredded(realm);
        if served {
            return Ok(());
        }
        Err(invalid(format!(
            "graph {}/{} is no tenant's namespace this server serves, and has no databases",
            realm.0, home.0
        )))
    }

    /// `cmd` with the database a grant, a revoke or a `SHOW PRIVILEGES`
    /// names put in its place: the graph its rows are under. `None`: it names
    /// none. A session that may grant nothing in the realm is given the
    /// home's graph instead, on which it is refused for want of its right,
    /// so it never learns whether there is a database of the name.
    pub(super) fn in_its_database(&self, cx: &AdminContext<'_>, cmd: &AdminCmd) -> Result<Option<AdminCmd>, AdminRefusal> {
        let on = match cmd {
            AdminCmd::Grant { resource, .. } | AdminCmd::Revoke { resource, .. } => Some(resource),
            AdminCmd::ShowPrivileges { on, .. } => on.as_ref(),
            _ => None,
        };
        let Some(AdminResource::InDatabase { name, of }) = on else {
            return Ok(None);
        };
        let Some((realm, home)) = graph_of(of) else {
            return Err(invalid("a database is named after a graph"));
        };
        let policy = cx.caller.policy;
        let looks = policy.has_right(AdminRight::TenantGrants(realm));
        // Whoever reviews the server's grants and none of the realm's is told
        // no name, so none it gives is looked up: it gives an identity.
        let reviews = matches!(cmd, AdminCmd::ShowPrivileges { .. }) && policy.has_right(AdminRight::ShowPrivileges);
        // A shared corpus is a namespace of the server's own, which has no
        // databases, and whoever grants on the server grants a read of it: a
        // name after it is no database's, and never the corpus itself.
        let shared = reserved_realm(realm) && policy.has_right(AdminRight::ManageGrants);
        let number = if !(looks || reviews || shared) || name.eq_ignore_ascii_case(HOME) {
            home
        } else {
            let found = self.database_called(realm, home, name, looks);
            found.map(|d| d.number).ok_or_else(|| {
                AdminRefusal::new(
                    "Neo.ClientError.Database.DatabaseNotFound",
                    format!("graph {}/{} has no database of this name", realm.0, home.0),
                )
            })?
        };
        let mut cmd = cmd.clone();
        match &mut cmd {
            AdminCmd::Grant { resource, .. } | AdminCmd::Revoke { resource, .. } => *resource = under(of, number),
            AdminCmd::ShowPrivileges { on, .. } => *on = Some(under(of, number)),
            _ => {}
        }
        Ok(Some(cmd))
    }

    /// The database a statement of administration calls `given`: by its name,
    /// where its session is told names (`named`), or by its identity, which
    /// the listings anybody may read give and nobody guesses. A name that
    /// spells an identity is a name to who is told names. None, in a build
    /// that serves no databases.
    pub(super) fn database_called(
        &self,
        realm: Realm,
        home: Namespace,
        given: &str,
        named: bool,
    ) -> Option<std::sync::Arc<Database>> {
        if !engram_bolt::server::databases_are_served() {
            return None;
        }
        let databases = self.registry.databases();
        let by_name = databases.find(realm, home, given).filter(|_| named);
        by_name.or_else(|| databases.of(realm, home).into_iter().find(|d| d.identity().eq_ignore_ascii_case(given)))
    }

    /// `r` as a listing names it to `cx`'s caller: a database's graph by its
    /// home and its name, to whoever grants in the realm, and by its home and
    /// its identity to anybody else; never by its number.
    pub(super) fn described(&self, cx: &AdminContext<'_>, r: &Resource) -> String {
        let said = describe(r);
        let (realm, ns) = match r {
            Resource::Namespace(realm, ns)
            | Resource::Label { realm, ns, .. }
            | Resource::RelType { realm, ns, .. }
            | Resource::Property { realm, ns, .. } => (*realm, *ns),
            Resource::Server | Resource::Realm(_) | Resource::Procedure(_) => return said,
        };
        said.replacen(&format!("{}/{}", realm.0, ns.0), &self.graph_told(cx, realm, ns), 1)
    }

    /// The graph `(realm, ns)` as `cx`'s caller is told of it: by its two
    /// numbers, or, a database's, as [`Administration::described`] says.
    pub(super) fn graph_told(&self, cx: &AdminContext<'_>, realm: Realm, ns: Namespace) -> String {
        let named = cx.caller.policy.has_right(AdminRight::TenantGrants(realm));
        let databases = self.registry.databases();
        match databases.at(realm, ns) {
            Some(d) if named => format!("{}/{} database {}", realm.0, d.home.0, d.name),
            Some(d) => format!("{}/{} databaseID {}", realm.0, d.home.0, d.identity()),
            // Of one that is gone, or closed, a grant can be left.
            None if databases.hides(realm, ns) => format!("{}/(a database that is gone)", realm.0),
            None => format!("{}/{}", realm.0, ns.0),
        }
    }
}

/// The graph `r` is of, where it is of one.
fn graph_of(r: &AdminResource) -> Option<(Realm, Namespace)> {
    match r {
        AdminResource::Graph { realm, ns }
        | AdminResource::Label { realm, ns, .. }
        | AdminResource::RelType { realm, ns, .. }
        | AdminResource::Property { realm, ns, .. } => Some((Realm(*realm), Namespace(*ns))),
        AdminResource::Server
        | AdminResource::Realm(_)
        | AdminResource::Procedure(_)
        | AdminResource::InDatabase { .. } => None,
    }
}

/// `r`, of the graph under `number` instead of the one it names.
pub(super) fn under(r: &AdminResource, number: Namespace) -> AdminResource {
    let mut r = r.clone();
    match &mut r {
        AdminResource::Graph { ns, .. }
        | AdminResource::Label { ns, .. }
        | AdminResource::RelType { ns, .. }
        | AdminResource::Property { ns, .. } => *ns = number.0,
        AdminResource::Server
        | AdminResource::Realm(_)
        | AdminResource::Procedure(_)
        | AdminResource::InDatabase { .. } => {}
    }
    r
}

/// The statements on databases where nobody logs on: a server with
/// authentication off, and an embedding with no security configuration.
/// Whoever reaches such a server may do anything there, this too.
pub struct Open {
    /// The store the list is in.
    pub store: Store,
    /// The namespaces declared, which nothing adds to while such a server
    /// runs.
    pub declared: std::sync::Arc<NamespaceRegistry>,
    /// What writes the catalogue's namespace, where the list is.
    pub cap: SystemWriteCap,
    /// The list, the one the server's resolver asks.
    pub databases: std::sync::Arc<Databases>,
    /// Lets go of a dropped database's graph, removes its files and has its
    /// rows dropped.
    pub evict: Box<dyn Fn(Realm, Namespace) + Send + Sync>,
    /// Ends the statements and transactions on it.
    pub ends: std::sync::Arc<crate::ends::Ends>,
}

impl Open {
    /// [`Administration`]'s drop of a database, where nobody administers:
    /// `held` to its realm's bound for a day, or not.
    fn drop_database(&self, realm: Realm, number: Namespace, held: bool) -> Result<(), AdminRefusal> {
        let now_ms = crate::unix_ms();
        let begun = if held {
            self.databases.begin_drop(&self.store, &self.declared, &self.cap, realm, number, now_ms)
        } else {
            self.databases.begin_drop_unheld(&self.store, &self.declared, &self.cap, realm, number, now_ms)
        };
        begun.map_err(not_made)?;
        // As `Administration::drop_one` marks it.
        let _going = engram_graph::going::begins(&self.store, engram_graph::going::What::Graph(realm, number));
        if let Some(at_rest) = self.store.at_rest() {
            // Recorded, it is a drop whatever is left of it to do.
            if let Err(e) = at_rest.drop_namespace(realm, number, &[]) {
                if !at_rest.ring().is_namespace_dropped(realm, number).unwrap_or(false) {
                    self.ends.end(engram_graph::going::What::Graph(realm, number));
                    return Err(failed_over(realm, "the database's keys could not be destroyed", &e));
                }
            }
        }
        (self.evict)(realm, number);
        self.ends.end(engram_graph::going::What::Graph(realm, number));
        self.databases.await_purge(&self.store, realm, number, now_ms);
        self.databases
            .settle(&self.store, &self.declared, &self.cap, now_ms, false)
            .map_err(not_made)
    }

    /// At a start: [`Administration::finish_database_drops`], where nobody
    /// administers.
    pub fn finish_database_drops(&self) -> Vec<String> {
        let mut said = Vec::new();
        for (realm, number) in self.databases.unfinished() {
            // Its drop has begun, or its home is gone: no bound holds it.
            if let Err(e) = self.drop_database(realm, number, false) {
                said.push(format!(
                    "the drop of database {} of realm {} stopped again, and the next start goes on with it: {}",
                    number.0, realm.0, e.message
                ));
            }
        }
        if let Err(e) = self.databases.settle(&self.store, &self.declared, &self.cap, crate::unix_ms(), true) {
            said.push(format!("the rows of dropped databases could not be settled: {}", not_made(e).message));
        }
        said
    }
}

impl engram_bolt::server::OpenDatabases for Open {
    fn execute(&self, home: (Realm, Namespace), cmd: &DatabaseCmd) -> Result<QueryResult, AdminRefusal> {
        let replaces = match cmd {
            DatabaseCmd::Create { name, or_replace: true, .. } => {
                self.databases.find(home.0, home.1, name).map(|d| ((home.0, home.1, name.as_str()), d.number))
            }
            _ => None,
        };
        let answer = crate::ends::Ends::answered(Some(&self.ends), self.run(home, cmd));
        match replaces {
            Some((of, number)) => telling_what_is_gone(&self.databases, of, number, answer),
            None => answer,
        }
    }
}

impl Open {
    fn run(&self, home: (Realm, Namespace), cmd: &DatabaseCmd) -> Result<QueryResult, AdminRefusal> {
        match cmd {
            DatabaseCmd::Create {
                name,
                or_replace,
                if_not_exists,
                graph,
            } => {
                let (realm, home_ns) = home;
                if graph.is_some_and(|g| g != (realm.0, home_ns.0)) {
                    return Err(invalid("a session makes databases of its own namespace: leave ON GRAPH out"));
                }
                if reserved_realm(realm) {
                    return Err(invalid("a database is of a tenant's namespace, and this session's is the server's own"));
                }
                if *or_replace {
                    if let Some(there) = self.databases.find(realm, home_ns, name) {
                        self.databases.may_replace(realm, home_ns).map_err(not_made)?;
                        self.drop_database(realm, there.number, true)?;
                    }
                }
                let new = NewDatabase {
                    realm,
                    home: home_ns,
                    name,
                    now_ms: crate::unix_ms(),
                };
                create(
                    &self.databases,
                    &self.store,
                    &self.declared,
                    &self.cap,
                    new,
                    (*or_replace, *if_not_exists),
                    &mut |_| true,
                )
            }
            DatabaseCmd::Drop { name, if_exists, graph } => {
                if graph.is_some_and(|g| g != (home.0.0, home.1.0)) {
                    return Err(invalid("a session drops databases of its own namespace: leave ON GRAPH out"));
                }
                if name.eq_ignore_ascii_case(HOME) || name.eq_ignore_ascii_case("system") {
                    return Err(invalid("a namespace's home database and `system` are not dropped"));
                }
                match self.databases.find(home.0, home.1, name) {
                    Some(there) => self.drop_database(home.0, there.number, true).map(|()| done()),
                    None if *if_exists => Ok(done()),
                    None => Err(AdminRefusal::new(
                        "Neo.ClientError.Database.DatabaseNotFound",
                        "the namespace has no database of this name",
                    )),
                }
            }
            DatabaseCmd::Change {
                name,
                to,
                if_exists,
                graph,
            } => {
                if graph.is_some_and(|g| g != (home.0.0, home.1.0)) {
                    return Err(invalid("a session changes databases of its own namespace: leave ON GRAPH out"));
                }
                changes_none(name)?;
                let of = (home.0, home.1, name.as_str());
                match self.databases.change(&self.store, &self.declared, &self.cap, of, *to, &mut |_| true) {
                    Err(NotMade::NotThere) if *if_exists => Ok(done()),
                    changed => changed.map(|()| done()).map_err(not_made),
                }
            }
            DatabaseCmd::Show(which) => Ok(show(which, &self.databases.of(home.0, home.1))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_authz::AUTHZ_NS;
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_store::NamespaceRole;
    use std::sync::Arc;

    /// A database whose home a release that knows of none dropped, found at
    /// the start of a server nobody logs on to and that lets no realm drop
    /// one itself: its drop is finished all the same.
    #[test]
    fn a_start_finishes_a_drop_no_bound_is_asked_of() {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        ring.provision(Realm(7), 1_000).expect("the realm's key");
        let store = Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000)));
        let mut declared = NamespaceRegistry::new();
        declared.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = declared.mint_system_write().expect("the one capability");
        let new = NewDatabase {
            realm: Realm(7),
            home: Namespace(1),
            name: "harbor",
            now_ms: 1_000,
        };
        let made = Databases::default().make(&store, &declared, &cap, new, &mut |b| {
            b.fill(3);
            Ok(())
        });
        let harbor = made.expect("made").number;
        store.at_rest().expect("sealed").drop_namespace(Realm(7), Namespace(1), &[]).expect("the home's drop");

        let databases = Arc::new(Databases::default());
        databases.set_drops(0, 60);
        databases.read(&store, None).expect("read");
        assert_eq!(databases.unfinished(), [(Realm(7), harbor)], "the control: its drop is left to the start");
        let open = Open {
            store: store.clone(),
            declared: Arc::new(declared),
            cap,
            databases: Arc::clone(&databases),
            evict: Box::new(|_, _| {}),
            ends: Arc::new(crate::ends::Ends::new(store.clone(), Arc::new([]))),
        };
        assert_eq!(open.finish_database_drops(), Vec::<String>::new(), "a start's drop was held to its realm's bound");
        assert_eq!(databases.unfinished(), Vec::new());
        let ring = store.at_rest().expect("sealed").ring();
        assert!(ring.is_namespace_dropped(Realm(7), harbor).expect("asks"), "its key stands");
    }
}
