//! The graph a session stands on: the one it is bound to, and the database a
//! transaction or a statement named instead.
//!
//! A session is bound to one graph, its HOME, by HELLO or by LOGON, until it
//! logs off. A `db` extra names a database of that home's namespace, and what
//! it names holds for one transaction, or for one statement outside any. So:
//!
//! - **one place chooses**, [`BoltServer::serve_database`], which BEGIN and
//!   RUN call; in an open transaction it looks nothing up and lets only the
//!   transaction's own name pass;
//! - **one place ends a choice**: before a message is handled, when no
//!   transaction is open ([`Standing::leave`]). However a transaction ended,
//!   by a COMMIT, a RESET, a refusal or its session's end, the next message
//!   finds the session at home;
//! - **an open transaction keeps its own graph** ([`OpenTxn`]), and whoever
//!   ends it gets that graph with it. A rollback asks the session nothing.
//!
//! The fields are this file's alone, so what a session reads its graph by is
//! [`Standing::graph`] and [`Standing::coordinate`], everywhere.
//!
//! A statement's own `USE` names one too, and wins over the extra
//! ([`BoltServer::serve_used`]): by the same way, so nothing it names is let
//! in that a `db` extra would not be.
//!
//! `system` is a name with no graph behind it. Whoever stands on it is still
//! bound to its home, and [`BoltServer::its_database_takes`] refuses every
//! statement there that is not an administrative one.
//!
//! **Not there and not permitted are one answer.** What a session may open is
//! asked of the list and of its policy, both in memory, before the graph is:
//! a name nobody gave, one of another namespace and one this session may not
//! open are refused in the same words, which do not repeat the name, and
//! after the same questions, so the time tells them apart no more than they
//! do.
//!
//! **A stopped one is told as stopped to whoever is shown it**, by name:
//! whom `SHOW DATABASES` lists it to ([`may_see`]). To anybody else it is not
//! there.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_authz::{Action, AdminRight, Resource, SessionPolicy};
use engram_cypher::Value;
use engram_graph::{Graph, GraphTxn};
use engram_key::{Namespace, Realm};

use super::{BoltServer, HOME_DB, ResolveError, WireError};

/// What whoever is shown a database is refused with while it is stopped: the
/// code of one that is not there, which no driver asks again, since it is
/// stopped until somebody starts it. That it is stopped is in the words.
const STOPPED: &str = "Neo.ClientError.Database.DatabaseNotFound";

/// A number no database is given and no grant names: what a session may do is
/// asked of it where a name finds none.
const NOBODYS: Namespace = Namespace(0xFFFF_FF00);

/// The name of the database that takes the administrative statements.
const SYSTEM_DB: &str = "system";

/// What a write to a database closed to writes is refused with.
const READ_ONLY: &str = "Neo.ClientError.General.WriteOnReadOnlyAccessDatabase";

/// A database of the list, as a name finds it.
#[derive(Debug, Clone)]
pub struct NamedDatabase {
    /// The namespace its rows are under, in its home's realm.
    pub number: Namespace,
    /// Its name as it is listed, which is what a client is told.
    pub name: Arc<str>,
    /// Whether it is online. One that is not is stopped, and opened by nobody.
    pub online: bool,
}

/// The way to a namespace's databases, by name and by nothing else.
/// Implemented by the server.
pub trait DatabaseDoor: Send + Sync {
    /// The database that sessions of the namespace `home` call `name`, in
    /// whatever case: `None` for one that is not there or not in that
    /// namespace. One that is stopped is found, and says so. What the session
    /// may do is not asked here.
    fn find(&self, home: (Realm, Namespace), name: &str) -> Option<NamedDatabase>;

    /// Its graph. It opens the databases of the list and no other graph.
    fn open(&self, realm: Realm, number: Namespace) -> Result<Arc<Graph>, ResolveError>;

    /// Whether the database under `number`, found before, is still there and
    /// online: asked at each statement and at the COMMIT of a transaction on
    /// it.
    fn stands(&self, realm: Realm, number: Namespace) -> bool;

    /// Whether it is there and stopped: asked only once it does not stand,
    /// for what its session is told.
    fn stopped(&self, realm: Realm, number: Namespace) -> bool;

    /// Whether the database under `number` takes writes: asked at each
    /// statement that writes and at the COMMIT of a transaction that did.
    fn takes_writes(&self, realm: Realm, number: Namespace) -> bool;
}

/// Whether a session under `policy` may open the graph `(realm, ns)`: a read,
/// a write on it or below it, or a delete. What LOGON asks before it binds a
/// graph, a `db` extra before it opens one, and a listing before it shows it.
pub fn may_open(policy: &SessionPolicy, realm: Realm, ns: Namespace) -> bool {
    policy.may_read_ns(realm, ns)
        || policy.may(Action::Write, &Resource::Namespace(realm, ns))
        || policy.write_scope(realm, ns).writes_anything()
        || policy.may(Action::Delete, &Resource::Namespace(realm, ns))
}

/// Whether `SHOW DATABASES` lists the database `(realm, ns)` to a session
/// under `policy`: to its realm's administrator, and to whoever may open it.
pub fn may_see(policy: &SessionPolicy, realm: Realm, ns: Namespace) -> bool {
    may_open(policy, realm, ns) || policy.has_right(AdminRight::TenantSchema(realm))
}

/// One graph a session stands on.
struct Place {
    graph: Arc<Graph>,
    /// The coordinate it was asked for by, kept beside the graph and never
    /// read from it: a statement's key view names this one, and the graph
    /// checks itself against that.
    coordinate: (Realm, Namespace),
    /// The database's name; `None` for a home.
    name: Option<Arc<str>>,
}

/// The graph a session stands on now. See the module's notes.
pub(super) struct Standing {
    home: Place,
    /// The database the open transaction, or the statement running, named.
    chosen: Option<Place>,
    /// Whether it named `system`, which has no graph.
    on_system: bool,
    /// Whether it named any, the home by its name too: whoever named one is
    /// not told which it is.
    asked: bool,
    /// What an authenticating session holds while LOGON has bound it no
    /// graph: the default graph the server resolved at boot and handed in.
    /// A session that administers and reads nothing holds it, and LOGOFF
    /// returns every session to it (remediation plan L4), so a LOGON that
    /// binds nothing never inherits the graph the principal before it bound.
    /// No statement runs on it: authorization refuses any that needs a graph
    /// on a session bound to none.
    placeholder: Arc<Graph>,
}

impl Standing {
    /// A session that stands on `graph` until something binds it.
    pub(super) fn new(graph: Arc<Graph>) -> Standing {
        Standing {
            home: Place {
                coordinate: graph.coordinate(),
                graph: Arc::clone(&graph),
                name: None,
            },
            chosen: None,
            on_system: false,
            asked: false,
            placeholder: graph,
        }
    }

    fn place(&self) -> &Place {
        self.chosen.as_ref().unwrap_or(&self.home)
    }

    /// The graph in use.
    pub(super) fn graph(&self) -> &Arc<Graph> {
        &self.place().graph
    }

    /// The coordinate in use: what each statement's key view names as its
    /// own (remediation plan NEW-1), and what the engine then checks the
    /// graph it was handed against.
    pub(super) fn coordinate(&self) -> (Realm, Namespace) {
        self.place().coordinate
    }

    /// The name of the database in use; `None` for the home.
    pub(super) fn name(&self) -> Option<&Arc<str>> {
        self.place().name.as_ref()
    }

    /// Whether the open transaction, or the statement running, was asked for
    /// a database by name.
    pub(super) fn asked(&self) -> bool {
        self.asked
    }

    /// The coordinate the session is bound to, whatever is in use: the one
    /// whose databases a name is looked up among.
    pub(super) fn home(&self) -> (Realm, Namespace) {
        self.home.coordinate
    }

    /// Bind the session to `graph`, and end any choice.
    pub(super) fn bind(&mut self, graph: Arc<Graph>, coordinate: (Realm, Namespace)) {
        self.home = Place {
            graph,
            coordinate,
            name: None,
        };
        self.leave();
    }

    /// Bind the session to no graph of its own, and end any choice.
    pub(super) fn unbind(&mut self) {
        let placeholder = Arc::clone(&self.placeholder);
        let coordinate = placeholder.coordinate();
        self.bind(placeholder, coordinate);
    }

    /// Back to the home. Called where no transaction is open, and there
    /// alone.
    pub(super) fn leave(&mut self) {
        self.chosen = None;
        self.on_system = false;
        self.asked = false;
    }
}

/// A transaction taken from its session to be ended, with the graph it was
/// opened on.
pub(super) struct OpenTxn {
    /// Its graph.
    pub(super) graph: Arc<Graph>,
    /// The coordinate it was opened under.
    pub(super) coordinate: (Realm, Namespace),
    /// The transaction.
    pub(super) txn: GraphTxn,
}

impl OpenTxn {
    /// Whether `at` is where it was opened: its graph, and its coordinate.
    pub(super) fn is_at(&self, at: &Standing) -> bool {
        Arc::ptr_eq(&self.graph, at.graph()) && self.coordinate == at.coordinate()
    }

    /// Discard what it wrote, on its own graph.
    pub(super) fn roll_back(self) {
        self.graph.rollback_owned(self.txn);
    }
}

/// What a `db` extra names, once it is known to be there and permitted.
enum Named {
    Home,
    System,
    Database(NamedDatabase),
    /// One that is stopped, by its name: this session is shown it.
    Stopped(Arc<str>),
}

impl BoltServer {
    /// Let a `db` extra name a database of the session's namespace, found and
    /// opened by `door`. Unset, the home is the only one there is.
    pub fn set_databases(&mut self, door: Arc<dyn DatabaseDoor>) {
        self.databases = Some(door);
    }

    /// Whether a transaction is open: a real one, one that reads the past, or
    /// one the server's memory reclaim rolled back, until its session is told
    /// so.
    pub(super) fn transaction_is_open(&self) -> bool {
        self.in_explicit_tx || self.as_of.is_some() || self.txn.is_some()
    }

    /// Stand on the database `extra` names for the transaction or the
    /// statement it opens: `Ok(true)`, go on; `Ok(false)`, refused, and the
    /// failure is written. The one place that chooses. With a transaction
    /// open nothing is chosen and nothing looked up: its own database is the
    /// only one a statement in it runs on.
    /// `road`: what asks, for the record of a refusal.
    pub(super) fn serve_database(
        &mut self,
        extra: &BTreeMap<String, Value>,
        road: &'static str,
        out: &mut Vec<u8>,
    ) -> Result<bool, WireError> {
        let Some(given) = extra.get("db").filter(|v| !matches!(v, Value::Null)) else {
            return Ok(true);
        };
        if self.transaction_is_open() {
            if self.is_in_use(given) {
                return Ok(true);
            }
            return self.no_such_database(road, out).map(|()| false);
        }
        let named = self.database_named(given);
        if named.is_some() {
            // Whatever the same message named before: a statement's own `USE`
            // comes after its extra.
            self.at.leave();
            self.at.asked = true;
        }
        match named {
            Some(Named::Home) => Ok(true),
            Some(Named::System) => {
                self.at.on_system = true;
                Ok(true)
            }
            Some(Named::Database(found)) => {
                let realm = self.at.home().0;
                let opened = self.databases.as_ref().map(|door| door.open(realm, found.number));
                match opened {
                    Some(Ok(graph)) => {
                        self.at.chosen = Some(Place {
                            graph,
                            coordinate: (realm, found.number),
                            name: Some(found.name),
                        });
                        Ok(true)
                    }
                    _ if self.is_stopped(realm, found.number) => {
                        self.database_is_stopped(&found.name, road, out).map(|()| false)
                    }
                    // Dropped since it was found, or not to be made ready
                    // now: the server's log says which.
                    _ => self.no_such_database(road, out).map(|()| false),
                }
            }
            Some(Named::Stopped(name)) => self.database_is_stopped(&name, road, out).map(|()| false),
            None => self.no_such_database(road, out).map(|()| false),
        }
    }

    fn is_stopped(&self, realm: Realm, number: Namespace) -> bool {
        self.databases.as_ref().is_some_and(|door| door.stopped(realm, number))
    }

    /// Whether the database of the open transaction was dropped or stopped
    /// under it: then the transaction is rolled back, its results let go of,
    /// and the failure written. A statement or a COMMIT asks before it does
    /// anything, so nothing is told to be written that a drop took. Which of
    /// the two it was is told only where a listing would show it.
    pub(super) fn its_database_is_gone(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        let Some(name) = self.at.name().cloned() else {
            return Ok(false);
        };
        let (realm, number) = self.at.coordinate();
        if self.databases.as_ref().is_some_and(|door| door.stands(realm, number)) {
            return Ok(false);
        }
        // Asked again of what the session is shown now, not as it began.
        let shown = match self.auth.policy.as_ref() {
            Some(policy) => may_see(policy, realm, number),
            None => self.security.is_none(),
        };
        let (code, told) = if shown && self.is_stopped(realm, number) {
            (STOPPED, format!("the transaction's database `{name}` is stopped: nothing the transaction wrote took effect"))
        } else {
            (
                "Neo.ClientError.Database.DatabaseNotFound",
                "the transaction's database was dropped or stopped: nothing the transaction wrote took effect".to_string(),
            )
        };
        self.roll_back_refused(code, &told, out)?;
        Ok(true)
    }

    /// Whether the open transaction wrote and its database takes no writes
    /// any more: then it is rolled back, and the failure written. Its COMMIT
    /// asks, before it does anything.
    pub(super) fn its_database_was_closed_to_writes(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        // A follower's replay writes its seq's row as it commits, whatever
        // it held.
        let replays = self.txn_snapshot.as_ref().is_some_and(|s| s.follower.is_some());
        let wrote = replays || self.txn.lock().as_ref().is_some_and(|txn| txn.has_writes() || txn.has_schema());
        if !wrote || !self.is_read_only() {
            return Ok(false);
        }
        self.roll_back_refused(
            READ_ONLY,
            "the transaction's database was closed to writes: nothing the transaction wrote took effect",
            out,
        )?;
        Ok(true)
    }

    /// End the open transaction with nothing of it in effect, and write the
    /// failure.
    fn roll_back_refused(&mut self, code: &'static str, told: &str, out: &mut Vec<u8>) -> Result<(), WireError> {
        if let Some(open) = self.txn.end() {
            open.roll_back();
        }
        self.end_streams();
        self.in_explicit_tx = false;
        self.read_only_tx = false;
        self.tx_deadline = None;
        self.as_of = None;
        self.txn_snapshot = None;
        self.fail(out, code, told)
    }

    /// Whether the database in use takes no writes. A home always does.
    fn is_read_only(&self) -> bool {
        if self.at.name().is_none() {
            return false;
        }
        let (realm, number) = self.at.coordinate();
        !self.databases.as_ref().is_some_and(|door| door.takes_writes(realm, number))
    }

    /// Whether the database in use takes `parsed`: `Ok(false)`, it does not,
    /// and the failure is written. `system` takes the administrative
    /// statements and no other; a database closed to writes takes nothing
    /// that may write. `explained`: it is described and not run.
    pub(super) fn its_database_takes(
        &mut self,
        parsed: &engram_cypher::Stmt,
        explained: bool,
        out: &mut Vec<u8>,
    ) -> Result<bool, WireError> {
        // One of these acts on the catalogue, whatever it is sent to.
        if matches!(parsed, engram_cypher::Stmt::Admin(_)) {
            return Ok(true);
        }
        if self.at.on_system {
            self.fail(
                out,
                "Neo.ClientError.Statement.SemanticError",
                "the database `system` has no graph: it takes administrative statements, and this is not one",
            )?;
            return Ok(false);
        }
        if !explained && super::writes_anything(parsed) && self.is_read_only() {
            self.fail(out, READ_ONLY, "the database is closed to writes: ALTER DATABASE set its access to READ ONLY")?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Stand on the database the statement's own `USE` names, after what its
    /// `db` extra named: `Ok(false)`, refused, and the failure is written. In
    /// an open transaction it can name the transaction's own and no other.
    /// One inside the statement can name the one the statement is on: any
    /// other is refused without being looked up, so the refusal says nothing
    /// of whether it is there.
    pub(super) fn serve_used(
        &mut self,
        used: Option<&engram_cypher::use_database::DatabasesNamed>,
        out: &mut Vec<u8>,
    ) -> Result<bool, WireError> {
        let Some(used) = used else {
            return Ok(true);
        };
        if let Some(name) = used.head.as_ref() {
            let named = BTreeMap::from([("db".to_string(), Value::Str(name.clone()))]);
            if !self.serve_database(&named, "USE", out)? {
                return Ok(false);
            }
        }
        if used.inner.iter().all(|name| name.eq_ignore_ascii_case(self.in_use())) {
            return Ok(true);
        }
        self.fail(
            out,
            "Neo.ClientError.Statement.SemanticError",
            "a statement runs on one database: USE in a subquery or in an arm of a UNION can name only the one the \
             statement itself runs on",
        )?;
        Ok(false)
    }

    /// The name ROUTE's table is for: what `extra` names, or the one in use.
    /// `None`, refused, and the failure is written. It opens nothing and
    /// changes nothing of where the session stands.
    pub(super) fn routed_database(
        &mut self,
        extra: &BTreeMap<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<Option<String>, WireError> {
        let given = extra.get("db").filter(|v| !matches!(v, Value::Null));
        let named = match given {
            None => return Ok(Some(self.database_in_use())),
            Some(given) if self.transaction_is_open() => self.is_in_use(given).then(|| self.database_in_use()),
            Some(given) => match self.database_named(given) {
                Some(Named::Home) => Some(HOME_DB.to_string()),
                Some(Named::System) => Some(SYSTEM_DB.to_string()),
                Some(Named::Database(found)) => Some(found.name.to_string()),
                Some(Named::Stopped(name)) => {
                    self.database_is_stopped(&name, "ROUTE", out)?;
                    return Ok(None);
                }
                None => None,
            },
        };
        if named.is_none() {
            self.no_such_database("ROUTE", out)?;
        }
        Ok(named)
    }

    /// The name of the database in use, as a client is told it.
    pub(super) fn database_in_use(&self) -> String {
        self.in_use().to_string()
    }

    /// The same, lent.
    pub(super) fn in_use(&self) -> &str {
        if self.at.on_system {
            return SYSTEM_DB;
        }
        self.at.name().map_or(HOME_DB, |name| name.as_ref())
    }

    fn is_in_use(&self, given: &Value) -> bool {
        matches!(given, Value::Str(name) if name.eq_ignore_ascii_case(self.in_use()))
    }

    /// What `given` names in the session's own namespace, if it is there and
    /// the session may open it, or is stopped and the session is shown it:
    /// decided from the list and the policy, with no graph opened and no key
    /// asked for.
    fn database_named(&self, given: &Value) -> Option<Named> {
        let Value::Str(name) = given else {
            return None;
        };
        if name.eq_ignore_ascii_case(HOME_DB) {
            return Some(Named::Home);
        }
        // A name for whoever asks: it opens nothing, and what an
        // administrative statement needs is asked of each of them.
        if name.eq_ignore_ascii_case(SYSTEM_DB) {
            return Some(Named::System);
        }
        // A session that authenticates and is bound to no graph has no
        // namespace to look in: the one it stands on is a placeholder.
        if self.security.is_some() && !self.auth.bound {
            return None;
        }
        // One a store holds and this build does not serve is not there.
        if !super::databases::reachable() {
            return None;
        }
        let home = self.at.home();
        let found = self.databases.as_ref()?.find(home, name);
        // Both are asked before the answer is looked at, of a name nobody gave
        // too: who may see none of them is answered after the same questions.
        let number = found.as_ref().map_or(NOBODYS, |d| d.number);
        let (opens, sees) = match self.auth.policy.as_ref() {
            Some(policy) => {
                let opens = may_open(policy, home.0, number);
                (opens, opens || policy.has_right(AdminRight::TenantSchema(home.0)))
            }
            None => (self.security.is_none(), self.security.is_none()),
        };
        match found? {
            stopped if !stopped.online => sees.then_some(Named::Stopped(stopped.name)),
            online => opens.then_some(Named::Database(online)),
        }
    }

    /// The refusal of a database that is stopped, to a session that is shown
    /// it: on the record as every refusal of one is, and by its name.
    fn database_is_stopped(&mut self, name: &str, road: &'static str, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.record_a_refused_database(road);
        self.fail(
            out,
            STOPPED,
            &format!("the database `{name}` is stopped: its administrator starts it with START DATABASE"),
        )
    }

    /// The one refusal of a database this session is not shown, whatever
    /// stands in its way: on the record first, and alike whether or not there
    /// is one of the name, which it does not hold.
    fn no_such_database(&mut self, road: &'static str, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.record_a_refused_database(road);
        self.fail(
            out,
            "Neo.ClientError.Database.DatabaseNotFound",
            "the `db` extra, or the statement's USE, names a database that is not open to this session",
        )
    }

    /// Put on the record that a database was refused: to whom, of which
    /// namespace and by which `road`, and never its name. A session can ask as
    /// fast as its connection carries it, so the trail takes it as it takes a
    /// refused LOGON: repeated, it is counted.
    fn record_a_refused_database(&mut self, road: &'static str) {
        engram_observe::sometimes!("bolt.a db extra naming another database was refused", true);
        // A session bound to no graph has no namespace of its own to name.
        let (realm, home) = self.at.home();
        let of = if self.security.is_some() && !self.auth.bound {
            "(no namespace)".to_string()
        } else {
            format!("{}/{}", realm.0, home.0)
        };
        let class = match road {
            "BEGIN" => "OPEN DATABASE BY BEGIN",
            "RUN" => "OPEN DATABASE BY RUN",
            "ROUTE" => "OPEN DATABASE BY ROUTE",
            _ => "OPEN DATABASE BY USE",
        };
        self.audit_refusal(
            true,
            engram_audit::AuditEvent::denied(class, engram_audit::SchemaName(of), engram_audit::StatementDigest([0; 32])),
        );
    }
}
