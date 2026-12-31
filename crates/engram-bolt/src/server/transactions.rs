//! `SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS`: what a session is told of
//! the transactions the server runs, and which it may stop.
//!
//! [`Circle`] decides both, once. A session sees its own identity's
//! transactions whole; those of a realm it administers with their text; and,
//! where it may list and end the server's sessions, every other one without.
//! Of any other it is told nothing, not that there is one: an id of one is
//! answered as an id nobody has.
//!
//! Nobody is shown a parameter's value or what a client attached to its
//! transaction (`tx_metadata`): neither is kept. A text's literals stand in it.
//!
//! A `RUN` of either is taken here before anything of the engine is asked. A
//! `YIELD` or `WHERE` after one is the engine's to run, over the rows this
//! session is shown and no others.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_authz::AdminRight;
use engram_cypher::{TransactionIds, TransactionsCmd, Value};
use engram_graph::{QueryResult, RunError};
use engram_key::Realm;

use super::{BoltServer, WireError, missing_parameters, statement_failure_code, wall_ms};
use crate::statement_log::statement_shape;
use crate::statements::listing::{Says, Seen, Terminated, Told};
use crate::statements::{Deadline, RunningStatement, StatementStart};

/// The most of a statement's text a listing shows: what each connection's
/// running statement may hold beside itself.
const TEXT_SHOWN_BYTES: usize = 16 * 1024;

/// The most transactions one statement names.
const MOST_IDS: usize = 1_000;

/// The columns of `SHOW TRANSACTIONS`, in Neo4j's order, and whether each is
/// shown without a `YIELD`.
const COLUMNS: [(&str, bool); 39] = [
    ("database", true),
    ("transactionId", true),
    ("currentQueryId", true),
    ("outerTransactionId", false),
    ("connectionId", true),
    ("clientAddress", true),
    ("username", true),
    ("metaData", false),
    ("currentQuery", true),
    ("parameters", false),
    ("planner", false),
    ("runtime", false),
    ("indexes", false),
    ("startTime", true),
    ("currentQueryStartTime", false),
    ("protocol", false),
    ("requestUri", false),
    ("status", true),
    ("currentQueryStatus", false),
    ("statusDetails", false),
    ("resourceInformation", false),
    ("activeLockCount", false),
    ("currentQueryActiveLockCount", false),
    ("elapsedTime", true),
    ("cpuTime", false),
    ("waitTime", false),
    ("idleTime", false),
    ("currentQueryElapsedTime", false),
    ("currentQueryCpuTime", false),
    ("currentQueryWaitTime", false),
    ("currentQueryIdleTime", false),
    ("currentQueryAllocatedBytes", false),
    ("allocatedDirectBytes", false),
    ("estimatedUsedHeapMemory", false),
    ("pageHits", false),
    ("pageFaults", false),
    ("currentQueryPageHits", false),
    ("currentQueryPageFaults", false),
    ("initializationStackTrace", false),
];

/// How much of a transaction a session is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// All that is known of it: its own identity's.
    Whole,
    /// What a realm's administrator is shown of the realm's.
    WithText,
    /// The same, without the statement.
    WithoutText,
}

/// The transactions a session may see, and stop.
enum Circle {
    /// Every one, whole: the server authenticates nobody.
    Everything,
    /// By who the session is.
    Of {
        /// Its issuer and subject.
        identity: (String, String),
        /// The realms it administers.
        realms: BTreeSet<Realm>,
        /// Whether it may list and end the server's sessions.
        operates: bool,
    },
}

impl Circle {
    /// How much the session is shown of a transaction of `standing`'s in
    /// `realm`; `None`: not that it is there.
    fn shows(&self, realm: Realm, standing: Option<&engram_authz::Standing>) -> Option<Shown> {
        match self {
            Circle::Everything => Some(Shown::Whole),
            Circle::Of { identity, realms, operates } => {
                if standing.is_some_and(|s| s.key() == identity) {
                    Some(Shown::Whole)
                } else if realms.contains(&realm) {
                    Some(Shown::WithText)
                } else if *operates {
                    Some(Shown::WithoutText)
                } else {
                    None
                }
            }
        }
    }
}

/// Why a statement here is refused.
enum Refused {
    /// By this code, for this.
    Told(&'static str, String),
    /// By the engine, as it ran the tail.
    Engine(RunError),
    /// Its act could not be recorded.
    Unrecorded,
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

/// `ms` milliseconds as a duration.
fn duration(ms: u64) -> Value {
    let ms = i64::try_from(ms).unwrap_or(i64::MAX);
    engram_cypher::temporal::duration_of(0, 0, ms / 1000, (ms % 1000) * 1_000_000).unwrap_or(Value::Null)
}

/// The moment `ms` after 1970, in UTC, as Neo4j writes one.
fn moment(ms: u64) -> String {
    use engram_cypher::temporal::{format_date, format_time_of_day_in_full};
    let ms = i64::try_from(ms).unwrap_or(i64::MAX);
    let (day, rest) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    format!("{}T{}Z", format_date(day), format_time_of_day_in_full(rest * 1_000_000))
}

/// The statement of `says` as a session shown `shown` of it is told it: its
/// text; or its shape, every literal a mark, to others than its own identity
/// where a literal may be the value of an encrypted property. Whether one is
/// cannot be told from the text (`n[$k] = 'x'`, `properties(n)`), so each is a
/// mark where the statement's graph encrypts anything, or it reads another
/// graph. `None`: it is not told.
fn statement_told(seen: &Seen, says: &Says, shown: Shown) -> Option<String> {
    match shown {
        Shown::Whole => Some(says.text.to_string()),
        Shown::WithText => {
            let clear = !says.reads_elsewhere && seen.told.graph.upgrade().is_some_and(|g| !g.encrypts_any());
            Some(if clear { says.text.to_string() } else { statement_shape(&says.text) })
        }
        Shown::WithoutText => None,
    }
}

/// The database `seen` is on, by its name; to whoever is shown it for running
/// the server alone, by whose it is, since its name is its tenant's text.
fn database_told(seen: &Seen, shown: Shown) -> String {
    match seen.told.of {
        Some((realm, ns)) if shown == Shown::WithoutText => format!("a database of realm {}, namespace {}", realm.0, ns.0),
        _ => seen.told.database.clone(),
    }
}

/// `seen`'s row, a value for each of [`COLUMNS`]. A column whose value is not
/// kept, or is not this session's to know, is null.
fn row(seen: &Seen, shown: Shown, now_ms: u64, wall: Option<u64>) -> Vec<Value> {
    let own = shown == Shown::Whole;
    let since = |ms: u64| now_ms.saturating_sub(ms);
    let at = |ms: u64| wall.map_or(Value::Null, |w| Value::Str(moment(w.saturating_sub(since(ms)))));
    let ran = seen.running.as_ref();
    let says = ran.and_then(|r| r.says.as_ref());
    // Between two statements a transaction runs none, which is an empty text.
    let statement = match (ran, says) {
        (None, _) => text(""),
        (Some(_), None) => Value::Null,
        (Some(_), Some(says)) => statement_told(seen, says, shown).map_or(Value::Null, Value::Str),
    };
    let parameters = match says {
        Some(says) if shown != Shown::WithoutText => Value::Map(
            engram_cypher::parameter_names(&says.text).map(|name| (name.to_string(), Value::Null)).collect(),
        ),
        // As a transaction that runs none has it.
        _ if ran.is_none() => Value::Map(BTreeMap::new()),
        _ => Value::Null,
    };
    let status = match seen.stopped {
        Some(why) => Value::Str(format!("Terminated with reason: {}", why.failure().0)),
        None if seen.closing => text("Closing"),
        None => text("Running"),
    };
    let username = seen.standing.as_ref().map_or("", |s| s.who().1);
    let running_for = ran.map(|r| duration(since(r.started_ms)));
    COLUMNS
        .iter()
        .map(|(column, _)| match *column {
            "database" => text(&database_told(seen, shown)),
            "transactionId" => text(&seen.id),
            "currentQueryId" => text(ran.map_or("", |r| r.id.as_str())),
            "outerTransactionId" => text(""),
            "statusDetails" => text(if seen.closing { "Committing" } else { "" }),
            "connectionId" if own => text(&seen.told.connection),
            "clientAddress" if own => seen.told.address.as_deref().map_or(Value::Null, text),
            "username" => text(username),
            "currentQuery" => statement.clone(),
            "parameters" => parameters.clone(),
            "startTime" => at(seen.started_ms),
            "currentQueryStartTime" => ran.map_or_else(|| text(""), |r| at(r.started_ms)),
            "protocol" => text("bolt"),
            "status" => status.clone(),
            "currentQueryStatus" => text(ran.map_or("", |_| "running")),
            "planner" | "runtime" if ran.is_none() => text(""),
            "indexes" if ran.is_none() => Value::List(Vec::<Value>::new().into()),
            "elapsedTime" => duration(since(seen.started_ms)),
            "currentQueryElapsedTime" => running_for.clone().unwrap_or(Value::Null),
            _ => Value::Null,
        })
        .collect()
}

impl BoltServer {
    /// The name of the database this session's statements run on, as a listing
    /// and an id of a transaction say it. The one place either takes it from.
    fn database_shown(&self) -> &str {
        self.in_use()
    }

    /// What this session says of itself beside its statements, made again only
    /// when it has changed.
    fn told(&mut self) -> Arc<Told> {
        if let Some(told) = self.told.as_ref() {
            if std::ptr::eq(told.graph.as_ptr(), Arc::as_ptr(self.at.graph())) && told.database == self.database_shown() {
                return Arc::clone(told);
            }
        }
        let told = Arc::new(Told {
            connection: self.reported_connection_id(),
            address: self.auth.peer_addr.clone(),
            database: self.database_shown().to_string(),
            of: self.at.name().map(|_| self.at.home()),
            graph: Arc::downgrade(self.at.graph()),
        });
        self.told = Some(Arc::clone(&told));
        told
    }

    /// Say for `running` what it runs: `query`, shared with the session's last
    /// text where it is that one ([`BoltServer::statement_name`]), and cut at
    /// [`TEXT_SHOWN_BYTES`].
    pub(super) fn say_what_runs(&mut self, running: Option<&RunningStatement>, query: &str) {
        let on = self.stands_on();
        self.stands.statement = Some(Arc::clone(&on));
        let Some(running) = running else { return };
        let told = self.told();
        let text: Arc<str> = match self.statement_text.as_ref() {
            Some(last) if **last == *query => Arc::clone(last),
            _ if query.len() > TEXT_SHOWN_BYTES => {
                let mut end = TEXT_SHOWN_BYTES;
                while !query.is_char_boundary(end) {
                    end -= 1;
                }
                Arc::from(format!("{}…", &query[..end]))
            }
            _ => {
                let text: Arc<str> = Arc::from(query);
                if query.len() <= super::STORM_MEMO_TEXT_BYTES {
                    self.statement_text = Some(Arc::clone(&text));
                }
                text
            }
        };
        let reads_elsewhere = self.statement_federation.is_some();
        running.handle().says(&told, Says { text, reads_elsewhere, on: Some(on) });
        self.stop_on_a_gone_graph(running);
    }

    /// [`BoltServer::say_what_runs`] of an administrative statement: its shape
    /// alone, whoever asks, since a password can stand in one.
    pub(super) fn say_what_administers(&mut self, running: Option<&RunningStatement>, query: &str) {
        self.stands.statement = None;
        let Some(running) = running else { return };
        let told = self.told();
        let mut shape = statement_shape(query);
        if shape.len() > TEXT_SHOWN_BYTES {
            let mut end = TEXT_SHOWN_BYTES;
            while !shape.is_char_boundary(end) {
                end -= 1;
            }
            shape.truncate(end);
            shape.push('…');
        }
        running.handle().says(&told, Says { text: Arc::from(shape), reads_elsewhere: false, on: None });
    }

    /// The explicit transaction this session has just opened is listed, until
    /// it ends ([`super::TxnSlot::end`]).
    pub(super) fn list_the_open_transaction(&mut self) {
        let Some(registry) = self.statements.clone() else { return };
        let told = self.told();
        let realm = self.statement_realm();
        let standing = self.auth.policy.as_ref().map(|p| Arc::clone(p.standing()));
        let ends = (self.stands_on(), self.lets_go_of_the_open_transaction());
        self.txn.listed =
            Some(registry.opened(&mut self.statement_place, self.connection_id, realm, standing, &told, ends));
    }

    /// Whether the open transaction ended before its COMMIT, as
    /// [`BoltServer::tx_expired`] says: asked once it can no longer be
    /// terminated, so one that was publishes nothing, and one that was not
    /// goes on.
    pub(super) fn tx_ended_before_its_commit(&mut self, out: &mut Vec<u8>) -> Result<bool, WireError> {
        if let Some(open) = self.txn.listed.as_ref() {
            open.closes();
        }
        self.tx_expired(out)
    }

    /// Whose transactions this session may see and stop. An administrator's
    /// share is an administrator's act: it is held to the connection and the
    /// authentication an administrative statement is, and a session without
    /// them has its own identity's.
    fn circle(&self) -> Option<Circle> {
        let Some(sec) = self.security.as_deref() else {
            return Some(Circle::Everything);
        };
        let (principal, policy) = (self.auth.principal.as_ref()?, self.auth.policy.as_ref()?);
        let bootstrap = principal.method() == engram_authz::AuthMethod::Bootstrap;
        let administers = (self.auth.tls || (self.auth.loopback && self.auth.loopback_administers))
            && (!bootstrap || self.auth.loopback)
            && (!sec.admin_step_up || bootstrap || policy.is_strong());
        let mut realms = BTreeSet::new();
        if administers {
            realms.extend(policy.rights().iter().filter_map(|right| match right {
                AdminRight::TenantRoles(realm) => Some(*realm),
                _ => None,
            }));
        }
        Some(Circle::Of {
            identity: policy.standing().key().clone(),
            realms,
            operates: administers && policy.has_right(AdminRight::ManageSessions),
        })
    }

    /// Answer `cmd`, `parsed`'s, which `sent` says the text and the parameters
    /// of. `planned`: an `EXPLAIN` or a `PROFILE` stood before it.
    pub(super) fn run_transactions(
        &mut self,
        cmd: &TransactionsCmd,
        parsed: &engram_cypher::Stmt,
        planned: bool,
        sent: (&str, &BTreeMap<String, Value>),
        tx_deadline: Option<Deadline>,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        let (query, params) = sent;
        if planned {
            return self.fail(
                out,
                "Neo.ClientError.Statement.NotSupported",
                "EXPLAIN and PROFILE describe a query or a schema command; SHOW and TERMINATE TRANSACTIONS are not \
                 planned",
            );
        }
        // Charged as any statement is.
        let Some(ticket) = self.admit_statement(out)? else {
            return Ok(());
        };
        if let Some(missing) = missing_parameters(query, params) {
            self.finish_admitted(ticket, 0);
            return self.fail(
                out,
                "Neo.ClientError.Statement.ParameterMissing",
                &format!("Expected parameter(s): {missing}"),
            );
        }
        // A transaction like any other while it runs, and listed with them.
        let realm = self.statement_realm();
        let running = self.statements.as_ref().map(|r| {
            r.begin_at(
                &mut self.statement_place,
                StatementStart {
                    connection: self.connection_id,
                    realm,
                    standing: self.auth.policy.as_ref().map(|p| Arc::clone(p.standing())),
                    tx_deadline,
                    resets_handled: self.resets_handled,
                },
            )
        });
        self.say_what_runs(running.as_ref(), query);
        let outcome = match running.as_ref().and_then(RunningStatement::stopped) {
            Some(_) => Err(Refused::Engine(RunError::Cancelled)),
            None => {
                let flag = running.as_ref().map(RunningStatement::flag);
                engram_graph::with_cancel(flag, || self.transactions_answered(cmd, params))
            }
        };
        let stopped = running.and_then(RunningStatement::end);
        self.finish_admitted(ticket, outcome.as_ref().map_or(0, |r| r.rows.len() as u64));
        match outcome {
            Ok(result) => {
                let point = self.answered_point();
                let name = self.statement_name(query);
                self.open_stream(result, point, name, out)
            }
            Err(Refused::Told(code, why)) => self.fail(out, code, &why),
            Err(Refused::Unrecorded) => {
                self.fail(out, crate::session::AUDIT_UNAVAILABLE, "the audit trail is unavailable; retry")
            }
            Err(Refused::Engine(e @ (RunError::Cancelled | RunError::MemoryPressure { .. } | RunError::StoppedTooOften))) => {
                self.answer_statement_error(e, parsed, query, stopped, None, out)
            }
            Err(Refused::Engine(e)) => {
                let code = statement_failure_code(&e, parsed);
                self.fail(out, code, &e.to_string())
            }
        }
    }

    /// The rows of `cmd`, and what its tail made of them.
    fn transactions_answered(&mut self, cmd: &TransactionsCmd, params: &BTreeMap<String, Value>) -> Result<QueryResult, Refused> {
        let unlisted = || {
            Refused::Told(
                "Neo.ClientError.Statement.NotSupported",
                "this server keeps no list of the transactions it runs".into(),
            )
        };
        let registry = self.statements.clone().ok_or_else(unlisted)?;
        let asked = cmd.ids.as_ref().map(|ids| ids_asked(ids, params)).transpose()?;
        // Nothing after this knows of a transaction out of the circle.
        let circle = self.circle().ok_or_else(unlisted)?;
        let mut seen: Vec<(Seen, Shown)> =
            registry.transactions(|realm, standing| circle.shows(realm, standing)).ok_or_else(unlisted)?;
        // An id begins with its database's name: from here on it is the id
        // this session is told, and the one it can give back.
        for (t, _) in seen.iter_mut().filter(|(_, shown)| *shown == Shown::WithoutText) {
            t.id = t.id_unnamed();
        }
        let (columns, rows) = if cmd.terminate {
            let asked = asked.unwrap_or_default();
            let columns = ["transactionId", "username", "message"].map(str::to_string).to_vec();
            // Of no row first: a tail that cannot be answered (a column there
            // is not, memory at its ceiling) is refused with nothing stopped.
            if let Some(tail) = cmd.then.as_deref() {
                self.tail_over(tail, &columns, Vec::new(), params)?;
            }
            (columns, self.terminated(&asked, &seen)?)
        } else {
            if let Some(asked) = asked.as_ref() {
                seen.retain(|(t, _)| asked.contains(&t.id));
            }
            let (now_ms, wall) = (registry.now_ms(), wall_ms());
            let few = |i: usize| cmd.yields || COLUMNS[i].1;
            let columns = (0..COLUMNS.len()).filter(|i| few(*i)).map(|i| COLUMNS[i].0.to_string()).collect();
            let rows = seen
                .iter()
                .map(|(t, shown)| {
                    let whole = row(t, *shown, now_ms, wall).into_iter().enumerate();
                    whole.filter(|(i, _)| few(*i)).map(|(_, v)| v).collect()
                })
                .collect();
            (columns, rows)
        };
        let Some(tail) = cmd.then.as_deref() else {
            return Ok(QueryResult { columns, rows });
        };
        self.tail_over(tail, &columns, rows, params)
    }

    /// `rows` under `columns`, as `tail` makes of them.
    fn tail_over(
        &self,
        tail: &engram_cypher::ShowTail,
        columns: &[String],
        rows: Vec<Vec<Value>>,
        params: &BTreeMap<String, Value>,
    ) -> Result<QueryResult, Refused> {
        let view = engram_store::KeyView::statement(self.at.coordinate(), &[]);
        engram_store::with_key_view(view, || {
            engram_graph::interp::run_listing(self.at.graph(), tail, columns.to_vec(), rows, params)
        })
        .map_err(Refused::Engine)
    }

    /// Stop each transaction of `asked` that is among `seen`, and say of each
    /// what became of it. One of another identity's is stopped on the record of
    /// its own realm, or not at all.
    fn terminated(&mut self, asked: &[String], seen: &[(Seen, Shown)]) -> Result<Vec<Vec<Value>>, Refused> {
        let found: Vec<Option<&(Seen, Shown)>> = asked.iter().map(|id| seen.iter().find(|(t, _)| t.id == *id)).collect();
        for (t, shown) in found.iter().copied().flatten() {
            if *shown == Shown::Whole {
                continue;
            }
            let act = engram_audit::AuditEvent::privileged_on(
                "TERMINATE TRANSACTION",
                engram_audit::SchemaName(t.id_unnamed()),
            );
            if !self.audit_charged(t.realm, true, false, act) {
                return Err(Refused::Unrecorded);
            }
        }
        let rows = asked.iter().zip(found).map(|(id, found)| {
            let became = found.map(|(t, _)| (t, t.terminate()));
            let (username, message) = match became {
                Some((t, Terminated::Stops)) => (user(t), "Transaction terminated."),
                Some((t, Terminated::Closing)) => (user(t), "Unable to terminate closing transactions."),
                Some((_, Terminated::Gone)) | None => (Value::Null, "Transaction not found."),
            };
            vec![text(id), username, text(message)]
        });
        Ok(rows.collect())
    }
}

/// The subject a transaction runs for; empty where nobody logs on.
fn user(t: &Seen) -> Value {
    text(t.standing.as_ref().map_or("", |s| s.who().1))
}

/// Whether `id` is of an id's shape, whoever's it is and whether there is one.
fn is_an_id(id: &str) -> bool {
    id.rsplit_once("-transaction-")
        .is_some_and(|(database, n)| !database.is_empty() && n.parse::<i64>().is_ok_and(|n| n >= 0))
}

/// The ids `ids` names, each once, in their order.
fn ids_asked(ids: &TransactionIds, params: &BTreeMap<String, Value>) -> Result<Vec<String>, Refused> {
    let not_ids = |name: &str| {
        Refused::Told(
            "Neo.ClientError.Statement.ArgumentError",
            format!("`${name}` names transactions: it holds a string, or a list of strings"),
        )
    };
    let named: Vec<String> = match ids {
        TransactionIds::Written(ids) => ids.clone(),
        TransactionIds::Param(name) => match params.get(name) {
            Some(Value::Str(id)) => vec![id.clone()],
            Some(Value::List(ids)) if ids.len() <= MOST_IDS => ids
                .iter()
                .map(|id| match id {
                    Value::Str(id) => Ok(id.clone()),
                    _ => Err(not_ids(name)),
                })
                .collect::<Result<_, _>>()?,
            Some(Value::List(_)) => return Err(too_many()),
            _ => return Err(not_ids(name)),
        },
    };
    if named.len() > MOST_IDS {
        return Err(too_many());
    }
    if named.iter().any(|id| !is_an_id(id)) {
        return Err(Refused::Told(
            "Neo.ClientError.Statement.ArgumentError",
            "Could not parse id (expected format: <databasename>-transaction-<id>)".into(),
        ));
    }
    let mut once = BTreeSet::new();
    Ok(named.into_iter().filter(|id| once.insert(id.clone())).collect())
}

fn too_many() -> Refused {
    Refused::Told(
        "Neo.ClientError.Statement.ArgumentError",
        format!("one statement names at most {MOST_IDS} transactions"),
    )
}
