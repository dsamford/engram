//! The statements on databases where nobody logs on: a server with
//! authentication off, and an embedding with no security configuration.
//!
//! There anybody may do anything, and an administrative statement is refused
//! because there is no catalogue of who may. The list of databases is no
//! such catalogue, so these run. With authentication on a session never comes
//! here: its statement goes to the server's administration, which asks what
//! its principal may.

use std::collections::BTreeMap;

use engram_cypher::{AdminCmd, Value};
use engram_cypher::admin::databases::DatabaseCmd;
use engram_key::{Namespace, Realm};

use super::{BoltServer, TookEffect, WireError};

/// Whether every portion of the databases is in this tree: the list, the
/// statements that make and list one, the `db` a driver names, and the drop.
/// A database one can make and not reach, or reach and not close, is worse
/// than none, so while this is `false` a build that serves refuses every
/// statement on them (`reachable`). `cargo xtask hygiene` holds the refusal
/// to be there while it is `false`, and every portion to be there once it is
/// `true`.
pub const ALL_PORTIONS_ARE_IN: bool = true;

/// Whether a client's statement on databases is run: in a build with every
/// portion, and in a test that asked for it by name
/// (`serve_databases_for_test`). The feature that test needs is no harness's:
/// a build of the whole workspace has none of it, and with it alone nothing is
/// served.
///
/// A store can hold databases all the same, that another build made. Until
/// this says yes nobody finds one of them by name: not a session's `db`, nor
/// a grant or a column statement. What the server does by itself goes on, so
/// they are kept, swept and backed up as they are, and a home that is dropped
/// takes its own along.
pub fn reachable() -> bool {
    #[cfg(any(test, feature = "databases-for-test"))]
    if let Some(on) = *ASKED_FOR.read().unwrap_or_else(|e| e.into_inner()) {
        return on;
    }
    ALL_PORTIONS_ARE_IN
}

/// What a test has asked this process to be, if one has.
#[cfg(any(test, feature = "databases-for-test"))]
static ASKED_FOR: std::sync::RwLock<Option<bool>> = std::sync::RwLock::new(None);

/// Have [`reachable`] say `on` from now on, in the whole process, whatever the
/// build has: `true` for a test of the databases, `false` for one of a build
/// that serves none. A test build's alone.
#[cfg(any(test, feature = "databases-for-test"))]
pub fn serve_databases_for_test(on: bool) {
    *ASKED_FOR.write().unwrap_or_else(|e| e.into_inner()) = Some(on);
}

/// What carries out a statement on databases for a session that did not log
/// on. Implemented by the server.
pub trait OpenDatabases: Send + Sync {
    /// Run `cmd` for a session of the namespace `home`.
    fn execute(
        &self,
        home: (Realm, Namespace),
        cmd: &DatabaseCmd,
    ) -> Result<engram_graph::QueryResult, crate::AdminRefusal>;
}

impl BoltServer {
    /// Let a session that does not authenticate make and list databases.
    /// Unset, as with authentication on, such a statement is refused as every
    /// administrative one is.
    pub fn set_open_databases(&mut self, databases: std::sync::Arc<dyn OpenDatabases>) {
        self.open_databases = Some(databases);
    }

    /// `cmd`, where it is a statement on databases and this session may run
    /// one without logging on: `None`, nothing was done and nothing answered.
    pub(super) fn run_open_databases(
        &mut self,
        cmd: &AdminCmd,
        query: &str,
        (params, tx_deadline): (&BTreeMap<String, Value>, Option<crate::statements::Deadline>),
        out: &mut Vec<u8>,
    ) -> Option<Result<(), WireError>> {
        // Asked here too, whoever calls: a session that authenticates has
        // rights to be held to.
        if self.security.is_some() {
            return None;
        }
        let AdminCmd::Database(on_databases) = cmd else {
            return None;
        };
        let databases = std::sync::Arc::clone(self.open_databases.as_ref()?);
        if self.txn.is_some() || self.in_explicit_tx {
            return Some(self.fail(
                out,
                "Neo.ClientError.Transaction.ForbiddenDueToTransactionType",
                "administrative statements run on their own, outside an explicit transaction",
            ));
        }
        // Registered while it runs, as every statement is: what follows a
        // listing may take as long as its client wrote it to.
        let realm = self.statement_realm();
        let running = self.statements.as_ref().map(|r| {
            r.begin_at(
                &mut self.statement_place,
                crate::statements::StatementStart {
                    connection: self.connection_id,
                    realm,
                    standing: None,
                    tx_deadline,
                    resets_handled: self.resets_handled,
                },
            )
        });
        self.say_what_administers(running.as_ref(), query);
        if let Some(why) = running.as_ref().and_then(crate::statements::RunningStatement::stopped) {
            drop(running);
            let (code, message) = why.failure();
            return Some(self.fail(out, code, message));
        }
        let flag = running.as_ref().map(crate::statements::RunningStatement::flag);
        let view = engram_store::MaintenanceView::administrative_statement();
        let outcome =
            engram_store::with_key_view(std::sync::Arc::clone(&view), || databases.execute(self.at.home(), on_databases));
        // As in `run_admin`: what it did was built across an access refused,
        // read as absent, so it is refused whatever the executor answered.
        let outcome = match view.refusal() {
            Some(e) => {
                engram_observe::counted!("bolt.administrative statements refused an access outside their executor's views");
                Err(crate::AdminRefusal::new(
                    "Neo.DatabaseError.General.UnknownError",
                    format!("the administrative statement was refused: {e}"),
                ))
            }
            None => outcome,
        };
        let outcome = engram_graph::with_cancel(flag, || self.with_its_tail(cmd, params, outcome));
        if let Some(why) = running.and_then(crate::statements::RunningStatement::end) {
            if outcome.is_err() {
                let (code, message) = why.failure();
                return Some(self.fail(out, code, message));
            }
        }
        Some(match outcome {
            Ok(result) => {
                let point = self.answered_point();
                if !matches!(on_databases, DatabaseCmd::Show(_)) {
                    self.took_effect = Some(TookEffect::CarriedOut);
                }
                let name = self.statement_name(query);
                let answered = self.open_stream(result, point, name, out);
                self.took_effect = None;
                answered
            }
            Err(refused) => self.fail(out, refused.code, &refused.message),
        })
    }

    /// What `cmd` answered, reshaped by the `YIELD` or the `WHERE` it put
    /// after a listing. That runs as a statement of this session's: under its
    /// own key view, metered, and heard to be stopped by the caller's flag.
    /// It is given the rows the listing gave this session and no others, so
    /// it counts, orders and finds only what the session may see.
    pub(super) fn with_its_tail(
        &self,
        cmd: &AdminCmd,
        params: &BTreeMap<String, Value>,
        answered: Result<engram_graph::QueryResult, crate::AdminRefusal>,
    ) -> Result<engram_graph::QueryResult, crate::AdminRefusal> {
        let AdminCmd::Database(DatabaseCmd::Show(show)) = cmd else {
            return answered;
        };
        let Some(after) = show.tail.as_ref() else {
            return answered;
        };
        let listed = answered?;
        let view = engram_store::KeyView::statement(self.at.coordinate(), &[]);
        engram_store::with_key_view(view, || {
            engram_graph::interp::run_listing(self.at.graph(), &after.tail, listed.columns, listed.rows, params)
        })
        .map_err(|e| {
            let code = super::statement_failure_code(&e, &engram_cypher::Stmt::Admin(cmd.clone()));
            crate::AdminRefusal::new(code, e.to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packstream::{Decoder, Pack, encode_struct};
    use engram_graph::{Graph, QueryResult};
    use engram_key::{KeyPrefix, Kind, Partition};
    use engram_store::Store;

    /// An executor that reads a row under no view of its own, where `reads`,
    /// and answers as if nothing had been.
    struct Reads {
        store: Store,
        reads: bool,
    }

    impl OpenDatabases for Reads {
        fn execute(&self, _: (Realm, Namespace), _: &DatabaseCmd) -> Result<QueryResult, crate::AdminRefusal> {
            if self.reads {
                let row = KeyPrefix {
                    realm: Realm(1),
                    namespace: Namespace(1),
                    kind: Kind::KV,
                    partition: Partition(0),
                };
                let _ = self.store.get(&row, b"a row");
            }
            Ok(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
            })
        }
    }

    fn sent(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_struct(tag, &fields, &mut payload).expect("encodes");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// What `CREATE DATABASE harbor` is answered with: its reply's tag, and
    /// the reply written out.
    fn answered(reads: bool) -> (u8, String) {
        super::serve_databases_for_test(true);
        let store = Store::new();
        let mut s = BoltServer::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        s.set_open_databases(std::sync::Arc::new(Reads { store, reads }));
        let map = |of: &[(&str, &str)]| {
            Pack::Value(Value::Map(of.iter().map(|(k, v)| (k.to_string(), Value::Str((*v).into()))).collect()))
        };
        s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        s.feed(&sent(super::super::MSG_HELLO, vec![map(&[])])).expect("hello");
        s.feed(&sent(super::super::MSG_LOGON, vec![map(&[("scheme", "none")])])).expect("logon");
        let run = vec![Pack::Value(Value::Str("CREATE DATABASE harbor".into())), map(&[]), map(&[])];
        let out = s.feed(&sent(super::super::MSG_RUN, run)).expect("run");
        let size = usize::from(u16::from_be_bytes([out[0], out[1]]));
        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&out[2..2 + size]).decode() else {
            panic!("an undecodable reply: {out:02X?}");
        };
        (tag, format!("{fields:?}"))
    }

    /// An access the executor makes outside a view of its own is read as
    /// absent, so whatever it answers the statement fails, and names it.
    #[test]
    fn an_access_outside_the_executors_views_fails_the_statement() {
        let (tag, said) = answered(false);
        assert_eq!(tag, super::super::MSG_SUCCESS, "the control: a statement that reads nothing is answered: {said}");
        let (tag, said) = answered(true);
        assert_eq!(tag, super::super::MSG_FAILURE, "a statement built across a refused read was answered: {said}");
        assert!(said.contains("the administrative statement was refused"), "{said}");
    }
}
