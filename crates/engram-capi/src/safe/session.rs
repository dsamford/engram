//! Sessions, their transactions, and the typed graph operations on them.
//!
//! # A transaction is the session's state here
//!
//! The library's `Transaction` borrows its session: while the handle lives,
//! the session cannot be reached, and when it is dropped the transaction is
//! rolled back. That is the right shape in Rust and one a C program cannot
//! hold — a borrow does not survive a function returning to C. So here a
//! transaction is something a session HAS: begun, then every statement on
//! the session runs in it, then committed or rolled back. It is the same
//! transaction — the library's detached entry points run the very code its
//! `Transaction` runs — reached without the handle.
//!
//! What the handle's drop did, the caller now does: a transaction that was
//! begun is owed a commit or a rollback. Closing the session pays the debt
//! with a rollback.
//!
//! # A statement that fails in a transaction
//!
//! It rolls the transaction back, in the engine, at once — what it wrote
//! before failing is not there to commit. The session then refuses every
//! statement until the caller ends the transaction, rather than running the
//! next one outside it: a program that ignored the failure would otherwise
//! have its later writes published one by one, by a "transaction" that no
//! longer exists.
//!
//! # The typed graph operations
//!
//! Each calls the library's `Graph` on the session, so each is a statement:
//! authorized, limited, audited and made durable as the session's principal,
//! exactly as if the caller had typed the Cypher. Inside a transaction they
//! run inside it.

use std::time::Duration;

use engram::graph::{Direction, Graph};
use engram::{Credentials, Error, ErrorCode, RunOptions, Session, TxOptions};
use engram_observe::sometimes;

use super::consts;
use super::errors::{nul_terminated, text_of};
use super::eve;
use super::handles::{self, Kind};
use super::objects::{Latch, Object, SessionObject};
use super::results;

/// A session, and the text it has handed out.
pub(crate) struct SessionState {
    session: Session,
    /// The bookmark last handed to the caller, with its NUL. Overwritten by
    /// the next call that hands one out — which is why the header says a
    /// bookmark's pointer lives until the next call on its session.
    bookmark: Vec<u8>,
    /// How long each statement, typed operation or transaction begun from now
    /// on may take ([`set_timeout`]).
    timeout: Option<Duration>,
}

impl SessionState {
    /// The session's typed operations, held to its time. One in a transaction
    /// is held to the time the transaction was begun with.
    fn graph(&mut self) -> Result<Graph<'_>, Error> {
        let timeout = self.timeout;
        let graph = self.session.graph();
        match timeout {
            Some(t) => graph.within(t),
            None => Ok(graph),
        }
    }
}

fn issue(session: Session) -> Result<u64, Error> {
    let stopper = session.stopper();
    handles::insert(
        Kind::Session,
        Object::Session(SessionObject {
            state: Latch::new(SessionState {
                session,
                bookmark: nul_terminated(""),
                timeout: None,
            }),
            stopper,
        }),
    )
}

fn database(db: u64) -> Result<engram::Database, Error> {
    let entry = handles::get(db, &[Kind::Database])?;
    Ok(entry.object().database()?.db().clone())
}

/// Run `f` on the session: refused from inside an embedding function of its
/// database, whatever `f` would do.
fn with<R>(session: u64, f: impl FnOnce(&mut SessionState) -> Result<R, Error>) -> Result<R, Error> {
    let entry = handles::get(session, &[Kind::Session])?;
    entry.object().session()?.with(|state| {
        state.session.refused_in_its_embedder()?;
        f(state)
    })
}

fn unknown_flags(what: &str, flags: u32, known: u32) -> Result<(), Error> {
    if flags & !known == 0 {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::InvalidArgument,
        format!("{what} was given flags 0x{flags:X}, and knows only 0x{known:X}"),
    ))
}

/// Open a session on the default graph, or on `coordinate`.
pub(crate) fn open(db: u64, coordinate: Option<(u32, u32)>) -> Result<u64, Error> {
    let db = database(db)?;
    let session = match coordinate {
        None => db.session()?,
        Some((realm, namespace)) => db.session_on(realm, namespace)?,
    };
    issue(session)
}

/// Open a session logged on with a credential.
pub(crate) fn authenticate(
    db: u64,
    scheme: &str,
    principal: &str,
    credential: &str,
    graph: Option<(u32, u32)>,
) -> Result<u64, Error> {
    let credentials = credentials(scheme, principal, credential)?;
    let db = database(db)?;
    issue(db.authenticate(credentials, graph)?)
}

/// Open a session logged on with a credential, for the client the program
/// relays under the label `client`.
pub(crate) fn authenticate_from(
    db: u64,
    client: &str,
    scheme: &str,
    principal: &str,
    credential: &str,
    graph: Option<(u32, u32)>,
) -> Result<u64, Error> {
    let credentials = credentials(scheme, principal, credential)?;
    let db = database(db)?;
    issue(db.authenticate_from(client, credentials, graph)?)
}

// The header's bound is the library's.
const _: () = assert!(super::consts::ENGRAM_MAX_CLIENT_LABEL_BYTES as usize == engram::MAX_CLIENT_LABEL_BYTES);

/// The credential `scheme` names.
fn credentials<'a>(scheme: &str, principal: &'a str, credential: &'a str) -> Result<Credentials<'a>, Error> {
    Ok(match scheme {
        "basic" => Credentials::Basic {
            principal,
            password: credential,
        },
        "bearer" => {
            if !principal.is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "a bearer token names its own principal: pass none with the `bearer` scheme",
                ));
            }
            Credentials::Bearer { token: credential }
        }
        other => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("`{other}` is not a scheme: `basic` or `bearer`"),
            ));
        }
    })
}

/// Close a session. A transaction still open on it is rolled back.
pub(crate) fn close(session: u64) -> Result<(), Error> {
    let entry = handles::get_even_if_broken(session, &[Kind::Session])?;
    // Asked before it is taken: refused, it is still the caller's. One a call
    // panicked on answers another error, and is freed.
    if let Err(e) = entry.object().session()?.with(|state| state.session.refused_in_its_embedder()) {
        if e.code() == ErrorCode::Busy {
            return Err(e);
        }
    }
    let mut state = entry.object().session()?.take()?;
    handles::remove(session, &[Kind::Session])?;
    // A session a call panicked on is asked for nothing more. What the
    // panic interrupted may have sent a request whose reply was never read:
    // a rollback sent now would be answered with THAT reply, and the
    // rollback's own left behind it. Dropping the session ends its
    // connection, and the engine rolls back whatever a connection that goes
    // away left open — so the transaction is undone either way, and only
    // the healthy session is spoken to.
    if state.session.in_detached_transaction() && !entry.is_broken() {
        // Said to the engine, rather than left for it to find out when the
        // connection goes: the rollback is done when this returns.
        sometimes!("capi.a closing session's open transaction was rolled back");
        let _ = state.session.rollback_detached();
    }
    drop(state);
    Ok(())
}

/// Run a statement: in the session's transaction when it has one, and as
/// one of its own when it has none.
pub(crate) fn run(session: u64, text: &str, params: &[u8], flags: u32) -> Result<u64, Error> {
    unknown_flags("engram_session_run", flags, consts::ENGRAM_RUN_READ_ONLY)?;
    let read_only = flags & consts::ENGRAM_RUN_READ_ONLY != 0;
    let params = eve::decode_map("the parameters", params)?;
    with(session, |state| {
        let set = if state.session.in_detached_transaction() {
            if read_only {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "ENGRAM_RUN_READ_ONLY holds a statement of its own to reading; one in a transaction \
                     takes its transaction's mode. Begin the transaction with ENGRAM_TX_READ_ONLY",
                ));
            }
            state.session.run_in_transaction(text, params)?
        } else {
            let mut options = if read_only { RunOptions::read_only() } else { RunOptions::default() };
            options.timeout = state.timeout;
            state.session.run_with(text, params, &options)?.into_result_set()
        };
        results::of_set(set)
    })
}

/// Begin a transaction on the session.
pub(crate) fn begin(session: u64, flags: u32, as_of: &str) -> Result<(), Error> {
    unknown_flags("engram_session_begin", flags, consts::ENGRAM_TX_READ_ONLY)?;
    let mut options = TxOptions::default();
    options.read_only = flags & consts::ENGRAM_TX_READ_ONLY != 0;
    if !as_of.is_empty() {
        options.as_of = Some(as_of.to_string());
    }
    with(session, |state| {
        options.timeout = state.timeout;
        state.session.begin_detached(&options)
    })
}

/// Begin a transaction on the graph as it is once it has reached each of
/// `bookmarks`, an encoded list of strings.
pub(crate) fn begin_after(session: u64, flags: u32, bookmarks: &[u8]) -> Result<(), Error> {
    unknown_flags("engram_session_begin_after", flags, consts::ENGRAM_TX_READ_ONLY)?;
    let mut options = TxOptions::default();
    options.read_only = flags & consts::ENGRAM_TX_READ_ONLY != 0;
    options.bookmarks = eve::decode_strings("the bookmarks", bookmarks)?;
    with(session, |state| {
        options.timeout = state.timeout;
        state.session.begin_detached(&options)
    })
}

/// Hold what is run on the session from now on to `milliseconds`: 0 is no time
/// of its own.
pub(crate) fn set_timeout(session: u64, milliseconds: u64) -> Result<(), Error> {
    with(session, |state| {
        if state.session.in_detached_transaction() {
            return Err(Error::new(
                ErrorCode::TransactionState,
                "a transaction's time runs from its beginning: set it before engram_session_begin",
            ));
        }
        state.timeout = (milliseconds > 0).then(|| Duration::from_millis(milliseconds));
        Ok(())
    })
}

/// Stop what the session runs, whoever waits for it. The one call on a session
/// that takes no latch: it would find it held whenever there is something to
/// stop. The entry it looked up keeps the stopper alive through a free on
/// another thread, and a stopper whose session has gone stops nothing.
pub(crate) fn stop(session: u64) -> Result<bool, Error> {
    let entry = handles::get(session, &[Kind::Session])?;
    Ok(entry.object().session_stopper()?.stop())
}

/// Commit the session's transaction, and hand its bookmark to `put` —
/// empty when the commit named none.
pub(crate) fn commit(session: u64, put: impl FnOnce(&[u8])) -> Result<(), Error> {
    with(session, |state| {
        let bookmark = state.session.commit_detached()?;
        state.bookmark = nul_terminated(bookmark.as_deref().unwrap_or(""));
        put(text_of(&state.bookmark));
        Ok(())
    })
}

/// Roll the session's transaction back.
pub(crate) fn rollback(session: u64) -> Result<(), Error> {
    with(session, |state| state.session.rollback_detached())
}

/// Whether a transaction was begun on the session and is not yet ended.
pub(crate) fn in_transaction(session: u64) -> Result<bool, Error> {
    with(session, |state| Ok(state.session.in_detached_transaction()))
}

/// The bookmark of the last statement or transaction that finished, handed
/// to `put` — empty when none has.
pub(crate) fn last_bookmark(session: u64, put: impl FnOnce(&[u8])) -> Result<(), Error> {
    with(session, |state| {
        state.bookmark = nul_terminated(state.session.last_bookmark().unwrap_or(""));
        put(text_of(&state.bookmark));
        Ok(())
    })
}

// ─── Typed graph operations ─────────────────────────────────────────────────

fn label_refs(labels: &[String]) -> Vec<&str> {
    labels.iter().map(String::as_str).collect()
}

/// `text`, or `None` when it is empty: "any label", "any type".
fn optional(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

/// Create a node. Returns its id.
pub(crate) fn node_create(session: u64, labels: &[u8], properties: &[u8]) -> Result<u64, Error> {
    let labels = eve::decode_strings("the labels", labels)?;
    let properties = eve::decode_map("the properties", properties)?;
    with(session, |state| {
        state.graph()?.create_node(&label_refs(&labels), properties)
    })
}

/// The node with this id: a result of one row, or of none.
pub(crate) fn node_get(session: u64, id: u64) -> Result<u64, Error> {
    with(session, |state| {
        let found = state.graph()?.node(id)?;
        results::of_rows(&["n"], found.into_iter().map(|v| vec![v.into_engine()]).collect())
    })
}

/// Set properties on a node, keeping the others. Whether there was one.
pub(crate) fn node_set_properties(session: u64, id: u64, properties: &[u8]) -> Result<bool, Error> {
    let properties = eve::decode_map("the properties", properties)?;
    with(session, |state| state.graph()?.set_node_properties(id, properties))
}

/// Delete a node. Whether there was one.
pub(crate) fn node_delete(session: u64, id: u64, detach: bool) -> Result<bool, Error> {
    with(session, |state| state.graph()?.delete_node(id, detach))
}

/// Add labels to a node. Whether there was one.
pub(crate) fn node_add_labels(session: u64, id: u64, labels: &[u8]) -> Result<bool, Error> {
    let labels = eve::decode_strings("the labels", labels)?;
    with(session, |state| state.graph()?.add_labels(id, &label_refs(&labels)))
}

/// Remove labels from a node. Whether there was one.
pub(crate) fn node_remove_labels(session: u64, id: u64, labels: &[u8]) -> Result<bool, Error> {
    let labels = eve::decode_strings("the labels", labels)?;
    with(session, |state| state.graph()?.remove_labels(id, &label_refs(&labels)))
}

/// Create a relationship. Returns its id.
pub(crate) fn relationship_create(
    session: u64,
    start: u64,
    rel_type: &str,
    end: u64,
    properties: &[u8],
) -> Result<u64, Error> {
    let properties = eve::decode_map("the properties", properties)?;
    with(session, |state| {
        state.graph()?.create_relationship(start, rel_type, end, properties)
    })
}

/// The relationship with this id: a result of one row, or of none.
pub(crate) fn relationship_get(session: u64, id: u64) -> Result<u64, Error> {
    with(session, |state| {
        let found = state.graph()?.relationship(id)?;
        results::of_rows(&["r"], found.into_iter().map(|v| vec![v.into_engine()]).collect())
    })
}

/// Delete a relationship. Whether there was one.
pub(crate) fn relationship_delete(session: u64, id: u64) -> Result<bool, Error> {
    with(session, |state| state.graph()?.delete_relationship(id))
}

/// A node's neighbours: a result of one row a relationship followed.
pub(crate) fn neighbors(session: u64, id: u64, direction: i32, rel_type: &str) -> Result<u64, Error> {
    let direction = match direction {
        consts::ENGRAM_DIRECTION_OUTGOING => Direction::Outgoing,
        consts::ENGRAM_DIRECTION_INCOMING => Direction::Incoming,
        consts::ENGRAM_DIRECTION_BOTH => Direction::Both,
        other => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{other} is not a direction: ENGRAM_DIRECTION_OUTGOING (0), ENGRAM_DIRECTION_INCOMING \
                     (1) or ENGRAM_DIRECTION_BOTH (2)"
                ),
            ));
        }
    };
    with(session, |state| {
        results::of_set(state.graph()?.neighbors(id, direction, optional(rel_type))?)
    })
}

/// The nodes carrying a label whose property equals a value.
pub(crate) fn find_nodes(session: u64, label: &str, property: &str, value: &[u8]) -> Result<u64, Error> {
    let value = eve::decode_value("the value", value)?;
    with(session, |state| {
        results::of_set(state.graph()?.find_nodes(label, property, value)?)
    })
}

/// How many nodes there are, carrying a label or of any.
pub(crate) fn count_nodes(session: u64, label: &str) -> Result<u64, Error> {
    with(session, |state| state.graph()?.count_nodes(optional(label)))
}

/// How many relationships there are, of a type or of any.
pub(crate) fn count_relationships(session: u64, rel_type: &str) -> Result<u64, Error> {
    with(session, |state| state.graph()?.count_relationships(optional(rel_type)))
}

/// The nearest nodes in a vector index.
pub(crate) fn vector_search(session: u64, index: &str, vector: Vec<f32>, k: u32) -> Result<u64, Error> {
    with(session, |state| {
        results::of_set(state.graph()?.vector_search(index, vector, k)?)
    })
}

/// The nodes matching a query in a full-text index.
pub(crate) fn fulltext_search(session: u64, index: &str, query: &str) -> Result<u64, Error> {
    with(session, |state| {
        results::of_set(state.graph()?.fulltext_search(index, query)?)
    })
}

/// Call a procedure with arguments, in order.
pub(crate) fn call(session: u64, name: &str, arguments: &[u8]) -> Result<u64, Error> {
    let arguments = eve::decode_list("the arguments", arguments)?;
    with(session, |state| results::of_set(state.graph()?.call(name, arguments)?))
}
