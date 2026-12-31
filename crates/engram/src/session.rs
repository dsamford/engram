//! Sessions and transactions.
//!
//! A [`Session`] is one conversation with the database: its statements run
//! one after another, in the graph it is bound to, as the principal it
//! logged on as. It is what a Bolt connection is — on the engine's side it
//! IS one, run by the same state machine on the same workers — reached
//! without a socket.
//!
//! # What a statement is promised here
//!
//! Exactly what it is promised over Bolt, because it is decided by the same
//! code:
//!
//! * it is authorized, rate-limited and audited as its session's principal;
//! * a statement that writes outside a transaction is a transaction of its
//!   own, re-run if it loses a race, so two sessions incrementing one
//!   counter both count;
//! * its answer is returned only when everything it could have read is
//!   durable — a write is acknowledged after its `fsync`, never before —
//!   and when every audit record it follows is durable too;
//! * a statement that panics inside the engine ends its session and no
//!   other.
//!
//! # One thing at a time
//!
//! A session is `Send` and not `Sync`: move it between threads freely, use
//! it from one at a time. A result borrows its session until it is read or
//! dropped ([`Rows`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_bolt::BoltServer;
use engram_bolt::packstream::Pack;
use engram_cypher::Value as Engine;
use engram_server::host::Connection;

use crate::error::{Error, ErrorCode};
use crate::rows::{ResultSet, Rows};
use crate::value::Params;
use crate::wire::{self, Reply};

/// What a session logs on with, on a database that authenticates.
///
/// Its `Debug` form names the scheme and the principal and never the
/// password or the token: a credential that reached a log line through a
/// `{:?}` would be a credential in a log.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Credentials<'a> {
    /// A local account: its subject and password.
    Basic {
        /// The account's subject.
        principal: &'a str,
        /// Its password.
        password: &'a str,
    },
    /// A bearer token from a configured identity provider.
    Bearer {
        /// The token.
        token: &'a str,
    },
}

impl std::fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::Basic { principal, .. } => f
                .debug_struct("Basic")
                .field("principal", principal)
                .field("password", &"<redacted>")
                .finish(),
            Credentials::Bearer { .. } => f.debug_struct("Bearer").field("token", &"<redacted>").finish(),
        }
    }
}

/// How a transaction is opened.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TxOptions {
    /// Open it for reading only: a write inside it is refused, as the
    /// program's own choice and not a permission it lacks.
    pub read_only: bool,
    /// Bookmarks the transaction must be at or after. On a single instance
    /// every bookmark it issued is already satisfied; one it did not issue
    /// for this graph is refused.
    pub bookmarks: Vec<String>,
    /// Read the graph as it was at this bookmark: a point-in-time
    /// transaction. It writes nothing, and names no point: its statements
    /// and its commit hand back no bookmark.
    pub as_of: Option<String>,
    /// How long the transaction may take, from its opening on: past it the
    /// statement running is stopped, and nothing it wrote is published
    /// ([`ErrorCode::StatementTimedOut`]), nor by a commit asked for past it. It
    /// shortens the database's own `statement_timeout` and never lengthens it:
    /// given a longer one, the whole transaction has that. Looked at as
    /// [`RunOptions::timeout`] is.
    pub timeout: Option<std::time::Duration>,
}

/// `timeout` as the engine is told it: whole milliseconds, never none.
fn told_timeout(extras: &mut BTreeMap<String, Engine>, timeout: Option<std::time::Duration>) {
    if let Some(t) = timeout {
        let ms = i64::try_from(t.as_millis()).unwrap_or(i64::MAX).max(1);
        extras.insert("tx_timeout".to_string(), Engine::Int(ms));
    }
}

impl TxOptions {
    /// A transaction that only reads.
    pub fn read_only() -> TxOptions {
        TxOptions {
            read_only: true,
            ..TxOptions::default()
        }
    }

    /// A transaction that may take `timeout`, from its opening to its commit.
    pub fn within(timeout: std::time::Duration) -> TxOptions {
        TxOptions {
            timeout: Some(timeout),
            ..TxOptions::default()
        }
    }

    /// A transaction that reads the graph as it was at `bookmark`.
    pub fn as_of(bookmark: impl Into<String>) -> TxOptions {
        TxOptions {
            as_of: Some(bookmark.into()),
            ..TxOptions::default()
        }
    }

    fn extras(&self) -> BTreeMap<String, Engine> {
        let mut m = BTreeMap::new();
        if self.read_only {
            m.insert("mode".to_string(), wire::text("r"));
        }
        if !self.bookmarks.is_empty() {
            m.insert(
                "bookmarks".to_string(),
                Engine::List(Arc::new(
                    self.bookmarks.iter().map(|b| wire::text(b)).collect(),
                )),
            );
        }
        if let Some(b) = &self.as_of {
            m.insert("engram.asOf".to_string(), wire::text(b));
        }
        told_timeout(&mut m, self.timeout);
        m
    }
}

/// How one statement is run.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RunOptions {
    /// Hold the statement to reading: a write in it is refused.
    pub read_only: bool,
    /// How long it may run, from when the engine takes it up: past it it is
    /// stopped, and nothing it computed or wrote is kept
    /// ([`ErrorCode::StatementTimedOut`]), but for batches that a `CALL { .. } IN
    /// TRANSACTIONS` has committed. One that is done by then is answered as done.
    /// It shortens the database's own `statement_timeout` and never lengthens it.
    ///
    /// The engine looks ten times a second, so one of a few milliseconds may run
    /// for a tenth of a second. Under a millisecond is one. The wait for the
    /// disk after a commit is not counted.
    pub timeout: Option<std::time::Duration>,
}

impl RunOptions {
    /// A statement held to reading.
    pub fn read_only() -> RunOptions {
        RunOptions {
            read_only: true,
            ..RunOptions::default()
        }
    }

    /// A statement that may run for `timeout`.
    pub fn within(timeout: std::time::Duration) -> RunOptions {
        RunOptions {
            timeout: Some(timeout),
            ..RunOptions::default()
        }
    }
}

/// Stops what a session runs, from another thread than the one that waits for
/// it: [`Session::stopper`]. It outlives its session harmlessly, and then stops
/// nothing.
#[derive(Clone)]
pub struct Stopper(engram_server::host::Stopper);

impl std::fmt::Debug for Stopper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stopper")
    }
}

impl Stopper {
    /// Tell the statement the session runs now to stop, a graph algorithm among
    /// them: `false` where it runs none, one that was sent and has not begun
    /// among those, or where it was told to stop already.
    ///
    /// It fails at its engine's next look, as [`ErrorCode::StatementStopped`],
    /// and nothing it wrote is kept; a transaction it ran in is rolled back. One
    /// that is done by then is answered as done, and so is one whose commit is:
    /// `true` says that it was told, and its own answer says what became of it.
    /// Batches that a `CALL { .. } IN TRANSACTIONS` has committed stand.
    ///
    /// The session goes on. What it runs is stopped, not a statement by its name:
    /// a call that comes late meets the next one, if that has begun. A
    /// transaction with no statement running in it is not touched.
    pub fn stop(&self) -> bool {
        self.0.stop()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tx {
    /// No transaction is open.
    None,
    /// One is open.
    Open,
    /// One was open and a statement in it failed: it has been rolled back,
    /// and its handle may only be dropped.
    Failed,
}

/// One conversation with the database. See the module documentation.
#[derive(Debug)]
pub struct Session {
    conn: Connection,
    tx: Tx,
    bookmark: Option<String>,
    /// Why the session ended, once it has: every later call answers this.
    ended: Option<Error>,
    /// Whether the open transaction was begun with no [`Transaction`] to
    /// hold it ([`Session::begin_detached`]). The typed graph operations of
    /// such a session run inside it; nothing else reads this.
    detached: bool,
    /// The largest message the engine takes (`max_message_bytes`).
    max_message_bytes: usize,
    /// How long each typed operation may run ([`crate::graph::Graph::within`]).
    pub(crate) typed_within: Option<std::time::Duration>,
}

impl Session {
    pub(crate) fn open(
        conn: Connection,
        coordinate: Option<(u32, u32)>,
        credentials: Option<Credentials<'_>>,
        max_message_bytes: usize,
    ) -> Result<Session, Error> {
        if conn.called_from_its_embedder() {
            return Err(crate::embed::called_back());
        }
        let mut s = Session {
            conn,
            tx: Tx::None,
            bookmark: None,
            ended: None,
            detached: false,
            max_message_bytes,
            typed_within: None,
        };
        // The handshake: one version proposal, answered with the version
        // the engine picked — four bytes, never all zero when it took one.
        s.conn.send(wire::HANDSHAKE.to_vec())?;
        let picked = s.conn.recv()?;
        if picked.len() != 4 || picked == [0, 0, 0, 0] {
            return Err(Error::new(
                ErrorCode::Protocol,
                "the engine declined the protocol version this library speaks",
            ));
        }
        let mut hello: Vec<(&'static str, Engine)> = vec![
            (
                "user_agent",
                wire::text(concat!("engram-library/", env!("CARGO_PKG_VERSION"))),
            ),
            (
                "bolt_agent",
                Engine::Map(
                    [
                        (
                            "product",
                            concat!("engram-library/", env!("CARGO_PKG_VERSION")),
                        ),
                        ("platform", std::env::consts::OS),
                        ("language", "Rust"),
                    ]
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), wire::text(v)))
                    .collect(),
                ),
            ),
        ];
        if let Some((realm, namespace)) = coordinate {
            hello.push(("realm", Engine::Int(i64::from(realm))));
            hello.push(("namespace", Engine::Int(i64::from(namespace))));
        }
        s.expect_success(wire::frame(wire::MSG_HELLO, &[wire::map(hello)])?)?;
        let logon = match credentials {
            None => vec![("scheme", wire::text("none"))],
            Some(Credentials::Basic {
                principal,
                password,
            }) => vec![
                ("scheme", wire::text("basic")),
                ("principal", wire::text(principal)),
                ("credentials", wire::text(password)),
            ],
            Some(Credentials::Bearer { token }) => vec![
                ("scheme", wire::text("bearer")),
                ("credentials", wire::text(token)),
            ],
        };
        s.expect_success(wire::frame(wire::MSG_LOGON, &[wire::map(logon)])?)?;
        Ok(s)
    }

    /// What stops this session's statements from another thread: taken before
    /// a statement is run, for while it runs the session is lent to it.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), engram::Error> {
    /// # let db = engram::Database::open(engram::Options::in_memory())?;
    /// let mut session = db.session()?;
    /// let stopper = session.stopper();
    /// let worker = std::thread::spawn(move || session.graph().algorithm("louvain", "stats", ()).map(drop));
    /// // A user who has had enough. A run that was sent and has not begun is
    /// // not there to stop yet, so it is asked until one of the two is true.
    /// while !worker.is_finished() && !stopper.stop() {
    ///     std::thread::sleep(std::time::Duration::from_millis(1));
    /// }
    /// # let _ = worker.join();
    /// # Ok(()) }
    /// ```
    pub fn stopper(&self) -> Stopper {
        Stopper(self.conn.stopper())
    }

    /// The session's id: the one its audit records carry.
    pub fn id(&self) -> u64 {
        self.conn.id()
    }

    /// The bookmark of the last statement or transaction that finished and
    /// named one: the point the session's graph had reached when it was
    /// answered. A point-in-time transaction reads the past and names none,
    /// so it leaves this where it was: a session's bookmarks never go back.
    /// A session its principal's logon bound to no graph — one that
    /// administers — is handed none at all: the graph it holds is the
    /// default one, a tenant's, and a point of it would move with that
    /// tenant's commits.
    pub fn last_bookmark(&self) -> Option<&str> {
        self.bookmark.as_deref()
    }

    /// Whether a transaction is open.
    pub fn in_transaction(&self) -> bool {
        self.tx == Tx::Open
    }

    /// The graph the session is bound to, as `(realm, namespace)`, as the
    /// engine has it: asked of the session's own state on its worker.
    pub fn graph_coordinate(&mut self) -> Result<(u32, u32), Error> {
        self.engine_call(|server| (server.graph().realm().0, server.graph().namespace().0))
    }

    /// Who the session is logged on as: the principal's subject, or `None`
    /// on a database that does not authenticate.
    pub fn principal(&mut self) -> Result<Option<String>, Error> {
        self.engine_call(|server| server.principal().map(|p| p.subject().to_string()))
    }

    /// Refused on a thread that runs an embedding function of the session's
    /// database: for the C ABI, which asks it before what asks the engine for
    /// nothing; not part of the stable API.
    #[doc(hidden)]
    pub fn refused_in_its_embedder(&self) -> Result<(), Error> {
        if self.conn.called_from_its_embedder() { Err(crate::embed::called_back()) } else { Ok(()) }
    }

    fn alive(&self) -> Result<(), Error> {
        if self.conn.called_from_its_embedder() {
            return Err(crate::embed::called_back());
        }
        match &self.ended {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// The session cannot go on: remembered, and answered to every later
    /// call, so a program that ignores one error meets it again.
    fn end(&mut self, e: Error) -> Error {
        if self.ended.is_none() {
            self.ended = Some(e.clone());
        }
        e
    }

    fn request(&mut self, frame: Vec<u8>) -> Result<Reply, Error> {
        self.alive()?;
        if let Err(r) = self.conn.send(frame) {
            return Err(self.end(r.into()));
        }
        match self.conn.recv() {
            Ok(bytes) => wire::reply(&bytes).map_err(|e| self.end(e)),
            Err(r) => Err(self.end(r.into())),
        }
    }

    fn expect_success(&mut self, frame: Vec<u8>) -> Result<BTreeMap<String, Engine>, Error> {
        match self.request(frame)? {
            Reply::Success(m) => Ok(m),
            Reply::Failure(e) => Err(e),
            Reply::Ignored => Err(self.end(Error::new(
                ErrorCode::Protocol,
                "the engine ignored a request it had no reason to",
            ))),
        }
    }

    /// Clear a failure: what a driver's `RESET` does. An open transaction
    /// is rolled back by it.
    fn recover(&mut self) -> Result<(), Error> {
        match self.request(wire::frame(wire::MSG_RESET, &[])?)? {
            Reply::Success(_) => {
                if self.tx == Tx::Open {
                    self.tx = Tx::Failed;
                }
                Ok(())
            }
            Reply::Failure(e) => Err(self.end(e)),
            Reply::Ignored => Err(self.end(Error::new(
                ErrorCode::Protocol,
                "the engine ignored a reset",
            ))),
        }
    }

    /// Run a typed call on the session's protocol machine, on its worker,
    /// in order with everything sent before it, and return what it
    /// returned once the reply that carries it has been released.
    pub(crate) fn engine_call<R: Send + 'static>(
        &mut self,
        job: impl FnOnce(&mut BoltServer) -> R + Send + 'static,
    ) -> Result<R, Error> {
        self.alive()?;
        let slot: Arc<Mutex<Option<R>>> = Arc::new(Mutex::new(None));
        let filled = Arc::clone(&slot);
        let sent = self.conn.call(move |server| {
            let r = job(server);
            *filled.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
            vec![wire::MARK]
        });
        if let Err(r) = sent {
            return Err(self.end(r.into()));
        }
        self.take_marked(&slot)
    }

    /// Wait for a typed call's marker and take what it left.
    fn take_marked<R>(&mut self, slot: &Arc<Mutex<Option<R>>>) -> Result<R, Error> {
        match self.conn.recv() {
            Ok(bytes) if bytes == [wire::MARK] => {}
            Ok(_) => {
                return Err(self.end(Error::new(
                    ErrorCode::Protocol,
                    "a typed call was answered with something else",
                )));
            }
            Err(r) => return Err(self.end(r.into())),
        }
        let taken = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        taken.ok_or_else(|| {
            self.end(Error::new(
                ErrorCode::Protocol,
                "a typed call was answered and left nothing",
            ))
        })
    }

    fn run_frame(
        &mut self,
        text: &str,
        params: BTreeMap<String, Engine>,
        extras: BTreeMap<String, Engine>,
    ) -> Result<ResultSet, Error> {
        self.alive()?;
        let frame = wire::frame(
            wire::MSG_RUN,
            &[
                Pack::Value(wire::text(text)),
                Pack::Value(Engine::Map(params)),
                Pack::Value(Engine::Map(extras)),
            ],
        )?;
        // A message the engine would not take is refused HERE. Sent, it is
        // a protocol violation, and the engine answers one of those by
        // dropping the session — with whatever transaction it had open.
        let payload = wire::payload_len(frame.len());
        if payload > self.max_message_bytes {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "the statement and its parameters encode to {payload} bytes, more than the {} \
                     the database takes in one message (max_message_bytes): send less at a time, \
                     or open the database with a larger bound",
                    self.max_message_bytes
                ),
            ));
        }
        // The statement, and — queued right behind it, so both are one
        // round trip — the call that takes its rows out as the engine's own
        // values instead of having them encoded onto a wire that is not
        // there. A statement that fails opened no stream, and the call
        // takes nothing.
        let slot: Arc<Mutex<Option<Option<engram_bolt::Taken>>>> = Arc::new(Mutex::new(None));
        let filled = Arc::clone(&slot);
        let sent = self.conn.run(frame, move |server| {
            let taken = server.take_result_or_why(None);
            *filled.lock().unwrap_or_else(|e| e.into_inner()) = Some(taken);
            vec![wire::MARK]
        });
        if let Err(r) = sent {
            return Err(self.end(r.into()));
        }
        let answered = match self.conn.recv() {
            Ok(bytes) => wire::reply(&bytes).map_err(|e| self.end(e))?,
            Err(r) => return Err(self.end(r.into())),
        };
        let taken = self.take_marked(&slot)?;
        match answered {
            Reply::Success(_) => {
                let t = match taken {
                    Some(engram_bolt::Taken::Result(t)) => t,
                    // Released by the result ledger's sweep: told by the
                    // reason a PULL of it is answered with (ledger L-2078),
                    // not as the engine's fault.
                    Some(engram_bolt::Taken::Released { status, message }) => {
                        return Err(Error::from_status(status, message, None));
                    }
                    None => {
                        return Err(self.end(Error::new(
                            ErrorCode::Protocol,
                            "a statement succeeded and left no result",
                        )));
                    }
                };
                // A statement in a point-in-time transaction names no point,
                // and leaves the session's bookmark where it was.
                if t.bookmark.is_some() {
                    self.bookmark = t.bookmark.clone();
                }
                let counters = crate::rows::Counters::of(&t.counts);
                Ok(ResultSet::new(t.columns, t.rows, t.bookmark, t.node_identities, t.ids_number, counters))
            }
            Reply::Failure(e) => {
                self.recover()?;
                Err(e)
            }
            Reply::Ignored => Err(self.end(Error::new(
                ErrorCode::Protocol,
                "the engine ignored a statement it had no reason to",
            ))),
        }
    }

    /// Run one statement.
    ///
    /// Outside a transaction it is one of its own: a statement that writes
    /// is committed when it finishes, re-run if it lost a race, and its
    /// result is returned once it is durable.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), engram::Error> {
    /// # let db = engram::Database::open(engram::Options::in_memory())?;
    /// let mut session = db.session()?;
    /// session.run("CREATE (:Person {name: $name})", [("name", "Ada")])?;
    /// let n = session.run("MATCH (p:Person) RETURN count(p)", ())?.single();
    /// assert_eq!(n.and_then(|v| v.as_int()), Some(1));
    /// # Ok(()) }
    /// ```
    pub fn run(&mut self, text: &str, params: impl Into<Params>) -> Result<Rows<'_>, Error> {
        self.run_with(text, params, &RunOptions::default())
    }

    /// [`Session::run`], with options.
    pub fn run_with(
        &mut self,
        text: &str,
        params: impl Into<Params>,
        options: &RunOptions,
    ) -> Result<Rows<'_>, Error> {
        if self.tx != Tx::None {
            return Err(Error::new(
                ErrorCode::TransactionState,
                "a transaction is open on this session: run the statement on its handle",
            ));
        }
        let mut extras = BTreeMap::new();
        if options.read_only {
            extras.insert("mode".to_string(), wire::text("r"));
        }
        told_timeout(&mut extras, options.timeout);
        let set = self.run_frame(text, params.into().into_engine()?, extras)?;
        Ok(Rows::new(set))
    }

    /// Open a transaction. Statements run on the handle; it is committed by
    /// [`Transaction::commit`] and rolled back by [`Transaction::rollback`]
    /// or by being dropped.
    pub fn begin(&mut self) -> Result<Transaction<'_>, Error> {
        self.begin_with(&TxOptions::default())
    }

    /// [`Session::begin`], with options.
    pub fn begin_with(&mut self, options: &TxOptions) -> Result<Transaction<'_>, Error> {
        self.tx_begin(options)?;
        Ok(Transaction { session: self })
    }

    // ── A transaction, as the session's own state ───────────────────────
    //
    // ONE implementation of what a transaction does, used two ways. A
    // [`Transaction`] is these functions behind a handle whose borrow and
    // whose drop make the wrong orders unsayable. The `_detached` methods
    // below are the same functions with no handle, for a caller that cannot
    // hold a borrow across its calls — the C ABI, whose session is a number.
    // Nothing about a transaction is decided in either wrapper.

    /// Open a transaction on the engine.
    fn tx_begin(&mut self, options: &TxOptions) -> Result<(), Error> {
        if self.tx != Tx::None {
            return Err(Error::new(
                ErrorCode::TransactionState,
                "a transaction is already open on this session",
            ));
        }
        let frame = wire::frame(
            wire::MSG_BEGIN,
            &[Pack::Value(Engine::Map(options.extras()))],
        )?;
        match self.request(frame)? {
            Reply::Success(_) => {
                self.tx = Tx::Open;
                Ok(())
            }
            Reply::Failure(e) => {
                self.recover()?;
                Err(e)
            }
            Reply::Ignored => Err(self.end(Error::new(
                ErrorCode::Protocol,
                "the engine ignored a transaction's start",
            ))),
        }
    }

    /// Whether the transaction can still be used: open, and no statement in
    /// it has failed.
    fn tx_usable(&self) -> Result<(), Error> {
        match self.tx {
            Tx::Open => Ok(()),
            _ => Err(Error::new(
                ErrorCode::TransactionState,
                "a statement in this transaction failed and it was rolled back; nothing more can be \
                 done with it",
            )),
        }
    }

    /// Run a statement in the open transaction.
    fn tx_run(&mut self, text: &str, params: Params) -> Result<ResultSet, Error> {
        self.tx_usable()?;
        self.run_frame(text, params.into_engine()?, BTreeMap::new())
    }

    /// Commit the open transaction. A refusal before the commit is sent
    /// leaves the transaction as it was, for [`Session::tx_end`] to end:
    /// every caller ends it after this, whatever this answered.
    fn tx_commit(&mut self) -> Result<Option<String>, Error> {
        self.tx_usable()?;
        let frame = wire::frame(wire::MSG_COMMIT, &[])?;
        let answered = self.request(frame);
        // Whatever it answered, the transaction is over.
        self.tx = Tx::None;
        match answered? {
            Reply::Success(m) => {
                let bookmark = match m.get("bookmark") {
                    Some(Engine::Str(b)) => Some(b.clone()),
                    _ => None,
                };
                if bookmark.is_some() {
                    self.bookmark = bookmark.clone();
                }
                Ok(bookmark)
            }
            Reply::Failure(e) => {
                self.recover()?;
                self.tx = Tx::None;
                Err(e)
            }
            Reply::Ignored => Err(self.end(Error::new(
                ErrorCode::Protocol,
                "the engine ignored a commit",
            ))),
        }
    }

    /// End the transaction: rolled back if it is still open, and in every
    /// case no longer the session's.
    fn tx_end(&mut self) {
        // Let go of inside the database's own embedding function, where it
        // cannot be rolled back: the session ends with it, and its
        // connection's end rolls it back.
        if self.tx == Tx::Open && self.conn.called_from_its_embedder() {
            self.end(crate::embed::called_back());
        }
        if self.tx == Tx::Open {
            if let Ok(frame) = wire::frame(wire::MSG_ROLLBACK, &[]) {
                if let Ok(Reply::Failure(_)) = self.request(frame) {
                    let _ = self.recover();
                }
            }
        }
        self.tx = Tx::None;
        self.detached = false;
    }

    fn no_detached_transaction() -> Error {
        Error::new(ErrorCode::TransactionState, "no transaction is open on this session")
    }

    /// Open a transaction that no [`Transaction`] holds: it is the
    /// session's own state until [`Session::commit_detached`] or
    /// [`Session::rollback_detached`] ends it.
    ///
    /// For the C ABI, whose session is a handle and cannot carry a borrow
    /// from one call to the next; not part of the stable API. A Rust program
    /// wants [`Session::begin`], whose handle rolls back when it is dropped
    /// and cannot be used after it is committed. Here both are the caller's
    /// to get right: a detached transaction stays open until it is ended.
    #[doc(hidden)]
    pub fn begin_detached(&mut self, options: &TxOptions) -> Result<(), Error> {
        self.tx_begin(options)?;
        self.detached = true;
        Ok(())
    }

    /// Whether a detached transaction has been begun and not yet ended —
    /// including one a failed statement has already rolled back, which is
    /// still the session's until it is ended. See
    /// [`Session::begin_detached`].
    #[doc(hidden)]
    pub fn in_detached_transaction(&self) -> bool {
        self.detached
    }

    /// Run a statement in the detached transaction. See
    /// [`Session::begin_detached`]. A statement that fails rolls the
    /// transaction back, exactly as on a [`Transaction`]; every later call
    /// is then refused until it is ended.
    #[doc(hidden)]
    pub fn run_in_transaction(&mut self, text: &str, params: impl Into<Params>) -> Result<ResultSet, Error> {
        if !self.detached {
            return Err(Session::no_detached_transaction());
        }
        self.tx_run(text, params.into())
    }

    /// Commit the detached transaction and return its bookmark. Whatever
    /// this answers, the transaction is over — as [`Transaction::commit`]
    /// consumes its handle. See [`Session::begin_detached`].
    #[doc(hidden)]
    pub fn commit_detached(&mut self) -> Result<Option<String>, Error> {
        if !self.detached {
            return Err(Session::no_detached_transaction());
        }
        // Before anything of the transaction is let go of: it stays open.
        self.alive()?;
        let answered = self.tx_commit();
        self.tx_end();
        answered
    }

    /// Roll the detached transaction back. See [`Session::begin_detached`].
    #[doc(hidden)]
    pub fn rollback_detached(&mut self) -> Result<(), Error> {
        if !self.detached {
            return Err(Session::no_detached_transaction());
        }
        if self.conn.called_from_its_embedder() {
            return Err(crate::embed::called_back());
        }
        self.tx_end();
        Ok(())
    }
}

/// A transaction: statements that are published together, or not at all.
///
/// Dropping it rolls it back. A statement that FAILS inside it rolls it
/// back too — what it wrote before failing is not there to commit — and the
/// handle then refuses everything but being dropped.
#[derive(Debug)]
pub struct Transaction<'s> {
    session: &'s mut Session,
}

impl Transaction<'_> {
    /// Run a statement in the transaction. It sees the transaction's own
    /// writes.
    pub fn run(&mut self, text: &str, params: impl Into<Params>) -> Result<Rows<'_>, Error> {
        let set = self.session.tx_run(text, params.into())?;
        Ok(Rows::new(set))
    }

    /// Publish everything the transaction wrote, at one point. Returns the
    /// bookmark of that point, once it is durable — none for a point-in-time
    /// transaction ([`TxOptions::as_of`]), which publishes nothing and names
    /// no point, and none on a session bound to no graph
    /// ([`Session::last_bookmark`]).
    ///
    /// A commit that loses a race is refused with a retryable error
    /// ([`ErrorCode::Conflict`]) and nothing is published: run the
    /// transaction again.
    pub fn commit(self) -> Result<Option<String>, Error> {
        // The drop ends it, whatever this answered: one place, so a commit
        // that was refused and a handle that was dropped cannot come to
        // differ.
        self.session.tx_commit()
    }

    /// Discard everything the transaction wrote.
    pub fn rollback(self) -> Result<(), Error> {
        // The drop does it: one place, so an explicit rollback and a
        // dropped handle cannot come to differ.
        drop(self);
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        self.session.tx_end();
    }
}
