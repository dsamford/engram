//! A minimal Bolt v5 client — the counterpart to [`server::BoltServer`](crate::server),
//! built on the same [`packstream`](crate::packstream) codec. It exists for the
//! benchmark harnesses (the concurrency-ceiling measurement drives K of these
//! at once) and for end-to-end socket tests that exercise the server exactly as
//! a real driver would, without pulling in an external driver crate — which
//! would break the pure-Rust c-deps gate.
//!
//! It speaks the subset the harnesses need: handshake → HELLO → LOGON, then
//! RUN + PULL, of every record at once or, with a fetch size, a batch at a
//! time ([`Client::run_fetching`]). It is deliberately synchronous and one-statement-at-a-time; the
//! concurrency harness models load with many CLIENTS, not pipelining within one.
//!
//! Statements run as autocommit statements, or in an explicit transaction
//! ([`Client::begin`], [`Client::commit`], [`Client::rollback`]), or in a
//! managed one that runs its work again when it is refused with a code a
//! driver retries ([`Client::execute_write`], [`a_driver_retries`]). A
//! refusal is an error whose FAILURE code [`failure_code`] reads.
//!
//! It logs on with scheme `none` ([`Client::connect`]) or with a password
//! ([`Client::connect_with_credentials`]), over a plain socket or over any
//! stream its caller opened — a TLS one, for a harness that measures a
//! secured server ([`Client::over`]). A refused LOGON is an error, and
//! nothing is sent behind it. Over any of them its reads are buffered, as a
//! driver's are, so a streamed result costs no system call a record.

use std::io::{BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};

use engram_cypher::Value;
use engram_observe::counted;

use crate::packstream::{Decoder, Pack, decode_value, encode_struct};
use crate::server::a_driver_retries;

const MAGIC: [u8; 4] = [0x60, 0x60, 0xB0, 0x17];
const MSG_HELLO: u8 = 0x01;
const MSG_RUN: u8 = 0x10;
const MSG_BEGIN: u8 = 0x11;
const MSG_COMMIT: u8 = 0x12;
const MSG_ROLLBACK: u8 = 0x13;
const MSG_PULL: u8 = 0x3F;
const MSG_LOGON: u8 = 0x6A;
const MSG_RESET: u8 = 0x0F;
const MSG_SUCCESS: u8 = 0x70;
const MSG_RECORD: u8 = 0x71;
const MSG_IGNORED: u8 = 0x7E;
const MSG_FAILURE: u8 = 0x7F;

/// What a [`Client`] reads and writes its messages over: a socket, or a
/// stream wrapping one (TLS). Anything that reads, writes and can move to
/// another thread.
pub trait Transport: Read + Write + Send {}

impl<T: Read + Write + Send> Transport for T {}

/// The transport a [`Client`] was handed, each read of it counted
/// (`bolt.client reads of its transport`): on a socket a read is a system
/// call, so the count says what the client asked of the kernel for a reply.
struct Counted<S>(S);

impl<S: Read> Read for Counted<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        counted!("bolt.client reads of its transport");
        self.0.read(buf)
    }
}

impl<S: Write> Write for Counted<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// The read buffer a connection gets: one TLS record's worth.
const READ_BUFFER: usize = 16 * 1024;

/// A transport whose reads are buffered, as a driver's are, and whose writes
/// go straight through (a message is written whole, in one write). The
/// client reads a message as a two-byte chunk header, its chunk and the
/// zero-length chunk that ends it: read straight off a socket that is three
/// system calls a record, which no driver makes, and every harness built on
/// this client paid them in its
/// multi-row figures (the owner's decision, 2026-10-17, item 10). Buffered,
/// a read of the transport takes whatever has arrived, up to the buffer.
struct Buffered<S: Read + Write>(BufReader<S>);

impl<S: Read + Write> Read for Buffered<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: Read + Write> Write for Buffered<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.get_mut().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.get_mut().flush()
    }
}

/// How a [`Client`] logs on.
#[derive(Clone, Copy)]
pub enum Logon<'a> {
    /// Scheme `none`: what a server with authentication off accepts.
    None,
    /// Scheme `basic`: a local account's name and its password.
    Basic {
        /// The account's name.
        principal: &'a str,
        /// Its password. Sent in LOGON and nowhere else, and never in an
        /// error this client returns.
        password: &'a str,
    },
}

impl Logon<'_> {
    /// LOGON's one field.
    fn message(self) -> Value {
        match self {
            Logon::None => strmap(&[("scheme", "none")]),
            Logon::Basic { principal, password } => strmap(&[
                ("scheme", "basic"),
                ("principal", principal),
                ("credentials", password),
            ]),
        }
    }
}

/// What [`Client::run_fetching`] read of one statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fetched {
    /// The records the statement returned.
    pub rows: u64,
    /// The PULLs that read them.
    pub pulls: u64,
}

/// What [`Client::execute_write`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Managed<T> {
    /// What the work returned in the attempt whose COMMIT took effect.
    pub value: T,
    /// The FAILURE code of each attempt refused before it, in order: one a
    /// driver's managed transaction runs again ([`a_driver_retries`]).
    pub refused: Vec<String>,
}

/// A message the server answered with FAILURE: its `code`, when it sent one,
/// and the error's words. It is what an error of a [`Client`] holds when the
/// server refused; [`failure_code`] reads the code back.
struct Refused {
    code: Option<String>,
    text: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.text)
    }
}

impl std::error::Error for Refused {}

/// The FAILURE code an error of a [`Client`] carries: `Some` where the
/// server refused a statement, a BEGIN, a COMMIT or a ROLLBACK with a code
/// (`Neo.TransientError.Transaction.Outdated`, say), `None` for an error of
/// the transport or of the client itself.
#[must_use]
pub fn failure_code(e: &std::io::Error) -> Option<&str> {
    refusal(e)?.code.as_deref()
}

/// The server's refusal an error holds, if it holds one.
fn refusal(e: &std::io::Error) -> Option<&Refused> {
    e.get_ref()?.downcast_ref::<Refused>()
}

/// The `code` of a FAILURE's metadata map.
fn code_of(failure: &Value) -> Option<String> {
    match failure {
        Value::Map(m) => match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// A synchronous Bolt 5.x client connection, held at Ready.
pub struct Client {
    s: Box<dyn Transport>,
    /// The `server` agent the peer announced in HELLO's SUCCESS.
    server_agent: String,
    /// What the peer said it is serving under, if anything. See
    /// [`crate::serving`] — a benchmark that asks the server cannot be told
    /// about a different server.
    serving_hint: Option<crate::serving::ServingHint>,
    /// The build identity the peer announced, if any. See
    /// [`crate::serving::BUILD_KEY`].
    build_id: Option<String>,
    /// The bookmark the last statement's summary carried, if it carried one.
    last_bookmark: Option<String>,
    /// The last statement's RUN SUCCESS metadata (`fields`, `qid`,
    /// `t_first`) and its last PULL's, bookmark included: what a driver's
    /// result keys and `ResultSummary` read (`type`, and `plan` or `profile`
    /// under EXPLAIN or PROFILE, ledger L-2195). Empty when it failed.
    last_run: std::collections::BTreeMap<String, Value>,
    last_summary: std::collections::BTreeMap<String, Value>,
    /// An explicit transaction [`Client::begin`] opened is open: no COMMIT,
    /// ROLLBACK or refusal has ended it.
    in_tx: bool,
}

impl Client {
    /// Connect, negotiate a Bolt 5.x version, and reach Ready (HELLO + LOGON
    /// with scheme `none`, which only a server that authenticates nobody
    /// accepts).
    pub fn connect<A: ToSocketAddrs>(addr: A) -> std::io::Result<Client> {
        Client::connect_as(addr, Logon::None)
    }

    /// [`Client::connect`], logging on as `principal` with `password` (scheme
    /// `basic`). A refused LOGON is an error naming the server's refusal.
    pub fn connect_with_credentials<A: ToSocketAddrs>(
        addr: A,
        principal: &str,
        password: &str,
    ) -> std::io::Result<Client> {
        Client::connect_as(addr, Logon::Basic { principal, password })
    }

    /// [`Client::connect`], logging on as `logon` says.
    pub fn connect_as<A: ToSocketAddrs>(addr: A, logon: Logon<'_>) -> std::io::Result<Client> {
        let s = TcpStream::connect(addr)?;
        s.set_nodelay(true).ok();
        Client::over(s, logon)
    }

    /// Negotiate a Bolt 5.x version over `s`, a stream its caller connected —
    /// a TLS session over a socket, say — and reach Ready, logging on as
    /// `logon` says.
    pub fn over<S: Transport + 'static>(s: S, logon: Logon<'_>) -> std::io::Result<Client> {
        Client::open(s, logon, None)
    }

    /// [`Client::over`], its HELLO naming `namespace`: the session is bound
    /// to that namespace of the realm its LOGON proves, rather than to the
    /// server's default one, as a driver routed to one of its tenant's
    /// namespaces is.
    pub fn over_in<S: Transport + 'static>(s: S, logon: Logon<'_>, namespace: u32) -> std::io::Result<Client> {
        Client::open(s, logon, Some(namespace))
    }

    fn open<S: Transport + 'static>(s: S, logon: Logon<'_>, namespace: Option<u32>) -> std::io::Result<Client> {
        // Every constructor comes here, so a socket `connect_as` opened and a
        // stream a caller hands `over` (TLS, in process) are read alike.
        let mut s = Buffered(BufReader::with_capacity(READ_BUFFER, Counted(s)));
        // MAGIC, then four version proposals as [pad, range, minor, major].
        //
        // A RANGE — 5.8 down to 5.0 — not the single 5.8 this used to send.
        // An exact proposal only connects to a server that speaks precisely
        // that minor: it worked against this project's own server, which
        // happens to answer 5.8, and failed the handshake outright against a
        // real Neo4j, whose highest 5.x minor is lower. A client that can only
        // talk to its own server cannot be used for a comparison, which is the
        // one job it has here.
        //
        // This is also what the real driver sends, so the negotiation this
        // exercises is the negotiation a driver performs.
        let mut hs = Vec::with_capacity(20);
        hs.extend_from_slice(&MAGIC);
        hs.extend_from_slice(&[0, 8, 8, 5]);
        hs.extend_from_slice(&[0u8; 12]);
        s.write_all(&hs)?;
        let mut ver = [0u8; 4];
        s.read_exact(&mut ver)?;
        if ver == [0, 0, 0, 0] {
            return Err(err("server declined every proposed Bolt version"));
        }
        let mut c = Client {
            s: Box::new(s),
            server_agent: String::new(),
            serving_hint: None,
            build_id: None,
            last_bookmark: None,
            last_run: Default::default(),
            last_summary: Default::default(),
            in_tx: false,
        };
        // HELLO carries `bolt_agent` as well as `user_agent`.
        //
        // Bolt 5.3 made `bolt_agent` MANDATORY, and it is a map rather than a
        // string. This client sent only `user_agent`, which its own server
        // accepted — servers are permissive about extras they do not read —
        // and a real Neo4j 5.26 refused outright. A client that only ever
        // spoke to the server it ships with had no way to discover that.
        let mut hello = std::collections::BTreeMap::new();
        hello.insert(
            "user_agent".to_string(),
            Value::Str("engram-client/1".to_string()),
        );
        hello.insert(
            "bolt_agent".to_string(),
            strmap(&[
                ("product", "engram-client/1"),
                ("platform", std::env::consts::OS),
                ("language", "Rust"),
                ("language_details", "engram-bolt"),
            ]),
        );
        if let Some(ns) = namespace {
            hello.insert("namespace".to_string(), Value::Int(i64::from(ns)));
        }
        c.write_msg(MSG_HELLO, &[Pack::Value(Value::Map(hello))])?;
        let meta = c.expect_success("HELLO")?;
        if let Some(Value::Str(agent)) = meta.get("server") {
            c.server_agent = agent.clone();
        }
        c.serving_hint = crate::serving::ServingHint::from_meta(&meta);
        c.build_id = crate::serving::build_from_meta(&meta);
        c.write_msg(MSG_LOGON, &[Pack::Value(logon.message())])?;
        c.expect_success("LOGON")?;
        Ok(c)
    }

    /// The bookmark the last statement's summary carried, or `None` when it
    /// carried none — or the statement failed. A measurement reads it to tell
    /// a server that seals its bookmarks from one that hands out none.
    #[must_use]
    pub fn last_bookmark(&self) -> Option<&str> {
        self.last_bookmark.as_deref()
    }

    /// The last statement's RUN SUCCESS metadata: its `fields` among them.
    /// Empty when it failed.
    #[must_use]
    pub fn last_run(&self) -> &std::collections::BTreeMap<String, Value> {
        &self.last_run
    }

    /// The last statement's final PULL SUCCESS metadata, as a driver's
    /// `ResultSummary` reads it: `bookmark`, `type`, and `plan` or `profile`
    /// under EXPLAIN or PROFILE (ledger L-2195). Empty when it failed.
    #[must_use]
    pub fn last_summary(&self) -> &std::collections::BTreeMap<String, Value> {
        &self.last_summary
    }

    /// The `server` agent string the peer announced in its HELLO SUCCESS
    /// (`Neo4j/5.26.0`, `engram/0.1.0`), or empty when it announced none.
    ///
    /// A loader that has to speak differently to different servers — a
    /// procedure one of them has and the other refuses — decides on this
    /// rather than on a flag someone has to remember to pass. The client
    /// used to throw the metadata away, which left no way to tell them apart.
    pub fn server_agent(&self) -> &str {
        &self.server_agent
    }

    /// What the peer said it is SERVING under — its cache budget and its
    /// intra-query width — or `None` when it said nothing.
    ///
    /// `None` is the ordinary answer from a real Neo4j and from any engram
    /// built before [`crate::serving`] existed, and it is not an error: it
    /// means the numbers in a result document's fairness block are a claim,
    /// which the document then has to say.
    #[must_use]
    pub fn serving_hint(&self) -> Option<crate::serving::ServingHint> {
        self.serving_hint
    }

    /// The build identity the peer announced in its HELLO SUCCESS, or `None`
    /// from a Neo4j and from an engram built without one.
    #[must_use]
    pub fn build_id(&self) -> Option<&str> {
        self.build_id.as_deref()
    }

    /// Run a query, counting result rows and discarding their contents — the
    /// throughput-harness path. The RECORD is still fully decoded off the wire,
    /// so the protocol is exercised; only the per-row `Value` is not retained.
    pub fn run(&mut self, cypher: &str) -> std::io::Result<u64> {
        let mut rows = 0u64;
        self.exec(cypher, |_| rows += 1)?;
        Ok(rows)
    }

    /// [`Client::run`], its records read `fetch` at a time, as a driver with
    /// that fetch size reads them (the official driver's is 1,000): a PULL
    /// of `fetch` records behind the RUN, and another of as many each time
    /// the server's summary says the stream `has_more`. The statement is
    /// answered once a summary does not, and its bookmark is that summary's.
    /// A server pages a stream only when asked to: a PULL that leaves records
    /// to come is the one that frees what it sent and gives back its charge
    /// (the result ledger's paging), which [`Client::run`]'s one PULL of every
    /// record never makes.
    pub fn run_fetching(&mut self, cypher: &str, fetch: std::num::NonZeroU64) -> std::io::Result<Fetched> {
        let mut rows = 0u64;
        let n = i64::try_from(fetch.get()).unwrap_or(i64::MAX);
        let pulls = self.exec_fetching(cypher, Default::default(), n, |_| rows += 1)?;
        Ok(Fetched { rows, pulls })
    }

    /// Run a query and collect each result row as a `Value` — a list of the
    /// returned columns. The correctness/test path.
    pub fn query(&mut self, cypher: &str) -> std::io::Result<Vec<Value>> {
        self.query_with(cypher, Default::default())
    }

    /// RUN with PARAMETERS. A statement whose behaviour depends on a
    /// parameter — LDBC FinBench's `truncationLimit` is the case this was
    /// added for — cannot be exercised by a client that only ever sends an
    /// empty map, and a feature unreachable from our own tooling is a feature
    /// nobody can check.
    pub fn query_with(
        &mut self,
        cypher: &str,
        params: std::collections::BTreeMap<String, Value>,
    ) -> std::io::Result<Vec<Value>> {
        let mut rows = Vec::new();
        self.exec_with(cypher, params, |mut fields| {
            if !fields.is_empty() {
                if let Ok(v) = decode_value(fields.remove(0)) {
                    rows.push(v);
                }
            }
        })?;
        Ok(rows)
    }

    /// `BEGIN` an explicit transaction, with no extras: the statements this
    /// client runs until [`Client::commit`] or [`Client::rollback`] run in
    /// it. A refused BEGIN is an error carrying the server's code
    /// ([`failure_code`]), and the session is reset to Ready.
    pub fn begin(&mut self) -> std::io::Result<()> {
        self.write_msg(MSG_BEGIN, &[Pack::Value(Value::Map(Default::default()))])?;
        self.answer("BEGIN")?;
        self.in_tx = true;
        Ok(())
    }

    /// `COMMIT` the explicit transaction [`Client::begin`] opened: `Ok` once
    /// what it wrote took effect, the bookmark the server handed back then in
    /// [`Client::last_bookmark`]. A refused COMMIT published nothing: it is
    /// an error carrying the server's code ([`failure_code`]), the session
    /// is reset to Ready, and the transaction has ended either way. A
    /// transaction that lost a race is refused with
    /// `Neo.TransientError.Transaction.Outdated`, which a driver's managed
    /// transaction runs again ([`Client::execute_write`]).
    pub fn commit(&mut self) -> std::io::Result<()> {
        self.write_msg(MSG_COMMIT, &[])?;
        let answered = self.answer("COMMIT");
        self.in_tx = false;
        let meta = answered?;
        self.last_bookmark = match meta.get("bookmark") {
            Some(Value::Str(b)) => Some(b.clone()),
            _ => None,
        };
        Ok(())
    }

    /// `ROLLBACK` the explicit transaction [`Client::begin`] opened: nothing
    /// it wrote takes effect. A refused ROLLBACK is an error carrying the
    /// server's code, and the session is reset to Ready, which ends the
    /// transaction as well.
    pub fn rollback(&mut self) -> std::io::Result<()> {
        self.write_msg(MSG_ROLLBACK, &[])?;
        let answered = self.answer("ROLLBACK");
        self.in_tx = false;
        answered.map(|_| ())
    }

    /// Run `work` in a managed transaction, as a driver's `executeWrite`
    /// runs one: [`Client::begin`], then `work` with this client and the
    /// attempt's number (the first is 1), then [`Client::commit`]. Where the
    /// BEGIN, a statement of `work` or the COMMIT is refused with a code a
    /// driver's managed transaction runs again ([`a_driver_retries`]), the
    /// transaction is rolled back where it is still open, and all of it runs
    /// again in a new transaction, up to `attempts` attempts in all. Any
    /// other error, and the last attempt's refusal, is returned with the
    /// transaction rolled back. `Ok` holds what `work` returned in the
    /// attempt that committed, and the code of each refusal before it.
    pub fn execute_write<T>(
        &mut self,
        attempts: std::num::NonZeroU32,
        mut work: impl FnMut(&mut Client, u32) -> std::io::Result<T>,
    ) -> std::io::Result<Managed<T>> {
        let mut refused = Vec::new();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self.attempt_write(attempt, &mut work) {
                Ok(value) => return Ok(Managed { value, refused }),
                Err(e) => match failure_code(&e).map(str::to_string) {
                    Some(code) if a_driver_retries(&code) && attempt < attempts.get() => refused.push(code),
                    _ => return Err(e),
                },
            }
        }
    }

    /// One attempt of [`Client::execute_write`]: its transaction committed,
    /// or rolled back where `work` failed and left it open.
    fn attempt_write<T>(
        &mut self,
        attempt: u32,
        work: &mut impl FnMut(&mut Client, u32) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        self.begin()?;
        match work(self, attempt) {
            Ok(value) => self.commit().map(|()| value),
            Err(e) => {
                if self.in_tx {
                    self.rollback()?;
                }
                Err(e)
            }
        }
    }

    /// [`Client::expect_success`] for a message that opens or ends a
    /// transaction: a FAILURE leaves the session failed, so it is reset to
    /// Ready (RESET) before the refusal is returned.
    fn answer(&mut self, what: &str) -> std::io::Result<std::collections::BTreeMap<String, Value>> {
        match self.expect_success(what) {
            Err(e) if refusal(&e).is_some() => {
                self.in_tx = false;
                self.write_msg(MSG_RESET, &[])?;
                self.expect_success("RESET")?;
                Err(e)
            }
            answered => answered,
        }
    }

    /// RUN + PULL, invoking `on_record` with each RECORD's fields, until both
    /// the RUN and the PULL summaries have arrived. A FAILURE clears the stream
    /// (RESET) so the connection stays reusable, then surfaces as an error.
    fn exec(&mut self, cypher: &str, on_record: impl FnMut(Vec<Pack>)) -> std::io::Result<()> {
        self.exec_with(cypher, Default::default(), on_record)
    }

    fn exec_with(
        &mut self,
        cypher: &str,
        params: std::collections::BTreeMap<String, Value>,
        on_record: impl FnMut(Vec<Pack>),
    ) -> std::io::Result<()> {
        self.exec_fetching(cypher, params, -1, on_record).map(|_| ())
    }

    /// RUN + PULL of `n` records (`-1`, every one), and a PULL of `n` again
    /// for each PULL summary that says `has_more`; the PULLs it took.
    fn exec_fetching(
        &mut self,
        cypher: &str,
        params: std::collections::BTreeMap<String, Value>,
        n: i64,
        mut on_record: impl FnMut(Vec<Pack>),
    ) -> std::io::Result<u64> {
        self.write_msg(
            MSG_RUN,
            &[
                Pack::Value(Value::Str(cypher.to_string())),
                Pack::Value(Value::Map(params)),
                Pack::Value(Value::Map(Default::default())),
            ],
        )?;
        self.write_msg(MSG_PULL, &[Pack::Value(intmap("n", n))])?;
        self.last_bookmark = None;
        self.last_run.clear();
        self.last_summary.clear();
        let mut pulls = 1u64;
        let mut run_answered = false;
        loop {
            let (tag, fields) = self.read_msg()?;
            match tag {
                MSG_RECORD => on_record(fields),
                MSG_SUCCESS if !run_answered => {
                    run_answered = true;
                    self.last_run = summary_of(fields);
                }
                MSG_SUCCESS => {
                    // A PULL's summary: one that says the stream has more
                    // asks for the next batch, and the last one carries the
                    // bookmark.
                    let meta = summary_of(fields);
                    if matches!(meta.get("has_more"), Some(Value::Bool(true))) {
                        self.write_msg(MSG_PULL, &[Pack::Value(intmap("n", n))])?;
                        pulls += 1;
                        continue;
                    }
                    self.last_bookmark = match meta.get("bookmark") {
                        Some(Value::Str(b)) => Some(b.clone()),
                        _ => None,
                    };
                    self.last_summary = meta;
                    return Ok(pulls);
                }
                MSG_FAILURE => {
                    let failure = fields.into_iter().next().and_then(|p| decode_value(p).ok());
                    let code = failure.as_ref().and_then(code_of);
                    let detail = failure.map(|v| format!("{v:?}")).unwrap_or_default();
                    // The RESET ends the transaction the statement ran in,
                    // as the server ends one whose statement it refused.
                    self.in_tx = false;
                    self.write_msg(MSG_RESET, &[])?;
                    self.expect_success("RESET")?;
                    return Err(std::io::Error::other(Refused {
                        code,
                        text: format!("query failed: {detail}"),
                    }));
                }
                other => return Err(err(&format!("unexpected message 0x{other:02X} mid-stream"))),
            }
        }
    }

    fn write_msg(&mut self, tag: u8, fields: &[Pack]) -> std::io::Result<()> {
        let mut payload = Vec::new();
        encode_struct(tag, fields, &mut payload).map_err(|e| err(&format!("encode: {e:?}")))?;
        let mut framed = Vec::with_capacity(payload.len() + 8);
        for chunk in payload.chunks(0xFFFF) {
            framed.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            framed.extend_from_slice(chunk);
        }
        framed.extend_from_slice(&[0, 0]); // the message terminator
        self.s.write_all(&framed)
    }

    /// Read one chunked message and decode it to `(tag, fields)`.
    fn read_msg(&mut self) -> std::io::Result<(u8, Vec<Pack>)> {
        let mut payload = Vec::new();
        loop {
            let mut len = [0u8; 2];
            self.s.read_exact(&mut len)?;
            let n = u16::from_be_bytes(len) as usize;
            if n == 0 {
                // A zero-length chunk ends a message — unless no message has
                // begun, in which case it is a NOOP: the keep-alive a server
                // sends while a long request runs (Neo4j: every
                // `server.bolt.connection_keep_alive`, one minute by
                // default). Reading it as an empty message decoded nothing
                // and failed with `Truncated { at: 0 }` the first time the
                // comparison's slowest count crossed a minute on the peer.
                if payload.is_empty() {
                    counted!("bolt.client skipped a keep-alive NOOP chunk");
                    continue;
                }
                break;
            }
            let start = payload.len();
            payload.resize(start + n, 0);
            self.s.read_exact(&mut payload[start..])?;
        }
        match Decoder::new(&payload)
            .of_a_reply()
            .decode()
            .map_err(|e| err(&format!("decode: {e:?}")))?
        {
            Pack::Struct { tag, fields } => Ok((tag, fields)),
            Pack::Value(_) | Pack::Bytes(_) => {
                Err(err("expected a message struct, got a bare value"))
            }
        }
    }

    /// Wait for a SUCCESS and return its metadata map (empty when the summary
    /// carried none or something other than a map).
    fn expect_success(
        &mut self,
        what: &str,
    ) -> std::io::Result<std::collections::BTreeMap<String, Value>> {
        let (tag, fields) = loop {
            let (tag, fields) = self.read_msg()?;
            // IGNORED answers a message that was queued behind a FAILURE —
            // for this client, the PULL pipelined after a RUN that failed.
            // Drain them; the summary we are waiting for follows.
            if tag != MSG_IGNORED {
                break (tag, fields);
            }
        };
        match tag {
            MSG_SUCCESS => Ok(fields
                .into_iter()
                .next()
                .and_then(|p| decode_value(p).ok())
                .and_then(|v| match v {
                    Value::Map(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default()),
            // Carry the server's OWN words. This used to report only
            // "<what> was refused", which turns every protocol disagreement
            // into a guessing game — the failure that motivated this said
            // exactly which HELLO field was missing, and the client threw it
            // away before anyone could read it.
            MSG_FAILURE => {
                let failure = fields.first().and_then(|p| p.clone().into_value().ok());
                let code = failure.as_ref().and_then(code_of);
                let detail = failure
                    .and_then(|v| match v {
                        Value::Map(m) => {
                            let get = |k: &str| match m.get(k) {
                                Some(Value::Str(s)) => Some(s.clone()),
                                _ => None,
                            };
                            match (get("code"), get("message")) {
                                (Some(c), Some(msg)) => Some(format!("{c}: {msg}")),
                                (None, Some(msg)) => Some(msg),
                                (Some(c), None) => Some(c),
                                _ => None,
                            }
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| "no detail supplied".to_string());
                Err(std::io::Error::other(Refused {
                    code,
                    text: format!("{what} was refused — {detail}"),
                }))
            }
            other => Err(err(&format!("{what}: unexpected message 0x{other:02X}"))),
        }
    }
}

/// A summary's metadata (`has_more`, `bookmark`), empty when it carried none
/// or something other than a map.
fn summary_of(fields: Vec<Pack>) -> std::collections::BTreeMap<String, Value> {
    match fields.into_iter().next().map(decode_value) {
        Some(Ok(Value::Map(m))) => m,
        _ => Default::default(),
    }
}

fn strmap(kv: &[(&str, &str)]) -> Value {
    Value::Map(
        kv.iter()
            .map(|(k, v)| (k.to_string(), Value::Str(v.to_string())))
            .collect(),
    )
}
fn intmap(k: &str, v: i64) -> Value {
    let mut m = std::collections::BTreeMap::new();
    m.insert(k.to_string(), Value::Int(v));
    Value::Map(m)
}
fn err(m: &str) -> std::io::Error {
    std::io::Error::other(m.to_string())
}
