#![allow(clippy::disallowed_methods)]
//! Tenant non-interference (the remediation plan's gate G3): everything one
//! tenant can observe is independent of what every other tenant does.
//!
//! A DIFFERENTIAL, NOT A SCAN. Realm 7 runs one fixed transcript over Bolt
//! twice, each time against a fresh server with authentication, local
//! accounts and sealing at rest: once with realm 8 idle, and once with realm
//! 8 connecting, committing, projecting and failing logins between every one
//! of realm 7's steps, and holding a statement that does not end across them.
//! Every message realm 7 receives is recorded, and the two
//! recordings must be byte-identical once the fields on [`EXEMPT`] — and only
//! those — are normalised. A hygiene scan cannot follow a store timestamp
//! through a procedure's YIELD, or a global sequence into a handle; comparing
//! what the tenant was actually sent can, and it catches the next leak of the
//! same class without anyone having to think of it first.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_authz::LimitConfig;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

/// The fields of a SUCCESS summary that may differ between the two runs, and
/// why. Nothing else is normalised but one thing — a POSITION inside a
/// record, see [`positions_marked`] — : a record value, a failure message, a
/// HELLO key not listed here is compared byte for byte.
const EXEMPT: &[(&str, &str)] = &[
    (
        "t_first",
        "wall-clock: how long the statement took before its first record, which the \
         neighbour's load may move without revealing anything the tenant could not time itself",
    ),
    ("t_last", "wall-clock, as t_first: the time to the last record"),
    (
        "bookmark",
        "sealed AEAD under a key each server draws afresh, so its bytes differ between runs \
         by construction. Exempt ONLY in its bytes: each bookmark is replaced by the order of \
         its first appearance in its run, so the two runs must agree on which of realm 7's \
         bookmarks are EQUAL. The seal is deterministic in (realm, point), so equal bookmarks \
         name one point, and the point is realm 7's own graph's last commit: a point that \
         another realm's commits moved — the store's clock — changes which are equal, and \
         fails here",
    ),
    (
        "connection_id",
        "random per connection (M38), so it differs between runs by construction. Exempt ONLY \
         in its random shape, `bolt-` and 32 hex digits: a counter in any other shape is \
         compared, and fails. A counter printed IN that shape is \
         `hello_reveals_no_server_wide_connection_count`'s to catch: it holds that one \
         peer's consecutive ids, with other connections between them, land far apart",
    ),
];

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-g3-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Two tenants, realm 7 (the default coordinate) and realm 8, each with an
/// administrator and a user who can do nothing until that administrator
/// grants it; and realm 8 with as many users more as its long statements on
/// `workers` workers take ([`holders`]). The server serves TLS, as a deployment
/// does, and the administrators grant over it with `admin_step_up` off.
fn config(d: &Dirs, workers: usize) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    let holders = holders(workers);
    let holders = holders.iter().map(|who| (who.as_str(), "[8]", "[]"));
    for (who, realms, roles) in [
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
    ]
    .into_iter()
    .chain(holders)
    {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    assert_eq!(sec.limits.limits, LimitConfig::default(), "the long statements are counted by the limits served by default");
    sec
}

/// The long statements realm 8 holds the workers of a server of `workers` with:
/// one a worker, up to as many as a realm may have running at once
/// (`realm_concurrent_statements`). Past that the server refuses them, and no
/// realm holds more workers than it admits statements.
fn long_statements(workers: usize) -> usize {
    match LimitConfig::default().realm_concurrent_statements as usize {
        0 => workers,
        most => workers.min(most),
    }
}

/// Realm 8's users its long statements are spread over, `bob` first, who does
/// all else realm 8 does: as many as it takes for none to run more at once than
/// one principal may (`concurrent_statements`), which is fewer than a large host
/// has workers.
fn holders(workers: usize) -> Vec<String> {
    let users = match LimitConfig::default().concurrent_statements as usize {
        0 => 1,
        most => long_statements(workers).div_ceil(most).max(1),
    };
    (1..=users).map(|n| if n == 1 { "bob".to_string() } else { format!("bob{n}") }).collect()
}

/// The engine workers every server here runs, on every host. While two
/// tenants are served one realm's sessions run on all but one of them, so
/// realm 8's long statement and the rest of its interference each have a
/// worker, and realm 7 keeps the third. One per core, the default, gives a
/// two-core runner two: realm 8's work would queue behind its own long
/// statement, and the busy run would wait on it rather than compare.
const WORKERS: usize = 3;

/// The workers a server runs by default, one per core
/// ([`engram_server::default_workers`]): the differentials run again at it,
/// so non-interference is held at the count production runs as well as at
/// [`WORKERS`] (ledger L-796). Never below [`WORKERS`], for the reason given
/// there: on a host of one or two cores the default is a count the
/// neighbour cannot interfere at, only wait at, and the runs at
/// [`WORKERS`] are the ones that hold.
fn production_workers() -> usize {
    engram_server::default_workers().max(WORKERS)
}

/// How long a connection may send the server nothing before the server
/// closes it. Realm 8's long statements send nothing after their RUN and
/// PULL, and the server closes an idle connection — stopping what it runs —
/// whether or not its statement is still running. So it is far longer than
/// any run here takes: the long statements last until the harness closes
/// them, however slow the host.
const READ_TIMEOUT: Duration = Duration::from_secs(300);

/// How long a reply may take before the test says none was sent: well inside
/// the server's read timeout, so that a reply that never comes is noticed
/// here, in these words, before the server gives up on the idle connection and
/// closes it.
const PATIENCE: Duration = Duration::from_secs(10);

const _: () = assert!(
    2 * PATIENCE.as_secs() <= READ_TIMEOUT.as_secs(),
    "a reply that never comes must be noticed before the server closes the idle connection"
);

/// A fresh server, sealing at rest, on its own port, running `workers`
/// engine workers.
fn serve(sec: SecurityConfig, workers: usize) -> SocketAddr {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let store = Store::with_at_rest(at_rest);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers,
        // At the fixed count the pool is these and no more: a standby worker
        // called for realm 7's session answers it whatever realm 8's share is.
        // At the default count the server runs as it is served, with them.
        standby_workers: (workers == WORKERS).then_some(0),
        security: Some(Arc::new(sec)),
        read_timeout: Some(READ_TIMEOUT),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const RESET: u8 = 0x0F;
const GOODBYE: u8 = 0x02;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

/// The tag the version reply is recorded under: it is not a message, but the
/// tenant receives it.
const VERSION: u8 = 0x00;

fn frame(tag: u8, fields: &[Pack]) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// One Bolt connection over a real socket, TLS as a deployment's is.
struct Conn {
    sock: Stream,
}

impl Conn {
    /// Connect and negotiate. The negotiated version is returned as received.
    fn open(addr: SocketAddr) -> (Conn, Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut sock = loop {
            match engram_test_tls::stream(addr) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => panic!("connect: {e}"),
            }
        };
        sock.set_read_timeout(Some(PATIENCE)).expect("timeout");
        sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
        let mut v = [0u8; 4];
        read_or_say(&mut sock, &mut v, "the version");
        (Conn { sock }, v.to_vec())
    }

    fn send(&mut self, tag: u8, fields: &[Pack]) {
        self.sock.write_all(&frame(tag, fields)).expect("send");
    }

    /// The next message's whole payload (signature byte included).
    fn recv(&mut self) -> Vec<u8> {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            read_or_say(&mut self.sock, &mut h, "a chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                return payload;
            }
            let mut chunk = vec![0u8; size];
            read_or_say(&mut self.sock, &mut chunk, "a chunk");
            payload.extend_from_slice(&chunk);
        }
    }

    /// What this connection has been sent so far, looked at without waiting
    /// for more than a moment. Replies are taken and described, and a close
    /// by the server is told apart from an answer even when replies came
    /// first: a server that closes an idle connection stops its statement,
    /// answers the RUN and PULL it was given with a FAILURE and an IGNORED,
    /// and then closes, while a statement refused or ended leaves its session
    /// open for a RESET.
    fn heard(&mut self) -> Heard {
        let mut replies = Vec::new();
        let mut wait = Duration::from_millis(50);
        loop {
            match self.waiting(wait) {
                Ok(false) if replies.is_empty() => return Heard::Nothing,
                Ok(true) if replies.len() < 4 => replies.push(describe(&self.recv())),
                Ok(_) => return Heard::Answered(replies.join("; ")),
                Err(how) if replies.is_empty() => return Heard::Closed(how),
                Err(how) => return Heard::Closed(format!("{how}, after {}", replies.join("; "))),
            }
            // A close follows the last reply at once; an open session sends
            // nothing more.
            wait = Duration::from_millis(500);
        }
    }

    /// Whether bytes are waiting to be read within `wait` (`Ok(false)`: none
    /// yet), or how the server's close of the connection was seen: an end of
    /// stream or a reset.
    fn waiting(&mut self, wait: Duration) -> Result<bool, String> {
        let answered = self.sock.answered_within(wait);
        self.sock.set_read_timeout(Some(PATIENCE)).expect("timeout");
        match answered {
            Ok(answered) => Ok(answered),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err("its end of stream".into()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// What a connection waiting on a statement has been sent ([`Conn::heard`]).
enum Heard {
    /// Nothing, and it is still open: its statement is still running, or
    /// still waiting for a worker.
    Nothing,
    /// A reply, described, on a connection still open.
    Answered(String),
    /// The server closed it: how the close was seen, and the reply it sent
    /// first if it sent one.
    Closed(String),
}

/// Fill `buf` from `sock`, or fail saying what never came: a reply the
/// server did not send within [`PATIENCE`] is reported in the same words on
/// every platform, which names a timeout differently.
fn read_or_say(sock: &mut Stream, buf: &mut [u8], what: &str) {
    if let Err(e) = sock.read_exact(buf) {
        match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                panic!("{what}: nothing was sent within {PATIENCE:?}")
            }
            _ => panic!("{what}: {e}"),
        }
    }
}

fn tag_of(payload: &[u8]) -> u8 {
    match Decoder::new(payload).decode() {
        Ok(Pack::Struct { tag, .. }) => tag,
        other => panic!("an undecodable message: {other:?}"),
    }
}

fn summary_of(payload: &[u8]) -> std::collections::BTreeMap<String, Value> {
    match Decoder::new(payload).decode() {
        Ok(Pack::Struct { fields, .. }) => match fields.into_iter().next().map(Pack::into_value) {
            Some(Ok(Value::Map(m))) => m,
            _ => std::collections::BTreeMap::new(),
        },
        _ => std::collections::BTreeMap::new(),
    }
}

// ─── The tenant under observation ───────────────────────────────────────────

/// One message the observed tenant received, and the step that drew it.
#[derive(Clone)]
struct Received {
    step: String,
    payload: Vec<u8>,
}

/// Realm 7's side: its connections, and everything it has been sent.
struct Observed {
    addr: SocketAddr,
    conns: Vec<Conn>,
    log: Vec<Received>,
    step: String,
    last_bookmark: Option<Value>,
}

impl Observed {
    /// Record a message this tenant was sent.
    fn keep(&mut self, payload: Vec<u8>) {
        if tag_of_or_version(&payload) == SUCCESS {
            if let Some(bm) = summary_of(&payload).get("bookmark") {
                self.last_bookmark = Some(bm.clone());
            }
        }
        self.log.push(Received {
            step: self.step.clone(),
            payload,
        });
    }

    fn conn(&mut self, c: usize) -> &mut Conn {
        &mut self.conns[c]
    }

    /// Open a connection, HELLO on it, and LOGON as `who`: connection index.
    fn connect(&mut self, who: &str) -> usize {
        let (conn, version) = Conn::open(self.addr);
        let mut v = vec![VERSION];
        v.extend(version);
        self.keep(v);
        self.conns.push(conn);
        let c = self.conns.len() - 1;
        self.conn(c).send(HELLO, &[map(&[("user_agent", s("g3/1.0"))])]);
        let hello = self.conn(c).recv();
        assert_eq!(tag_of(&hello), SUCCESS, "HELLO");
        self.keep(hello);
        self.conn(c).send(
            LOGON,
            &[map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
        );
        let logon = self.conn(c).recv();
        assert_eq!(tag_of(&logon), SUCCESS, "{who} logs on");
        self.keep(logon);
        c
    }

    /// RUN and PULL everything, recording each reply; a failure is followed
    /// by the IGNORED its PULL draws and a RESET, recorded too.
    fn run(&mut self, c: usize, q: &str) {
        self.conn(c).send(RUN, &[Pack::Value(s(q)), map(&[]), map(&[])]);
        self.conn(c).send(PULL, &[map(&[("n", Value::Int(-1))])]);
        let first = self.conn(c).recv();
        let failed = tag_of(&first) == FAILURE;
        self.keep(first);
        if failed {
            let ignored = self.conn(c).recv();
            assert_eq!(tag_of(&ignored), IGNORED, "PULL after a failure: {q}");
            self.keep(ignored);
            self.conn(c).send(RESET, &[]);
            let reset = self.conn(c).recv();
            assert_eq!(tag_of(&reset), SUCCESS, "RESET");
            self.keep(reset);
            return;
        }
        loop {
            let m = self.conn(c).recv();
            let tag = tag_of(&m);
            self.keep(m);
            match tag {
                RECORD => {}
                SUCCESS => return,
                other => panic!("unexpected 0x{other:02X} while pulling {q}"),
            }
        }
    }

    /// A point-in-time transaction (A6): opened with `engram.asOf` on the
    /// last bookmark this tenant was given, in its transaction metadata.
    fn transaction_as_of(&mut self, c: usize, statements: &[&str]) {
        let bm = self.last_bookmark.clone().expect("a bookmark to read at");
        self.conn(c).send(BEGIN, &[map(&[("tx_metadata", Value::Map([("engram.asOf".to_string(), bm)].into_iter().collect()))])]);
        let begun = self.conn(c).recv();
        assert_eq!(tag_of(&begun), SUCCESS, "BEGIN asOf");
        self.keep(begun);
        for q in statements {
            self.run(c, q);
        }
        self.conn(c).send(COMMIT, &[]);
        let committed = self.conn(c).recv();
        assert_eq!(tag_of(&committed), SUCCESS, "COMMIT");
        self.keep(committed);
    }

    /// Run `q`, recording each reply, and return its first record's first
    /// value — a position the next step reads from.
    fn first_value(&mut self, c: usize, q: &str) -> Value {
        let from = self.log.len();
        self.run(c, q);
        let record = self.log[from..]
            .iter()
            .find(|r| tag_of_or_version(&r.payload) == RECORD)
            .unwrap_or_else(|| panic!("no record from {q}"));
        match Decoder::new(&record.payload).decode() {
            Ok(Pack::Struct { fields, .. }) => match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::List(row))) => row[0].clone(),
                other => panic!("{q}: {other:?}"),
            },
            other => panic!("{q}: {other:?}"),
        }
    }

    /// An explicit transaction, opened on the last bookmark this tenant was
    /// given when `chained`.
    fn transaction(&mut self, c: usize, chained: bool, statements: &[&str]) {
        let extra = match (chained, self.last_bookmark.clone()) {
            (true, Some(bm)) => map(&[("bookmarks", Value::List(vec![bm].into()))]),
            _ => map(&[]),
        };
        self.conn(c).send(BEGIN, &[extra]);
        let begun = self.conn(c).recv();
        assert_eq!(tag_of(&begun), SUCCESS, "BEGIN");
        self.keep(begun);
        for q in statements {
            self.run(c, q);
        }
        self.conn(c).send(COMMIT, &[]);
        let committed = self.conn(c).recv();
        assert_eq!(tag_of(&committed), SUCCESS, "COMMIT");
        self.keep(committed);
    }
}

fn tag_of_or_version(payload: &[u8]) -> u8 {
    if payload.first() == Some(&VERSION) && payload.len() == 5 {
        VERSION
    } else {
        tag_of(payload)
    }
}

// ─── The neighbour ──────────────────────────────────────────────────────────

/// How many logins the neighbour fails at each of its turns to: more than the
/// throttle frees (three).
const FAILED_LOGINS_PER_BURST: u32 = 5;

/// A statement that does not end while the test runs, and holds no memory to
/// speak of: a product of three lists of 3,000, none of whose 2.7 × 10¹⁰ rows
/// passes its filter, so it answers nothing and holds its worker until the
/// harness closes its connection, which stops it: the server's idle close
/// ([`READ_TIMEOUT`]) and its statement timeout both come far later.
const LONG: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// What realm 8 does while realm 7 runs its transcript.
#[derive(Clone, Copy)]
enum Busy {
    /// Nothing: the run the busy ones are compared with.
    Idle,
    /// A different kind of interference between each of realm 7's steps
    /// ([`Neighbour::between`]).
    Taking,
    /// Long statements on every worker its share allows, and one more
    /// waiting for one, from before realm 7's first step until after its last
    /// ([`Neighbour::hold_the_workers`]).
    Holding,
}

/// Realm 8, doing something different between each of realm 7's steps. It
/// asserts nothing about what it is sent beyond the outcome it asked for.
struct Neighbour {
    addr: SocketAddr,
    /// The server's engine workers.
    workers: usize,
    main: Option<Conn>,
    failed_logins: u32,
    /// Its long statements' connections, each still waiting for its reply.
    long: Vec<Conn>,
    /// Which kinds of interference ran, so a neighbour that did nothing
    /// cannot pass for one that interfered.
    kinds: std::collections::BTreeSet<&'static str>,
}

impl Neighbour {
    /// Start [`LONG`] on a connection of its own, and leave it running: each of
    /// realm 8's [`holders`] in turn.
    fn start_long_statement(&mut self) {
        self.kinds.insert("long statement");
        let holders = holders(self.workers);
        let mut c = self.session_of(&holders[self.long.len() % holders.len()]);
        c.send(RUN, &[Pack::Value(s(LONG)), map(&[]), map(&[])]);
        c.send(PULL, &[map(&[("n", Value::Int(-1))])]);
        self.long.push(c);
    }

    /// A long statement for each of the server's workers, as far as the realm may
    /// ([`long_statements`]): all but one are
    /// realm 8's to run on while realm 7 is served, so the last waits — and a
    /// share that let one realm take every worker would leave realm 7 none.
    fn hold_the_workers(&mut self) {
        for _ in 0..long_statements(self.workers) {
            self.start_long_statement();
        }
        // Long enough for those that may run to be inside a worker.
        std::thread::sleep(Duration::from_millis(300));
    }

    /// The positive control: every long statement is still unanswered, so it
    /// was running — or waiting for a worker — through every step realm 7
    /// took after it started. One refused, ended early or closed by the
    /// server would have let any comparison pass; each is named for what it
    /// was.
    fn long_statements_still_run(&mut self) {
        for (k, c) in self.long.iter_mut().enumerate() {
            match c.heard() {
                Heard::Nothing => {}
                Heard::Answered(reply) => panic!(
                    "realm 8's long statement {k} was answered: it did not run across realm 7's steps \
                     ({reply})"
                ),
                Heard::Closed(how) => panic!(
                    "realm 8's long statement {k} was closed by the server before realm 7 finished \
                     ({how}): its idle read timeout ({READ_TIMEOUT:?}) ran out before the run ended, \
                     or the server stopped the statement"
                ),
            }
        }
    }

    /// Stop the long statements: closing a connection stops what it runs.
    fn stop_long_statements(&mut self) {
        self.long_statements_still_run();
        self.long.clear();
    }

    fn session(&self) -> Conn {
        self.session_of("bob")
    }

    fn session_of(&self, who: &str) -> Conn {
        let (mut c, _) = Conn::open(self.addr);
        c.send(HELLO, &[map(&[])]);
        assert_eq!(tag_of(&c.recv()), SUCCESS, "the neighbour's HELLO");
        c.send(
            LOGON,
            &[map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
        );
        assert_eq!(tag_of(&c.recv()), SUCCESS, "{who} logs on");
        c
    }

    fn ok(c: &mut Conn, q: &str) {
        c.send(RUN, &[Pack::Value(s(q)), map(&[]), map(&[])]);
        c.send(PULL, &[map(&[("n", Value::Int(-1))])]);
        let first = c.recv();
        assert_eq!(tag_of(&first), SUCCESS, "the neighbour's {q}: {:?}", summary_of(&first));
        loop {
            match tag_of(&c.recv()) {
                RECORD => {}
                SUCCESS => return,
                other => panic!("the neighbour's {q}: 0x{other:02X}"),
            }
        }
    }

    /// The neighbour's activity before realm 7's step `i`.
    fn between(&mut self, i: usize) {
        if self.main.is_none() {
            let mut c = self.session();
            Self::ok(&mut c, "UNWIND range(0, 11) AS i CREATE (:Q {v: i})");
            Self::ok(
                &mut c,
                "MATCH (a:Q), (b:Q) WHERE b.v = (a.v + 1) % 12 OR b.v = (a.v * 5) % 12 \
                 CREATE (a)-[:L {w: 1.0 + a.v}]->(b)",
            );
            self.main = Some(c);
        }
        let main = self.main.as_mut().expect("opened above");
        match i % 7 {
            // Several connections, each committing and closing.
            0 => {
                self.kinds.insert("connections");
                let mut extra: Vec<Conn> = (0..3).map(|_| self.session()).collect();
                for (k, c) in extra.iter_mut().enumerate() {
                    Self::ok(c, &format!("CREATE (:Q {{v: {}}})", 100 + i * 3 + k));
                }
                for mut c in extra {
                    c.send(GOODBYE, &[]);
                }
            }
            // An explicit transaction, committed.
            1 => {
                self.kinds.insert("transaction");
                main.send(BEGIN, &[map(&[])]);
                assert_eq!(tag_of(&main.recv()), SUCCESS, "the neighbour's BEGIN");
                Self::ok(main, "CREATE (:Q {v: -1})-[:L {w: 2.0}]->(:Q {v: -2})");
                main.send(COMMIT, &[]);
                assert_eq!(tag_of(&main.recv()), SUCCESS, "the neighbour's COMMIT");
            }
            // A projection built from rows, and read in its statement.
            2 => {
                self.kinds.insert("projection");
                Self::ok(
                    main,
                    "MATCH (a:Q)-[l:L]->(b:Q) \
                     WITH collect({source: id(a), target: id(b), weight: l.w}) AS edges \
                     CALL engram.algo.project({name: 'g', nodeLabels: ['Q'], edges: edges}) \
                     YIELD projection \
                     MATCH (s:Q {v: 0}), (t:Q {v: 3}) \
                     CALL engram.algo.kshortestpaths.stream({projection: projection, \
                       sourceNode: id(s), targetNode: id(t), k: 2}) \
                     YIELD totalCost RETURN projection, totalCost",
                );
            }
            // Failed logins, a burst of them past the three the throttle
            // frees, from the one address every connection here comes from —
            // realm 7's included. The throttle once backed off per source
            // for every account, so the fourth failure of a burst held back
            // every LOGON from the address: realm 7's next was refused as
            // rate limited, a neighbour's activity it could plainly see. A
            // failure is charged to its source and the account it claimed
            // together now. They claim tess, realm 8's administrator, who
            // logs on only before the transcript, so her own backoff holds
            // back no session either run needs.
            3 => {
                self.kinds.insert("failed login");
                for _ in 0..FAILED_LOGINS_PER_BURST {
                    self.failed_logins += 1;
                    let (mut c, _) = Conn::open(self.addr);
                    c.send(HELLO, &[map(&[])]);
                    assert_eq!(tag_of(&c.recv()), SUCCESS);
                    c.send(
                        LOGON,
                        &[map(&[
                            ("scheme", s("basic")),
                            ("principal", s("tess")),
                            ("credentials", s("not the password")),
                        ])],
                    );
                    assert_eq!(tag_of(&c.recv()), FAILURE, "a wrong password is refused");
                }
            }
            // Writes, and an algorithm over them.
            4 => {
                self.kinds.insert("writes");
                Self::ok(main, "UNWIND range(1, 20) AS i CREATE (:Q {v: 1000 + i})");
                Self::ok(
                    main,
                    "CALL engram.algo.pagerank.stats({nodeLabels: ['Q'], relationshipTypes: ['L']}) \
                     YIELD asOf RETURN asOf",
                );
            }
            5 => {
                self.kinds.insert("updates");
                Self::ok(main, "MATCH (q:Q) SET q.touched = coalesce(q.touched, 0) + 1");
            }
            // A statement that does not end, started at its first turn and
            // left running through every step realm 7 takes after it: the
            // one kind of interference that is still going on while realm 7
            // runs, not only between its steps. Each later turn checks it is
            // still running.
            _ => {
                if self.long.is_empty() {
                    self.start_long_statement();
                } else {
                    self.long_statements_still_run();
                }
            }
        }
    }
}

// ─── The transcript ─────────────────────────────────────────────────────────

/// Every algorithm, and the column its stream yields.
const ALGORITHMS: &[(&str, &str)] = &[
    ("pagerank", "score"),
    ("wcc", "componentId"),
    ("degree", "degree"),
    ("bfs", "depth"),
    ("sssp", "distance"),
    ("trianglecount", "triangleCount"),
    ("localclusteringcoefficient", "coefficient"),
    ("labelpropagation", "communityId"),
    ("louvain", "communityId"),
    ("betweenness", "score"),
    ("scc", "componentId"),
    ("closeness", "score"),
    ("articlerank", "score"),
    ("eigenvector", "score"),
];

/// Realm 7's fixed transcript. `between(i)` runs before step `i`.
fn transcript(addr: SocketAddr, between: &mut dyn FnMut(usize)) -> Vec<Received> {
    let mut a = Observed {
        addr,
        conns: Vec::new(),
        log: Vec::new(),
        step: String::new(),
        last_bookmark: None,
    };
    let mut i = 0usize;
    let mut step = |a: &mut Observed, label: &str, f: &mut dyn FnMut(&mut Observed)| {
        between(i);
        a.step = format!("step {i}: {label}");
        i += 1;
        f(a);
    };

    step(&mut a, "alice connects", &mut |a| {
        a.connect("alice");
    });
    step(&mut a, "writes", &mut |a| {
        a.run(0, "UNWIND range(0, 5) AS i CREATE (:P {name: 'p' + toString(i), v: i})");
        a.run(
            0,
            "MATCH (a:P), (b:P) WHERE b.v = (a.v + 1) % 6 CREATE (a)-[:K {w: 1.0 + a.v}]->(b)",
        );
        a.run(0, "MATCH (a:P {v: 0}), (b:P {v: 3}) CREATE (a)-[:K {w: 0.5}]->(b)");
    });
    step(&mut a, "reads", &mut |a| {
        a.run(0, "MATCH (p:P) RETURN id(p) AS id, p.name AS name ORDER BY name");
        a.run(0, "MATCH (p:P)-[k:K]->(q:P) RETURN p, k, q ORDER BY p.v, q.v");
    });
    step(&mut a, "an explicit transaction", &mut |a| {
        a.transaction(0, false, &["CREATE (:P {name: 'p6', v: 6})"]);
    });
    step(&mut a, "a transaction chained on its bookmark", &mut |a| {
        a.transaction(0, true, &["MATCH (p:P) RETURN count(p) AS n"]);
    });
    for (alg, column) in ALGORITHMS {
        let source = if matches!(*alg, "bfs" | "sssp") { ", sourceNode: id(s)" } else { "" };
        let config = format!("{{nodeLabels: ['P'], relationshipTypes: ['K']{source}}}");
        step(&mut a, &format!("{alg}.stream"), &mut |a| {
            a.run(
                0,
                &format!(
                    "MATCH (s:P {{v: 0}}) CALL engram.algo.{alg}.stream({config}) \
                     YIELD nodeId, {column}, asOf RETURN nodeId, {column}, asOf ORDER BY nodeId"
                ),
            );
        });
        step(&mut a, &format!("{alg}.stats"), &mut |a| {
            a.run(
                0,
                &format!(
                    "MATCH (s:P {{v: 0}}) CALL engram.algo.{alg}.stats({config}) \
                     YIELD nodeCount, relationshipCount, iterations, converged, asOf, \
                     distribution, outsideProjection \
                     RETURN nodeCount, relationshipCount, iterations, converged, asOf, \
                     distribution, outsideProjection"
                ),
            );
        });
    }
    step(&mut a, "kshortestpaths.stream", &mut |a| {
        a.run(
            0,
            "MATCH (s:P {v: 0}), (t:P {v: 4}) \
             CALL engram.algo.kshortestpaths.stream({nodeLabels: ['P'], relationshipTypes: ['K'], \
               relationshipWeightProperty: 'w', sourceNode: id(s), targetNode: id(t), k: 2}) \
             YIELD index, totalCost, nodeIds, asOf RETURN index, totalCost, nodeIds, asOf",
        );
    });
    step(&mut a, "a mutated result, listed and read back", &mut |a| {
        a.run(
            0,
            "CALL engram.algo.wcc.mutate({nodeLabels: ['P'], relationshipTypes: ['K'], \
               mutateKey: 'c'}) YIELD mutateKey, nodeCount, asOf RETURN mutateKey, nodeCount, asOf",
        );
        a.run(
            0,
            "CALL engram.algo.result.list() YIELD mutateKey, algorithm, asOf, nodeCount, stale \
             RETURN mutateKey, algorithm, asOf, nodeCount, stale",
        );
        a.run(
            0,
            "CALL engram.algo.result.stream({mutateKey: 'c'}) YIELD nodeId, value, asOf \
             RETURN nodeId, value, asOf ORDER BY nodeId",
        );
    });
    for n in 0..2 {
        step(&mut a, &format!("a projection built from rows ({n})"), &mut |a| {
            a.run(
                0,
                "MATCH (a:P)-[k:K]->(b:P) \
                 WITH collect({source: id(a), target: id(b), weight: k.w}) AS edges \
                 CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: edges}) \
                 YIELD projection, nodeCount, relationshipCount, asOf \
                 MATCH (s:P {v: 0}), (t:P {v: 4}) \
                 CALL engram.algo.kshortestpaths.stream({projection: projection, \
                   sourceNode: id(s), targetNode: id(t), k: 2}) \
                 YIELD index, totalCost, nodeIds \
                 RETURN projection, nodeCount, relationshipCount, asOf, index, totalCost, nodeIds \
                 ORDER BY index",
            );
        });
    }
    step(&mut a, "refused statements", &mut |a| {
        a.run(0, "GRANT READ ON REALM 7 TO staff");
        a.run(0, "MATCH (n RETURN n");
        a.run(
            0,
            "CALL engram.algo.kshortestpaths.stream({projection: 'g#1', sourceNode: 0, \
               targetNode: 1}) YIELD totalCost RETURN totalCost",
        );
    });
    step(&mut a, "SHOW statements", &mut |a| {
        a.run(0, "SHOW INDEXES");
        a.run(0, "SHOW CONSTRAINTS");
    });
    step(&mut a, "the tenant administrator connects", &mut |a| {
        a.connect("tad");
    });
    step(&mut a, "the administrator's SHOW statements", &mut |a| {
        a.run(1, "SHOW ROLES");
        a.run(1, "SHOW PRIVILEGES");
    });
    step(&mut a, "alice connects again", &mut |a| {
        a.connect("alice");
    });
    step(&mut a, "a write and an algorithm on the new connection", &mut |a| {
        a.run(2, "MATCH (p:P {v: 6}) SET p.seen = true");
        a.run(
            2,
            "CALL engram.algo.degree.stats({nodeLabels: ['P'], relationshipTypes: ['K']}) \
             YIELD nodeCount, asOf RETURN nodeCount, asOf",
        );
        a.run(
            2,
            "CALL engram.algo.result.list() YIELD mutateKey, asOf, stale \
             RETURN mutateKey, asOf, stale",
        );
    });
    // The positions A5 and A6 hand out (the security review's rebase gate):
    // each must name realm 7's own point, however busy realm 8 is between.
    step(&mut a, "a point-in-time transaction at its bookmark", &mut |a| {
        a.transaction_as_of(0, &["MATCH (p:P) RETURN count(p) AS n", "MATCH (p:P {v: 6}) RETURN p.name AS name"]);
    });
    step(&mut a, "a statement run at its bookmark", &mut |a| {
        let Some(Value::Str(bm)) = a.last_bookmark.clone() else { panic!("a bookmark") };
        a.run(
            0,
            &format!(
                "CALL engram.snapshot.run('{bm}', 'MATCH (p:P) RETURN count(p) AS n') YIELD value RETURN value.n AS n"
            ),
        );
    });
    step(&mut a, "the change feed from its current position", &mut |a| {
        let Value::Str(cur) = a.first_value(0, "CALL db.cdc.current() YIELD id RETURN id") else {
            panic!("a position")
        };
        a.run(0, "CREATE (:P {name: 'p7', v: 7})");
        a.run(0, "MATCH (p:P {v: 7}) SET p.seen = true");
        a.run(
            0,
            &format!(
                "CALL db.cdc.query('{cur}', [], {{includeValues: true}}) YIELD id, txId, seq, metadata, event \
                 RETURN id, txId, seq, metadata, event.operation AS op, event.labels AS labels, \
                 event.state.after.properties AS after"
            ),
        );
        a.run(0, "CALL db.cdc.current() YIELD id RETURN id");
    });
    // Asked again with realm 8's commits between and none of realm 7's, the
    // position is the one the last step ended on — the same marker in both
    // runs. A position of the store's clock is moved by the neighbour: a new
    // marker in the busy run only.
    step(&mut a, "the change feed's current position, unmoved by the neighbour", &mut |a| {
        a.run(0, "CALL db.cdc.current() YIELD id RETURN id");
    });
    step(&mut a, "the change feed from its earliest position", &mut |a| {
        let Value::Str(early) = a.first_value(0, "CALL db.cdc.earliest() YIELD id RETURN id") else {
            panic!("a position")
        };
        a.run(
            0,
            &format!("CALL db.cdc.query('{early}', [], {{limit: 5}}) YIELD id, txId, seq RETURN id, txId, seq"),
        );
    });
    for c in 0..a.conns.len() {
        a.conn(c).send(GOODBYE, &[]);
    }
    a.log
}

/// The grants both runs start from, made the same way each time, on a server of
/// `workers` engine workers.
fn setup(addr: SocketAddr, workers: usize) {
    for (admin, users, realm) in [("tad", vec!["alice".to_string()], 7), ("tess", holders(workers), 8)] {
        let (mut c, _) = Conn::open(addr);
        c.send(HELLO, &[map(&[])]);
        assert_eq!(tag_of(&c.recv()), SUCCESS);
        c.send(
            LOGON,
            &[map(&[("scheme", s("basic")), ("principal", s(admin)), ("credentials", s("pw"))])],
        );
        assert_eq!(tag_of(&c.recv()), SUCCESS, "{admin} logs on");
        let role = if realm == 7 { "staff" } else { "staff8" };
        for q in [
            format!("CREATE ROLE {role} FOR REALM {realm}"),
            format!("GRANT READ ON REALM {realm} TO {role}"),
            format!("GRANT WRITE ON REALM {realm} TO {role}"),
        ] {
            Neighbour::ok(&mut c, &q);
        }
        for user in users {
            Neighbour::ok(&mut c, &format!("GRANT ROLE {role} TO USER '{user}'"));
        }
        c.send(GOODBYE, &[]);
    }
}

// ─── The comparison ─────────────────────────────────────────────────────────

/// Whether `v` is the random connection id M38 requires: `bolt-` and 32
/// lowercase hex digits (128 bits).
fn is_random_connection_id(v: &Value) -> bool {
    match v {
        Value::Str(s) => s.strip_prefix("bolt-").is_some_and(|h| {
            h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        _ => false,
    }
}

/// A position realm 7 was handed inside a record (A5, A6, at the rebase): a
/// pin's or a transaction's bookmark (`eg3:`), a change feed's cursor
/// (`eg3c:`). Each is sealed under the key the server draws afresh, like a
/// bookmark, so each is replaced by the order of its first appearance in the
/// run — the same numbering as the bookmarks, so a transaction's `txId` and
/// the bookmark its COMMIT returned stay one — and the two runs must agree on
/// which positions are EQUAL. A position that another realm's commits moved
/// changes which are equal, and fails here.
fn positions_marked(v: Value, seen: &mut std::collections::BTreeMap<String, usize>) -> Value {
    match v {
        Value::Str(p) if p.starts_with("eg3:") || p.starts_with("eg3c:") => {
            let next = seen.len();
            Value::Str(format!("<position #{}>", *seen.entry(p).or_insert(next)))
        }
        Value::List(items) => {
            Value::List(items.iter().cloned().map(|x| positions_marked(x, seen)).collect::<Vec<_>>().into())
        }
        Value::Map(m) => Value::Map(m.into_iter().map(|(k, x)| (k, positions_marked(x, seen))).collect()),
        other => other,
    }
}

/// The bytes compared: the payload as received, except a SUCCESS summary
/// holding an exempt field, which is re-encoded with that field's value
/// replaced by a marker naming it, and a record holding a position
/// ([`positions_marked`]). A bookmark's marker is its order of first
/// appearance in `bookmarks`, the run's bookmarks so far, so which bookmarks
/// are equal is compared too.
fn normalised(payload: &[u8], bookmarks: &mut std::collections::BTreeMap<String, usize>) -> Vec<u8> {
    if tag_of_or_version(payload) == RECORD {
        let Ok(Pack::Struct { fields, .. }) = Decoder::new(payload).decode() else {
            return payload.to_vec();
        };
        let fields: Vec<Pack> = fields
            .into_iter()
            .map(|f| match f.into_value() {
                Ok(v) => Pack::Value(positions_marked(v, bookmarks)),
                Err(_) => Pack::Value(Value::Str("<undecodable>".into())),
            })
            .collect();
        let mut out = Vec::new();
        engram_bolt::packstream::encode_struct(RECORD, &fields, &mut out).expect("re-encode");
        return out;
    }
    if tag_of_or_version(payload) != SUCCESS {
        return payload.to_vec();
    }
    let mut meta = summary_of(payload);
    let mut touched = false;
    for (field, _why) in EXEMPT {
        let Some(v) = meta.get(*field) else { continue };
        let marker = match (*field, v) {
            ("connection_id", v) if !is_random_connection_id(v) => continue,
            ("bookmark", Value::Str(b)) => {
                let next = bookmarks.len();
                format!("<bookmark #{}>", *bookmarks.entry(b.clone()).or_insert(next))
            }
            // Not the sealed string a bookmark is: compared as sent.
            ("bookmark", _) => continue,
            _ => format!("<exempt: {field}>"),
        };
        meta.insert((*field).to_string(), Value::Str(marker));
        touched = true;
    }
    if !touched {
        return payload.to_vec();
    }
    let mut out = Vec::new();
    engram_bolt::packstream::encode_struct(SUCCESS, &[Pack::Value(Value::Map(meta))], &mut out)
        .expect("re-encode");
    out
}

/// A message, readable, for the failure report.
fn describe(payload: &[u8]) -> String {
    if tag_of_or_version(payload) == VERSION {
        return format!("version {:?}", &payload[1..]);
    }
    let text = match Decoder::new(payload).decode() {
        Ok(Pack::Struct { tag, fields }) => format!(
            "0x{tag:02X} {:?}",
            fields.into_iter().map(|f| f.into_value().map_err(|e| format!("{e:?}"))).collect::<Vec<_>>()
        ),
        other => format!("{other:?}"),
    };
    text.chars().take(400).collect()
}

/// One run on a server of `workers` engine workers: what realm 7 was sent,
/// and what the neighbour did meanwhile.
fn run_once(tag: &str, busy: Busy, workers: usize) -> (Vec<Received>, Vec<&'static str>) {
    let d = Dirs::new(tag);
    let addr = serve(config(&d, workers), workers);
    setup(addr, workers);
    let mut neighbour = Neighbour {
        addr,
        workers,
        main: None,
        failed_logins: 0,
        long: Vec::new(),
        kinds: std::collections::BTreeSet::new(),
    };
    let log = transcript(addr, &mut |i| match busy {
        Busy::Idle => {}
        Busy::Taking => neighbour.between(i),
        Busy::Holding if i == 0 => neighbour.hold_the_workers(),
        Busy::Holding => {}
    });
    neighbour.stop_long_statements();
    assert!(
        !matches!(busy, Busy::Taking) || neighbour.failed_logins > 3 * FAILED_LOGINS_PER_BURST,
        "the neighbour failed {} logins, too few to prove that failures past the throttle's \
         allowance delay nobody else",
        neighbour.failed_logins
    );
    (log, neighbour.kinds.into_iter().collect())
}

/// Every message of `busy` that is not the message of `quiet` at its place,
/// once the exempt fields are normalised, described for the failure report.
fn differences(quiet: &[Received], busy: &[Received]) -> Vec<String> {
    let mut diffs = Vec::new();
    let (mut quiet_bookmarks, mut busy_bookmarks) = Default::default();
    for (k, (q, b)) in quiet.iter().zip(busy).enumerate() {
        if normalised(&q.payload, &mut quiet_bookmarks) != normalised(&b.payload, &mut busy_bookmarks) {
            diffs.push(format!(
                "message {k}, {}:\n    neighbour idle: {}\n    neighbour busy: {}",
                q.step,
                describe(&q.payload),
                describe(&b.payload)
            ));
        }
    }
    if quiet.len() != busy.len() {
        diffs.push(format!(
            "the idle run received {} messages and the busy run {}",
            quiet.len(),
            busy.len()
        ));
    }
    diffs
}

#[test]
fn a_tenant_observes_nothing_of_another_tenants_activity() {
    activity_changes_nothing_a_tenant_is_sent(WORKERS);
}

/// [`a_tenant_observes_nothing_of_another_tenants_activity`] on a server
/// running the default worker count, as production's does.
#[test]
fn a_tenant_observes_nothing_of_another_tenants_activity_at_the_default_worker_count() {
    activity_changes_nothing_a_tenant_is_sent(production_workers());
}

/// Realm 7's transcript with realm 8 idle and with realm 8 busy between its
/// steps, each on a server of `workers` engine workers: the same.
fn activity_changes_nothing_a_tenant_is_sent(workers: usize) {
    let (quiet, idle) = run_once("quiet", Busy::Idle, workers);
    let (busy, did) = run_once("busy", Busy::Taking, workers);
    assert!(idle.is_empty(), "the idle neighbour did {idle:?}");
    assert_eq!(
        did,
        ["connections", "failed login", "long statement", "projection", "transaction", "updates", "writes"],
        "the busy neighbour skipped a kind of interference"
    );
    assert!(quiet.len() > 100, "the transcript recorded only {} messages", quiet.len());
    assert!(
        quiet.iter().any(|r| r.step.contains("projection")),
        "the transcript never reached its projections"
    );

    let diffs = differences(&quiet, &busy);
    assert!(
        diffs.is_empty(),
        "realm 7 was told something about realm 8's activity at {workers} workers: {} of {} messages \
         differ (exempt, and only: {:?})\n{}",
        diffs.len(),
        quiet.len(),
        EXEMPT.iter().map(|(f, _)| *f).collect::<Vec<_>>(),
        diffs.join("\n")
    );
}

/// The interference that is still going on while realm 7 runs, alone and at
/// its heaviest: realm 8 holds a long statement on every worker its share
/// allows, and one more waiting for one, from before realm 7's first step
/// until after its last. Realm 7 is sent exactly what it is sent with realm 8
/// idle. A share of the workers that let realm 8's statements take them all
/// would leave realm 7's replies unsent, and fail here.
#[test]
fn a_neighbours_long_running_statement_changes_nothing_a_tenant_is_sent() {
    long_statements_change_nothing_a_tenant_is_sent(WORKERS);
}

/// [`a_neighbours_long_running_statement_changes_nothing_a_tenant_is_sent`]
/// on a server running the default worker count, as production's does:
/// realm 8 holds a long statement on every worker but one, however many
/// that is.
#[test]
fn a_neighbours_long_running_statement_changes_nothing_a_tenant_is_sent_at_the_default_worker_count() {
    long_statements_change_nothing_a_tenant_is_sent(production_workers());
}

/// Realm 7's transcript with realm 8 idle and with realm 8 holding a long
/// statement on every worker its share allows, and one more, each on a
/// server of `workers` engine workers: the same.
fn long_statements_change_nothing_a_tenant_is_sent(workers: usize) {
    let (quiet, _) = run_once("long-quiet", Busy::Idle, workers);
    let (busy, did) = run_once("long-busy", Busy::Holding, workers);
    assert_eq!(did, ["long statement"], "the neighbour held no long statement");
    assert!(quiet.len() > 100, "the transcript recorded only {} messages", quiet.len());
    let diffs = differences(&quiet, &busy);
    assert!(
        diffs.is_empty(),
        "realm 7 was told something about realm 8's long statements at {workers} workers: {} of {} \
         messages differ (exempt, and only: {:?})\n{}",
        diffs.len(),
        quiet.len(),
        EXEMPT.iter().map(|(f, _)| *f).collect::<Vec<_>>(),
        diffs.join("\n")
    );
}

/// M38: the id HELLO sends is drawn at random per connection, so a peer — one
/// not yet authenticated, among others — cannot count the server's
/// connections by opening two of its own around everyone else's. Random, not
/// merely random-looking: this is what makes the harness's exemption of the
/// id's shape safe.
#[test]
fn hello_reveals_no_server_wide_connection_count() {
    let d = Dirs::new("hello");
    let addr = serve(config(&d, WORKERS), WORKERS);
    setup(addr, WORKERS);
    let hello_id = || {
        let (mut c, _) = Conn::open(addr);
        c.send(HELLO, &[map(&[])]);
        let m = c.recv();
        assert_eq!(tag_of(&m), SUCCESS, "HELLO");
        summary_of(&m).get("connection_id").cloned().expect("HELLO names a connection id")
    };
    // Other peers' connections, between each of this peer's: realm 8's, which
    // `setup` let log on. Logging on gives back the unauthenticated slot, of
    // which this one address has eight.
    let other = || {
        let (mut c, _) = Conn::open(addr);
        c.send(HELLO, &[map(&[])]);
        assert_eq!(tag_of(&c.recv()), SUCCESS, "another peer's HELLO");
        c.send(
            LOGON,
            &[map(&[("scheme", s("basic")), ("principal", s("bob")), ("credentials", s("pw"))])],
        );
        let m = c.recv();
        assert_eq!(tag_of(&m), SUCCESS, "another peer logs on: {:?}", summary_of(&m));
        c
    };
    let mut others = Vec::new();
    let mut ids = Vec::new();
    for _ in 0..8 {
        ids.push(hello_id());
        others.extend((0..3).map(|_| other()));
    }
    drop(others);
    let drawn: Vec<u128> = ids
        .iter()
        .map(|id| {
            assert!(
                is_random_connection_id(id),
                "HELLO's connection_id {id:?} is not 128 random bits: a sequential id tells an \
                 unauthenticated peer how many connections the server has accepted"
            );
            let Value::Str(s) = id else { unreachable!("the shape is a string") };
            u128::from_str_radix(&s["bolt-".len()..], 16).expect("32 hex digits")
        })
        .collect();
    // THE SHAPE IS NOT THE PROOF, and the harness exempts any id of this
    // shape. The accept count printed as 32 zero-padded hex digits has it, and
    // so does that count under a fixed offset or with its low bits masked:
    // each puts this peer's consecutive ids a few apart, three other
    // connections having come between. Two independent 128-bit draws are
    // within 2^64 of each other with a probability of about 2^-63.
    for (k, pair) in drawn.windows(2).enumerate() {
        assert!(
            pair[0].abs_diff(pair[1]) > 1u128 << 64,
            "HELLO's connection ids {:?} and {:?} are {} apart: a counter in the random shape, \
             which tells a peer how many connections came between its own",
            ids[k],
            ids[k + 1],
            pair[0].abs_diff(pair[1])
        );
    }
}
