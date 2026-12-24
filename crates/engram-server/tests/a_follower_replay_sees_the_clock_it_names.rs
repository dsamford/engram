#![allow(clippy::disallowed_methods)]
//! A follower replay sees the clock it names (ledger L-2666). A replay's
//! statements are another engine's, run again later: `timestamp()` and the
//! temporal constructors in them read the clock of the transaction that ran
//! them first, which the replay names on its BEGIN as `engram.follower`'s
//! `at`, milliseconds since the epoch. Every statement of that transaction
//! sees it, and nothing after the transaction does: the next one on the same
//! connection, however this one ended, and every other session read the
//! server's own clock. Every refusal of the carrier names `engram.follower`
//! in its text, the contract a follower tells a refused replay from a refused
//! statement by. The server runs one worker, so every session here shares
//! one thread, and a clock left standing on it would be seen by the next.
//! The server is reached over the harness's TLS, as a deployment's is.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The clock the replays here name: 2023-11-14T22:13:20.123Z.
const AT: i64 = 1_700_000_000_123;

/// How far past the server's clock an `at` may lie: five minutes.
const AHEAD_MS: i64 = 5 * 60 * 1000;

const INVALID: &str = "Neo.ClientError.Request.Invalid";
const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-follower-clock-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    /// A verifier file for `password`, at test cost.
    fn verifier(&self, name: &str, password: &str) -> String {
        let phc = engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Fern follows realm 1; Wendy writes realm 1 and is no follower. And the
/// harness's `[tls]`.
fn config(secrets: &Secrets) -> SecurityConfig {
    let mut text = String::from(
        "[auth]\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n",
    );
    for (who, roles) in [("fern", "[\"writer\", \"follower:1\"]"), ("wendy", "[\"writer\"]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [1]\nroles = {roles}\n",
            secrets.verifier(who, "pw")
        ));
    }
    text.push_str(&pki().tls_section());
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A server of one worker: every session shares its thread.
fn serve(security: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(10)),
        workers: 1,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn now_ms() -> i64 {
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).expect("after the epoch").as_millis())
        .expect("fits")
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag and its fields.
fn read_msg(sock: &mut Stream) -> (u8, Vec<Pack>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// The failure's code and message, if `fields` are a FAILURE's.
fn failure_of(tag: u8, fields: Vec<Pack>) -> Option<(String, String)> {
    if tag != 0x7F {
        return None;
    }
    match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => {
            let text = |k: &str| match m.get(k) {
                Some(Value::Str(c)) => c.clone(),
                other => panic!("a failure with no {k}: {other:?}"),
            };
            Some((text("code"), text("message")))
        }
        _ => panic!("a failure with no metadata"),
    }
}

/// A session of `who`, logged on with a password.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_msg(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])]))
        .expect("logon");
    assert_eq!(read_msg(&mut sock).0, 0x70, "{who} logs on");
    sock
}

/// RESET, and the session goes on.
fn reset(sock: &mut Stream) {
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    loop {
        if read_msg(sock).0 == 0x70 {
            return;
        }
    }
}

/// RUN + PULL `q`: its rows, or its failure's code (the session reset).
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, fields) = read_msg(sock);
    if let Some((code, _)) = failure_of(tag, fields) {
        let _ = read_msg(sock); // the PULL's IGNORED
        reset(sock);
        return Err(code);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, fields) = read_msg(sock);
        match tag {
            0x71 => match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::List(row))) => rows.push(row.to_vec()),
                other => panic!("a record that is not a list: {other:?}"),
            },
            0x70 => return Ok(rows),
            other => {
                let (code, _) = failure_of(other, fields).unwrap_or_else(|| panic!("{q}: 0x{other:02X}"));
                reset(sock);
                return Err(code);
            }
        }
    }
}

/// The one integer `q` answers.
fn int(sock: &mut Stream, q: &str) -> i64 {
    match run(sock, q).unwrap_or_else(|e| panic!("{q}: {e}")).first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("{q}: {other:?}"),
    }
}

/// BEGIN with `engram.follower` = `named` in `tx_metadata`, and `extra` beside
/// it: `Ok` when it opened, else its failure's code and message (the session
/// reset).
fn begin_naming(sock: &mut Stream, named: Value, extra: &[(&str, Value)]) -> Result<(), (String, String)> {
    let meta = BTreeMap::from([("engram.follower".to_string(), named)]);
    let mut pairs: Vec<(&str, Value)> = vec![("tx_metadata", Value::Map(meta))];
    pairs.extend(extra.iter().cloned());
    sock.write_all(&msg(0x11, vec![map(&pairs)])).expect("begin");
    let (tag, fields) = read_msg(sock);
    match failure_of(tag, fields) {
        None => Ok(()),
        Some(failed) => {
            reset(sock);
            Err(failed)
        }
    }
}

/// `{stream, seq, at}`, `at` left out where `None`.
fn follower(stream: &str, seq: i64, at: Option<Value>) -> Value {
    let mut m = BTreeMap::from([("stream".to_string(), s(stream)), ("seq".to_string(), Value::Int(seq))]);
    if let Some(at) = at {
        m.insert("at".to_string(), at);
    }
    Value::Map(m)
}

/// BEGIN a replay of `seq` on `stream`, naming `at` if one.
fn begin(sock: &mut Stream, stream: &str, seq: i64, at: Option<i64>) {
    begin_naming(sock, follower(stream, seq, at.map(Value::Int)), &[])
        .unwrap_or_else(|(code, why)| panic!("seq {seq} opens: {code}: {why}"));
}

fn commit(sock: &mut Stream) {
    sock.write_all(&msg(0x12, vec![map(&[])])).expect("commit");
    let (tag, fields) = read_msg(sock);
    if let Some((code, why)) = failure_of(tag, fields) {
        panic!("the commit: {code}: {why}");
    }
}

fn rollback(sock: &mut Stream) {
    sock.write_all(&msg(0x13, vec![])).expect("rollback");
    let (tag, fields) = read_msg(sock);
    if let Some((code, why)) = failure_of(tag, fields) {
        panic!("the rollback: {code}: {why}");
    }
}

/// `timestamp()` read by a plain statement is the server's clock: between
/// two reads of the test's own around it, far past the replays' `at`.
fn on_the_servers_clock(sock: &mut Stream, after: &str) {
    let before = now_ms();
    let t = int(sock, "RETURN timestamp()");
    let later = now_ms();
    assert!(
        t >= before - 1_000 && t <= later + 1_000,
        "after {after}, a statement read {t}, not the server's clock ({before}..{later}): the replay's clock stood"
    );
}

// ─── The clock a replay names ───────────────────────────────────────────────

/// EVERY CLOCK A STATEMENT READS IS THE REPLAY'S, IN EACH FORM: `timestamp()`,
/// `datetime()`, `date()`, `time()`, `localtime()` and `localdatetime()`,
/// their `.transaction`, `.statement` and `.realtime` forms (a replay must
/// read again as it read first, so the real time is its `at` too), and a
/// datetime in another zone built from it.
#[test]
fn every_clock_a_replays_statement_reads_is_the_one_it_names() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    begin(&mut fern, "c", 1, Some(AT));
    let millis = [
        "RETURN timestamp()",
        "RETURN datetime().epochMillis",
        "RETURN datetime.transaction().epochMillis",
        "RETURN datetime.statement().epochMillis",
        "RETURN datetime.realtime().epochMillis",
        "RETURN datetime({epochMillis: timestamp(), timezone: '+02:00'}).epochMillis",
    ];
    for q in millis {
        assert_eq!(int(&mut fern, q), AT, "{q}");
    }
    // 2023-11-14T22:13:20.123Z, field by field.
    for (q, want) in [
        ("RETURN date().year", 2023),
        ("RETURN date().month", 11),
        ("RETURN date().day", 14),
        ("RETURN date.transaction().day", 14),
        ("RETURN date.statement().day", 14),
        ("RETURN date.realtime().day", 14),
        ("RETURN time().hour", 22),
        ("RETURN time().minute", 13),
        ("RETURN time().second", 20),
        ("RETURN time().millisecond", 123),
        ("RETURN time.transaction().hour", 22),
        ("RETURN localtime().hour", 22),
        ("RETURN localtime.statement().millisecond", 123),
        ("RETURN localdatetime().hour", 22),
        ("RETURN localdatetime.realtime().minute", 13),
        ("RETURN localdatetime.transaction().millisecond", 123),
        ("RETURN datetime({epochMillis: timestamp(), timezone: '+02:00'}).hour", 0),
    ] {
        assert_eq!(int(&mut fern, q), want, "{q}");
    }
    commit(&mut fern);
    on_the_servers_clock(&mut fern, "the replay committed");
}

/// TWO STATEMENTS OF ONE REPLAY SEE ONE CLOCK; A VALUE WRITTEN WITH IT IS
/// STORED AS IT READ; A PREDICATE ON IT IS DECIDED BY IT.
#[test]
fn a_replays_statements_write_and_filter_by_the_clock_it_names() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    run(&mut fern, "CREATE (:Lease {k: 'a', until: 1700000000000}), (:Lease {k: 'b', until: 1700000000200})")
        .expect("two leases, both long past on the server's clock");
    begin(&mut fern, "c", 2, Some(AT));
    run(&mut fern, "CREATE (:Stamp {k: 1, t: timestamp() + 5})").expect("the first statement");
    run(&mut fern, "CREATE (:Stamp {k: 2, t: timestamp()})").expect("the second statement");
    assert_eq!(
        int(&mut fern, "MATCH (n:Lease) WHERE n.until < timestamp() RETURN count(n)"),
        1,
        "only the lease before the replay's clock has lapsed"
    );
    run(&mut fern, "MATCH (n:Lease) WHERE n.until < timestamp() SET n.lapsed = true").expect("lapse it");
    commit(&mut fern);
    assert_eq!(int(&mut fern, "MATCH (n:Stamp {k: 1}) RETURN n.t"), AT + 5, "stored as the replay read it");
    assert_eq!(int(&mut fern, "MATCH (n:Stamp {k: 2}) RETURN n.t"), AT, "the second statement read the same clock");
    assert_eq!(
        int(&mut fern, "MATCH (n:Lease) WHERE n.lapsed RETURN count(n)"),
        1,
        "the replay lapsed one lease, as its clock decided"
    );
    assert_eq!(
        int(&mut fern, "MATCH (n:Lease) WHERE n.until < timestamp() RETURN count(n)"),
        2,
        "on the server's clock both have lapsed"
    );
}

// ─── Nothing after the transaction sees it ─────────────────────────────────

/// AFTER A COMMIT, a ROLLBACK, a RESET in the middle of a replay, and a
/// failure answered by a RESET, the next transaction on the connection, which
/// names no clock, reads the server's.
#[test]
fn the_named_clock_ends_with_its_transaction_however_it_ends() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");

    begin(&mut fern, "e", 1, Some(AT));
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "inside the replay");
    commit(&mut fern);
    on_the_servers_clock(&mut fern, "a COMMIT");
    begin(&mut fern, "e", 2, None);
    let inside = int(&mut fern, "RETURN timestamp()");
    commit(&mut fern);
    assert!(inside > AT + 86_400_000, "a replay naming no clock reads the server's: {inside}");

    begin(&mut fern, "e", 3, Some(AT));
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "inside the replay");
    rollback(&mut fern);
    on_the_servers_clock(&mut fern, "a ROLLBACK");

    begin(&mut fern, "e", 4, Some(AT));
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "inside the replay");
    reset(&mut fern);
    on_the_servers_clock(&mut fern, "a RESET in the middle of the replay");

    begin(&mut fern, "e", 5, Some(AT));
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "inside the replay");
    assert!(run(&mut fern, "RETURN 1 / 0").is_err(), "a failing statement, the session reset after it");
    on_the_servers_clock(&mut fern, "a failure");
}

/// A LOST CONNECTION ends it too: another connection, on the same worker,
/// reads the server's clock. And a BEGIN refused after its `at` was read
/// leaves nothing: the transaction after it reads the server's.
#[test]
fn a_lost_connection_and_a_refused_begin_leave_no_clock() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    {
        let mut gone = session(addr, "fern");
        begin(&mut gone, "l", 1, Some(AT));
        assert_eq!(int(&mut gone, "RETURN timestamp()"), AT, "inside the replay");
        // Dropped in the middle of the replay.
    }
    let mut fern = session(addr, "fern");
    on_the_servers_clock(&mut fern, "a lost connection");

    begin(&mut fern, "l", 2, Some(AT));
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "inside the replay");
    commit(&mut fern);
    // Its `at` read, then refused: read access mode.
    let refused = begin_naming(&mut fern, follower("l", 3, Some(Value::Int(AT))), &[("mode", s("r"))]);
    assert!(refused.is_err(), "a replay in read access mode is refused");
    on_the_servers_clock(&mut fern, "a refused BEGIN");
}

/// ANOTHER SESSION AT THE SAME TIME, on the same worker, reads the server's
/// clock while a replay holds its own; and the replay's clock is its own
/// again after.
#[test]
fn another_session_beside_a_replay_reads_the_servers_clock() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    let mut wendy = session(addr, "wendy");
    begin(&mut fern, "b", 1, Some(AT));
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "inside the replay");
    on_the_servers_clock(&mut wendy, "another session's replay ran a statement");
    assert_eq!(int(&mut fern, "RETURN timestamp()"), AT, "the replay's clock is its own still");
    on_the_servers_clock(&mut wendy, "the replay's second statement");
    commit(&mut fern);
}

// ─── The carrier's refusals ─────────────────────────────────────────────────

/// THE CONTRACT WITH A FOLLOWER: every refusal of `engram.follower` names it
/// in its text, by which a follower tells a refused replay, which it must
/// not pass, from a refused statement. `at` is an integer of milliseconds
/// since the epoch, of at least 0, and no more than five minutes past the
/// server's clock (just under it opens); any age is taken. The codes are the
/// ones the carrier had.
#[test]
fn every_refusal_of_the_carrier_names_it() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    let mut wendy = session(addr, "wendy");
    let ahead = |by: i64| Value::Int(now_ms() + AHEAD_MS + by);
    type Refused = Result<(), (String, String)>;
    let refusals: Vec<(&str, Refused)> = vec![
        ("not a map", begin_naming(&mut fern, s("c/1"), &[])),
        ("an unknown key", begin_naming(&mut fern, {
            let Value::Map(mut m) = follower("r", 1, None) else { unreachable!() };
            m.insert("when".to_string(), Value::Int(AT));
            Value::Map(m)
        }, &[])),
        ("a stream not a string", begin_naming(&mut fern, {
            let Value::Map(mut m) = follower("r", 1, None) else { unreachable!() };
            m.insert("stream".to_string(), Value::Int(7));
            Value::Map(m)
        }, &[])),
        ("a negative seq", begin_naming(&mut fern, follower("r", -1, None), &[])),
        ("at a string", begin_naming(&mut fern, follower("r", 1, Some(s("2023-11-14T22:13:20Z"))), &[])),
        ("at a float", begin_naming(&mut fern, follower("r", 1, Some(Value::Float(1.7e12))), &[])),
        ("at negative", begin_naming(&mut fern, follower("r", 1, Some(Value::Int(-1))), &[])),
        ("at past the bound", begin_naming(&mut fern, follower("r", 1, Some(ahead(30_000))), &[])),
        ("read access mode", begin_naming(&mut fern, follower("r", 1, Some(Value::Int(AT))), &[("mode", s("r"))])),
        ("no follower role", begin_naming(&mut wendy, follower("r", 1, Some(Value::Int(AT))), &[])),
    ];
    for (what, refused) in refusals {
        let (code, why) = refused.err().unwrap_or_else(|| panic!("{what}: the BEGIN opened"));
        let want = if what == "no follower role" { FORBIDDEN } else { INVALID };
        assert_eq!(code, want, "{what}: {why}");
        assert!(why.contains("engram.follower"), "{what}: the refusal does not name the carrier: {why}");
    }
    // Just under the bound, and days old, it opens.
    begin_naming(&mut fern, follower("r", 2, Some(ahead(-30_000))), &[])
        .unwrap_or_else(|(code, why)| panic!("just under the bound: {code}: {why}"));
    rollback(&mut fern);
    begin_naming(&mut fern, follower("r", 3, Some(Value::Int(AT - 10 * 86_400_000))), &[])
        .unwrap_or_else(|(code, why)| panic!("ten days old: {code}: {why}"));
    rollback(&mut fern);
}

/// A SESSION WITH NO IDENTITY is refused a replay, naming the carrier: a
/// server with no `[auth]`, its session logged on with no scheme.
#[test]
fn a_replay_refused_for_want_of_an_identity_names_the_carrier() {
    let security = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let addr = serve(security);
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_msg(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", s("none"))])])).expect("logon");
    assert_eq!(read_msg(&mut sock).0, 0x70, "LOGON with no scheme");
    let (code, why) = begin_naming(&mut sock, follower("n", 1, Some(Value::Int(AT))), &[])
        .expect_err("a replay with no identity is refused");
    assert_eq!(code, FORBIDDEN, "{why}");
    assert!(why.contains("engram.follower"), "the refusal does not name the carrier: {why}");
}
