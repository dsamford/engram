#![allow(clippy::disallowed_methods)]
//! What the rate limits cost a statement over Bolt (security milestone §8.1,
//! step 14): one binary, two servers, identical but for `[limits]`, rounds
//! interleaved, medians of seven with ranges — on one connection, and on eight
//! connections of one principal (every admission on one shard's lock). Both
//! serve two tenants' realms, so the realm-wide limits (remediation plan M37)
//! are counted in the `on` arm: with one realm served they apply to nothing.
//!
//! Arm identity is checked, both ways: after the rounds, a statement that
//! overdraws the rows allowance must make its principal's next statement
//! refused, and another principal's of its realm refused at the realm's
//! rows, in the `on` arm, and neither in the `off` arm. A measurement, not a
//! gate: run with `--ignored --nocapture` in release. Both servers serve TLS,
//! as production does, and every connection reaches them through the shared
//! harness: the arms differ in their limits alone.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn read_tag(sock: &mut impl Read) -> u8 {
    read_message(sock).0
}

/// The next message's tag, and the message text a FAILURE carries.
fn read_message(sock: &mut impl Read) -> (u8, String) {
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
            let text = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::Map(m))) => match m.get("message") {
                    Some(Value::Str(t)) => t.clone(),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            return (tag, text);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn serve(dir: &std::path::Path, limits: &str) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    std::fs::create_dir_all(dir).expect("dir");
    std::fs::write(dir.join("reader.phc"), format!("{phc}\n")).expect("write");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"required\"\n\n[limits]\n{limits}\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{0}'\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.local]]\nsubject = \"carl\"\nverifier = 'file:{0}'\nrealms = [1]\nroles = [\"reader\"]\n\n\
         {1}",
        dir.join("reader.phc").display(),
        pki().tls_section()
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn session(addr: SocketAddr) -> Stream {
    session_as(addr, "alice")
}

/// A connection logged on as `who`, a reader of realm 1.
fn session_as(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), 0x70);
    sock.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str(who.into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    ))
    .expect("logon");
    assert_eq!(read_tag(&mut sock), 0x70, "logon");
    sock
}

/// `RETURN 1`, `n` times, one round trip each: the short-statement floor.
fn floor(sock: &mut Stream, n: usize) {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    for _ in 0..n {
        sock.write_all(&b).expect("run");
        assert_eq!(read_tag(sock), 0x70, "RUN");
        assert_eq!(read_tag(sock), 0x71, "RECORD");
        assert_eq!(read_tag(sock), 0x70, "SUCCESS");
    }
}

/// Microseconds per statement across `conns` connections, `n` statements each.
fn round(socks: &mut [Stream], n: usize) -> f64 {
    let t = Instant::now();
    std::thread::scope(|s| {
        for sock in socks.iter_mut() {
            s.spawn(move || floor(sock, n));
        }
    });
    t.elapsed().as_secs_f64() * 1e6 / (n * socks.len()) as f64
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// After a statement returning `rows` rows, are the next one of its
/// principal and the next one of another principal of its realm refused —
/// the second at the realm's rows?
fn refused_after(addr: SocketAddr, rows: usize) -> (bool, bool) {
    let mut other = session_as(addr, "carl");
    let mut sock = session(addr);
    // DISCARD, not PULL: the rows are charged when the statement ends, and
    // pulling 200,000 of them takes longer than the debt they leave.
    let mut b = msg(
        0x10,
        vec![Pack::Value(Value::Str(format!("UNWIND range(1, {rows}) AS x RETURN x"))), map(&[]), map(&[])],
    );
    b.extend(msg(0x2F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    assert_eq!(read_tag(&mut sock), 0x70, "RUN");
    assert_eq!(read_tag(&mut sock), 0x70, "DISCARD");
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    other.write_all(&b).expect("run");
    let (tag, message) = read_message(&mut other);
    (read_tag(&mut sock) == 0x7F, tag == 0x7F && message.contains("realm rows"))
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_rate_limits_cost_a_statement_over_bolt() {
    let root = std::env::temp_dir().join(format!("engram-limit-cost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    // `on`: every limit armed, high enough that the timed rounds are never
    // refused; the rows allowances, the principal's and the realm's, small
    // enough that the identity probe is — the realm's for a second.
    let on = serve(
        &root.join("on"),
        "statements_per_second = 100000000\nstatement_burst = 100000000\n\
         rows_per_second = 1000000\nrows_burst = 100000\nconcurrent_statements = 64\n\
         realm_statements_per_second = 100000000\nrealm_statement_burst = 100000000\n\
         realm_rows_per_second = 100000\nrealm_rows_burst = 100000\nrealm_concurrent_statements = 64",
    );
    let off = serve(
        &root.join("off"),
        "statements_per_second = 0\nstatement_burst = 0\nrows_per_second = 0\nrows_burst = 0\n\
         concurrent_statements = 0\nrealm_statements_per_second = 0\nrealm_statement_burst = 0\n\
         realm_rows_per_second = 0\nrealm_rows_burst = 0\nrealm_concurrent_statements = 0",
    );
    for conns in [1usize, 8] {
        let mut on_socks: Vec<Stream> = (0..conns).map(|_| session(on)).collect();
        let mut off_socks: Vec<Stream> = (0..conns).map(|_| session(off)).collect();
        let n = 4_000 / conns;
        round(&mut on_socks, n);
        round(&mut off_socks, n);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for r in 0..7 {
            if r % 2 == 0 {
                a.push(round(&mut on_socks, n));
                b.push(round(&mut off_socks, n));
            } else {
                b.push(round(&mut off_socks, n));
                a.push(round(&mut on_socks, n));
            }
        }
        let ((am, alo, ahi), (bm, blo, bhi)) = (median(a), median(b));
        println!(
            "{conns} connection(s): off {bm:.2} µs ({blo:.2}-{bhi:.2}), on {am:.2} µs ({alo:.2}-{ahi:.2}), \
             change {:+.1}%",
            (am / bm - 1.0) * 100.0
        );
    }
    // Arm identity, both ways.
    let (principal, realm) = refused_after(on, 200_000);
    assert!(principal, "the `on` arm did not limit its principals: the measurement is of nothing");
    assert!(realm, "the `on` arm did not limit its realms: the realm-wide limits were not counted");
    assert_eq!(refused_after(off, 200_000), (false, false), "the `off` arm limited");
    let _ = std::fs::remove_dir_all(&root);
}
