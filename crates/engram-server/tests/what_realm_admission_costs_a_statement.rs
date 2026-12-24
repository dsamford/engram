#![allow(clippy::disallowed_methods)]
//! What a realm's admission costs a statement end to end (remediation plan
//! V12; the RP10 breach). `limit_cost.rs` measures the limiter alone: with
//! eight threads admitting in one realm, one admission and its finish rose
//! from 444.7 ns to 1,205.3 ns with the realm-wide limits on. This asks what
//! that is over Bolt, where the statement around it is real.
//!
//! One binary, two servers, identical but for the realm-wide `[limits]`
//! (remediation plan M37): `on`, every realm limit armed and high enough
//! that the timed rounds are never refused, and `off`, every realm limit
//! `0`. Both serve two tenants' realms, so the realm-wide limits apply in
//! `on`: with one realm served they apply to nothing. In both the
//! principals' own limits are off, so the difference is the realm's alone.
//! Eight connections, each of a principal of its own in realm 1 — so the
//! principals rarely share a lock, and what they share is their realm's
//! tally — run `RETURN 1` and its PULL, one round trip each. Rounds
//! interleaved, their order alternating, medians of seven with ranges: the
//! mean per statement across the connections, and every statement's p50 and
//! p99.
//!
//! Arm identity, both ways, after the rounds: a statement returning 200,000
//! rows puts realm 1's rows in debt, so another principal's next statement
//! in it is refused at the realm's rows in `on`, and in `off` it is not. A
//! counter would not do: one written on every admission is a word every
//! statement of the realm shares, which is the cost being measured.
//!
//! Both servers serve TLS, as production does, and every connection reaches
//! them through the shared harness: the arms differ in their realm limits
//! alone.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! The pod's repeat is boltfloor's eight-client arm against two tenants.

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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const ROUNDS: usize = 7;
const CONNECTIONS: usize = 8;
/// Statements each connection runs in a round. The `on` arm's realm rows
/// allowance holds every round's rows with room: a timed statement is never
/// refused.
const PER_ROUND: usize = 1_000;

/// A directory for the accounts' verifier, removed on drop.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server of realms 1 and 2 under `realm_limits`, whose readers of realm 1
/// are `p0` … `p7` and `carl`, every one with its own limits off, serving the
/// harness's TLS.
fn serve(dir: &Path, realm_limits: &str) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::create_dir_all(dir).expect("dir");
    let verifier = dir.join("reader.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nunauthenticated_per_source = 64\nbootstrap_minutes = 0\n\n\
         [limits]\nstatements_per_second = 0\nstatement_burst = 0\nrows_per_second = 0\nrows_burst = 0\n\
         concurrent_statements = 0\n{realm_limits}\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n"
    );
    let subjects: Vec<String> = (0..CONNECTIONS).map(|i| format!("p{i}")).chain(["carl".to_string()]).collect();
    for who in subjects {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n",
            verifier.display()
        ));
    }
    text.push_str(&pki().tls_section());
    let sec = SecurityConfig::parse(&text).expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(120)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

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
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag, and the message a FAILURE carries.
fn read_message(sock: &mut Stream) -> (u8, String) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let text = match fields.into_iter().next().map(Pack::into_value) {
                Some(Ok(Value::Map(m))) => match m.get("message") {
                    Some(Value::Str(t)) => t.clone(),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            return (tag, text);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn read_tag(sock: &mut Stream) -> u8 {
    read_message(sock).0
}

/// A connection logged on as `who`.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), 0x70, "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])]))
        .expect("logon");
    assert_eq!(read_tag(&mut sock), 0x70, "LOGON as {who}");
    sock
}

/// One sample across `socks`, `PER_ROUND` statements on each at once: the
/// mean microseconds per statement over the connections, and the p50 and
/// p99 of every statement's round trip.
fn round(socks: &mut [Stream], n: usize) -> (f64, f64, f64) {
    let mut b = msg(0x10, vec![Pack::Value(s("RETURN 1")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let t = Instant::now();
    let mut all: Vec<f64> = std::thread::scope(|sc| {
        let hs: Vec<_> = socks
            .iter_mut()
            .map(|sock| {
                let b = &b;
                sc.spawn(move || {
                    (0..n)
                        .map(|_| {
                            let t = Instant::now();
                            sock.write_all(b).expect("run");
                            assert_eq!(read_tag(sock), 0x70, "RUN");
                            assert_eq!(read_tag(sock), 0x71, "RECORD");
                            assert_eq!(read_tag(sock), 0x70, "PULL");
                            t.elapsed().as_secs_f64() * 1e6
                        })
                        .collect::<Vec<f64>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().expect("a client")).collect()
    });
    let per = t.elapsed().as_secs_f64() * 1e6 / (n * socks.len()) as f64;
    all.sort_by(|a, b| a.total_cmp(b));
    (per, all[all.len() / 2], all[all.len() * 99 / 100])
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// After `p0` runs a statement returning `rows` rows, is `carl`'s next
/// statement in realm 1 refused at the realm's rows?
fn the_realms_rows_refuse(addr: SocketAddr, rows: usize) -> bool {
    let mut other = session(addr, "carl");
    let mut sock = session(addr, "p0");
    // DISCARD, not PULL: the rows are charged when the statement ends.
    let mut b = msg(0x10, vec![Pack::Value(s(&format!("UNWIND range(1, {rows}) AS x RETURN x"))), map(&[]), map(&[])]);
    b.extend(msg(0x2F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    assert_eq!(read_tag(&mut sock), 0x70, "RUN");
    assert_eq!(read_tag(&mut sock), 0x70, "DISCARD");
    let mut b = msg(0x10, vec![Pack::Value(s("RETURN 1")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    other.write_all(&b).expect("run");
    let (tag, message) = read_message(&mut other);
    tag == 0x7F && message.contains("realm rows")
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_realm_admission_costs_a_statement() {
    let root = Dir(std::env::temp_dir().join(format!("engram-realm-admission-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    let on = serve(
        &root.0.join("on"),
        "realm_statements_per_second = 100000000\nrealm_statement_burst = 100000000\n\
         realm_rows_per_second = 100000\nrealm_rows_burst = 100000\nrealm_concurrent_statements = 64",
    );
    let off = serve(
        &root.0.join("off"),
        "realm_statements_per_second = 0\nrealm_statement_burst = 0\nrealm_rows_per_second = 0\n\
         realm_rows_burst = 0\nrealm_concurrent_statements = 0",
    );
    let names = ["off", "on"];
    let mut socks: Vec<Vec<Stream>> = [off, on]
        .iter()
        .map(|a| (0..CONNECTIONS).map(|i| session(*a, &format!("p{i}"))).collect())
        .collect();
    for s in &mut socks {
        let _ = round(s, PER_ROUND / 4);
    }
    let mut by: Vec<Vec<(f64, f64, f64)>> = vec![Vec::new(), Vec::new()];
    for r in 0..ROUNDS {
        let order: [usize; 2] = if r % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            by[i].push(round(&mut socks[i], PER_ROUND));
        }
    }
    println!(
        "Realm admission over Bolt: RETURN 1 + PULL, {CONNECTIONS} principals of one realm, a connection each, \
         median of {ROUNDS} [range]:"
    );
    for (i, name) in names.iter().enumerate() {
        let (m, mlo, mhi) = median(by[i].iter().map(|x| x.0).collect());
        let (p50, p50lo, p50hi) = median(by[i].iter().map(|x| x.1).collect());
        let (p99, p99lo, p99hi) = median(by[i].iter().map(|x| x.2).collect());
        println!(
            "  realm limits {name:<3}  mean {m:>7.2} µs [{mlo:.2} .. {mhi:.2}]  p50 {p50:>7.1} µs [{p50lo:.1} .. \
             {p50hi:.1}]  p99 {p99:>7.1} µs [{p99lo:.1} .. {p99hi:.1}]"
        );
    }
    let deltas: Vec<f64> = by[1].iter().zip(&by[0]).map(|(on, off)| on.0 - off.0).collect();
    let (d, dlo, dhi) = median(deltas);
    println!("  on - off, mean per statement, per round {d:+.2} µs [{dlo:+.2} .. {dhi:+.2}]");
    drop(socks);
    // Arm identity, both ways.
    assert!(the_realms_rows_refuse(on, 200_000), "the `on` arm did not hold its realm to its rows: it measured nothing");
    assert!(!the_realms_rows_refuse(off, 200_000), "the `off` arm held its realm to its rows");
}
