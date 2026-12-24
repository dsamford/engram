#![allow(clippy::disallowed_methods)]
//! What the authentication pool costs a LOGON (remediation plan §4, RP4: a
//! LOGON's p50 no more than 0.3 ms slower; the statement path unchanged).
//! One binary, two servers in the process, arms interleaved — their order
//! alternating by round — and medians of seven with ranges, each sample the
//! p50 of `LOGONS_PER_SAMPLE` password LOGONs, each on a connection of its
//! own:
//!
//! - **inline**: `auth_threads: 0`, the credential verified on the engine
//!   worker that serves the session, as before the pool;
//! - **pool**: `auth_threads: 2`, the default — handed to an authentication
//!   thread and the verdict sent back to the worker.
//!
//! The account's verifier is stretched with argon2 at its cheapest (64 KiB,
//! one pass), so what is measured is the hand-over and its way back rather
//! than key stretching, which costs the same on either thread.
//!
//! Arm identity is checked both ways on every sample by the server's own
//! counter of LOGONs its authentication threads took
//! (`counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL`): it moves by every
//! LOGON of a pool sample and by none of an inline one. The trace that
//! `sometimes!` writes to is per thread, and the hand-over happens on the
//! server's worker, so a trace installed here would see nothing.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! On a pod, the same comparison is `--auth-threads 0` against the default.
//! Every server here serves TLS, as production does, and every connection
//! reaches it through the shared harness; each LOGON's time starts after its
//! connection's handshakes, so neither arm's figure is the TLS handshake's.
//!
//! `logon_cost_grows_at_most_linearly_with_grants` is the same LOGON against
//! the size of the catalogue (security milestone §8.3, remediation plan V12):
//! three servers in the process whose configurations hold 10, 1,000 and
//! 100,000 grants, sampled as above, and the LOGON at 100,000 held to at most
//! a hundred times (with a tolerance) the LOGON at 1,000. Half of each
//! server's grants are the logging-on account's label reads, so its compile
//! reads every grant and keeps half of them. Each arm is proved to serve its
//! catalogue before anything is timed, both ways: the account's last grant,
//! and no other, reaches a second namespace, so it logs on bound to that
//! namespace and is refused a third that no grant reaches. No statement is
//! run under those grants: a session that sees only some labels holds each
//! statement to a check one level deep per label it may see.
//!
//! # The bearer arm
//!
//! [`what_the_authentication_pool_costs_a_bearer_logon`] is the same
//! comparison with a bearer token: signed ES256 by an OpenID Connect
//! provider stand-in in this process (`engram-oidc`'s, by path), whose key
//! set each server fetches once and caches. The token is one of the
//! operator's organisation (`admin_orgs`) holding a server role, so it logs
//! on bound to no tenant's realm. Its LOGONs are a token's: no other
//! authenticator takes the scheme, and the stand-in's key set was fetched.
//!
//! A token's payload is read unverified twice before its signature is
//! checked: for the login throttle's claim (`Authenticator::claimed`) and to
//! choose its issuer (`claimed_issuer`). What one such read costs is timed
//! there as the authenticator makes it — the payload split out, decoded from
//! base64 and parsed as JSON — beside the bearer LOGON's p50, to say whether
//! carrying the claims from the first read to the second would pay.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};
use issuer::MockIssuer;
use serde_json::json;

const ROUNDS: usize = 7;
const LOGONS_PER_SAMPLE: usize = 200;
const WARMUP: usize = 50;

/// One test at a time: the arm identity reads the process's count of LOGONs
/// the authentication pools took, which every test's servers move.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A directory for the local account's verifier, removed on drop.
struct Secrets(PathBuf);

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server with one local reader of realm 1, `alice`, whose credentials
/// `auth_threads` threads verify — on the engine worker, for `0`.
fn serve(auth_threads: usize, secrets: &Secrets) -> SocketAddr {
    serve_tokens(auth_threads, secrets, "")
}

/// [`serve`], its configuration with `oidc` added. Both serve the harness's
/// TLS.
fn serve_tokens(auth_threads: usize, secrets: &Secrets, oidc: &str) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = secrets.0.join(format!("alice-{auth_threads}.phc"));
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_per_source = 64\nbootstrap_minutes = 0\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"file:{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n{oidc}\n\
         {}",
        verifier.display().to_string().replace('\\', "/"),
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: 1,
        auth_threads,
        security: Some(Arc::new(sec)),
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

fn map(pairs: &[(&str, &str)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| ((*k).to_string(), Value::Str((*v).into()))).collect(),
    ))
}

/// The next message's tag.
fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A TLS session with the server at `addr`, its certificate verified.
fn connect(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => {
                s.set_nodelay(true).expect("nodelay");
                s.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
                return s;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    }
}

/// One LOGON on a fresh connection: how long from sending it to its
/// SUCCESS. The connection is closed, and its close seen, before returning,
/// so the next LOGON finds nothing of it held.
fn one_logon(addr: SocketAddr, logon: &[u8]) -> Duration {
    let mut sock = connect(addr);
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), 0x70, "HELLO");
    let started = Instant::now();
    sock.write_all(logon).expect("logon");
    assert_eq!(read_tag(&mut sock), 0x70, "LOGON");
    let took = started.elapsed();
    sock.write_all(&msg(0x02, Vec::new())).expect("goodbye");
    let mut rest = [0u8; 64];
    while matches!(sock.read(&mut rest), Ok(n) if n > 0) {}
    took
}

/// The p50 of a sample, in microseconds, and how far the pool's counter
/// moved while it ran.
fn sample(addr: SocketAddr, logon: &[u8], n: usize) -> (f64, u64) {
    let before = LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL.load(Ordering::Relaxed);
    let mut us: Vec<f64> = (0..n).map(|_| one_logon(addr, logon).as_secs_f64() * 1e6).collect();
    let moved = LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL.load(Ordering::Relaxed) - before;
    us.sort_by(|a, b| a.total_cmp(b));
    (us[us.len() / 2], moved)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_authentication_pool_costs_a_logon() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = Secrets(std::env::temp_dir().join(format!("engram-rp4-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&secrets.0);
    std::fs::create_dir_all(&secrets.0).expect("dir");
    let arms = [("inline", serve(0, &secrets)), ("pool", serve(2, &secrets))];
    let logon = msg(0x6A, vec![map(&[("scheme", "basic"), ("principal", "alice"), ("credentials", "pw")])]);
    for (_, addr) in arms {
        let _ = sample(addr, &logon, WARMUP);
    }
    let mut p50s = [Vec::new(), Vec::new()];
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for arm in order {
            let (name, addr) = arms[arm];
            let (p50, moved) = sample(addr, &logon, LOGONS_PER_SAMPLE);
            // Arm identity, both ways: the pool took every LOGON of a pool
            // sample, and none of an inline one.
            let expected = if arm == 1 { LOGONS_PER_SAMPLE as u64 } else { 0 };
            assert_eq!(moved, expected, "round {round}, arm {name}: the pool took {moved} LOGONs");
            p50s[arm].push(p50);
        }
    }
    let (inline, inline_lo, inline_hi) = median(p50s[0].clone());
    let (pool, pool_lo, pool_hi) = median(p50s[1].clone());
    let deltas: Vec<f64> = p50s[1].iter().zip(&p50s[0]).map(|(p, i)| p - i).collect();
    let (delta, delta_lo, delta_hi) = median(deltas);
    println!("RP4 — LOGON p50 over {LOGONS_PER_SAMPLE} LOGONs a sample, median of {ROUNDS} [range]:");
    println!("  inline (auth_threads 0): {inline:>8.1} us [{inline_lo:.1} .. {inline_hi:.1}]");
    println!("  pool   (auth_threads 2): {pool:>8.1} us [{pool_lo:.1} .. {pool_hi:.1}]");
    println!("  pool - inline, per round: {delta:>+8.1} us [{delta_lo:+.1} .. {delta_hi:+.1}]  (budget +300 us)");
}

/// The audience the stand-in's tokens are for, and the operator's
/// organisation, whose tokens may hold a server role.
const AUD: &str = "engram";
/// Where a token carries the roles of [`AUD`], the project: its own claim,
/// which the server reads by default.
const ROLES: &str = "urn:zitadel:iam:org:project:engram:roles";
const OPERATOR: &str = "org-operator";

/// A token `idp` signs for `bea` of the operator's organisation, holding the
/// server role `auditor`, good for an hour.
fn token(idp: &MockIssuer) -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    idp.token(&json!({
        "iss": idp.issuer(),
        "sub": "bea",
        "aud": [AUD],
        "iat": t,
        "exp": t + 3_600,
        "urn:zitadel:iam:user:resourceowner:id": OPERATOR,
        ROLES: { "auditor": { OPERATOR: format!("{OPERATOR}.example") } },
    }))
}

/// One unverified read of `token`'s payload, as the authenticator makes it:
/// the median of seven, each the mean over 10,000 reads, in µs, with its
/// range.
fn payload_read(token: &str) -> (f64, f64, f64) {
    let read = |t: &str| -> Option<serde_json::Value> {
        let payload = t.split('.').nth(1)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
        serde_json::from_slice(&bytes).ok()
    };
    assert!(read(token).is_some_and(|c| c["sub"] == "bea"), "the token's payload did not read");
    let mut us = Vec::new();
    for _ in 0..ROUNDS {
        let t = Instant::now();
        for _ in 0..10_000 {
            std::hint::black_box(read(std::hint::black_box(token)));
        }
        us.push(t.elapsed().as_secs_f64() * 1e6 / 10_000.0);
    }
    median(us)
}

/// The module docs' bearer arm: [`what_the_authentication_pool_costs_a_logon`]
/// with a token, and what one unverified read of its payload costs beside it.
#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_authentication_pool_costs_a_bearer_logon() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = Secrets(std::env::temp_dir().join(format!("engram-rp4-bearer-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&secrets.0);
    std::fs::create_dir_all(&secrets.0).expect("dir");
    let idp = MockIssuer::start();
    let oidc = format!(
        "\n[[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\nadmin_orgs = [\"{OPERATOR}\"]\n",
        idp.issuer()
    );
    let arms = [("inline", serve_tokens(0, &secrets, &oidc)), ("pool", serve_tokens(2, &secrets, &oidc))];
    let token = token(&idp);
    let logon = msg(0x6A, vec![map(&[("scheme", "bearer"), ("credentials", &token)])]);
    for (_, addr) in arms {
        let _ = sample(addr, &logon, WARMUP);
    }
    let mut p50s = [Vec::new(), Vec::new()];
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for arm in order {
            let (name, addr) = arms[arm];
            let (p50, moved) = sample(addr, &logon, LOGONS_PER_SAMPLE);
            // Arm identity, both ways, as the password arm's.
            let expected = if arm == 1 { LOGONS_PER_SAMPLE as u64 } else { 0 };
            assert_eq!(moved, expected, "round {round}, arm {name}: the pool took {moved} bearer LOGONs");
            p50s[arm].push(p50);
        }
    }
    assert!(idp.jwks_fetches() >= 1, "the servers never fetched the provider's key set");
    let (inline, inline_lo, inline_hi) = median(p50s[0].clone());
    let (pool, pool_lo, pool_hi) = median(p50s[1].clone());
    let deltas: Vec<f64> = p50s[1].iter().zip(&p50s[0]).map(|(p, i)| p - i).collect();
    let (delta, delta_lo, delta_hi) = median(deltas);
    let (read, read_lo, read_hi) = payload_read(&token);
    println!("RP4 — bearer LOGON p50 over {LOGONS_PER_SAMPLE} LOGONs a sample, median of {ROUNDS} [range]:");
    println!("  inline (auth_threads 0): {inline:>8.1} us [{inline_lo:.1} .. {inline_hi:.1}]");
    println!("  pool   (auth_threads 2): {pool:>8.1} us [{pool_lo:.1} .. {pool_hi:.1}]");
    println!("  pool - inline, per round: {delta:>+8.1} us [{delta_lo:+.1} .. {delta_hi:+.1}]  (budget +300 us)");
    println!(
        "  one unverified read of the token's payload: {read:.2} us [{read_lo:.2} .. {read_hi:.2}], \
         {:.2}% of the inline LOGON's p50; a LOGON makes two before the signature is checked",
        100.0 * read / inline
    );
}

/// The catalogue sizes `logon_cost_grows_at_most_linearly_with_grants`
/// serves, in grants.
const GRANT_ARMS: [usize; 3] = [10, 1_000, 100_000];
/// How far past linear the LOGON at 100,000 grants may go against the one
/// at 1,000: the same as the compile's own bound in `engram-authz`.
const GRANT_TOLERANCE: f64 = 3.0;
/// LOGONs a sample, at each catalogue size: fewer in a debug build, whose
/// compile at 100,000 grants takes a tenth of a second.
const GRANT_LOGONS: usize = if cfg!(debug_assertions) { 10 } else { 100 };

/// A server whose configuration holds `n` grants, and how long its
/// configuration took to parse: half of them `reader`'s, which `alice` holds
/// — label reads in graph 1/1, and the last a label read in graph 1/2 — and
/// the rest other tenants', ten to a role, each role in a realm of its own.
/// Graph 1/3 is declared, and no grant reaches it. It serves the harness's
/// TLS.
fn serve_grants(n: usize, secrets: &Secrets) -> (SocketAddr, Duration) {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = secrets.0.join(format!("grants-{n}.phc"));
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let file = verifier.display().to_string().replace('\\', "/");
    let own = n / 2;
    let others = n - own;
    let mut t = String::from("[auth]\nunauthenticated_per_source = 64\nbootstrap_minutes = 0\n\n");
    t.push_str(&format!(
        "[[auth.local]]\nsubject = \"alice\"\nverifier = \"file:{file}\"\nrealms = [1]\nroles = [\"reader\"]\n\n"
    ));
    t.push_str("[[auth.role]]\nname = \"reader\"\n\n");
    for r in 0..others.div_ceil(10) {
        t.push_str(&format!("[[auth.role]]\nname = \"tenant{}\"\nrealm = {}\n\n", r + 2, r + 2));
    }
    for ns in [2, 3] {
        t.push_str(&format!("[[namespace]]\nrealm = 1\nnamespace = {ns}\n\n"));
    }
    let grant = |t: &mut String, role: &str, action: &str, resource: &str| {
        t.push_str(&format!("[[auth.grant]]\nrole = \"{role}\"\naction = \"{action}\"\nresource = \"{resource}\"\n\n"));
    };
    for i in 0..own - 1 {
        grant(&mut t, "reader", "read", &format!("label:1/1/Own{i}"));
    }
    grant(&mut t, "reader", "read", "label:1/2/Last");
    for i in 0..others {
        let r = i / 10 + 2;
        grant(&mut t, &format!("tenant{r}"), "read", &format!("label:{r}/1/L{}", i % 10));
    }
    t.push_str(&pki().tls_section());
    let parsing = Instant::now();
    let sec = SecurityConfig::parse(&t).expect("parses");
    let parsed = parsing.elapsed();
    assert_eq!(sec.auth.grants.len(), n, "the configuration holds {n} grants");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: 1,
        security: Some(Arc::new(sec)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    (addr, parsed)
}

/// One LOGON on a fresh connection, as [`one_logon`] times it, refused by
/// name when its reply has not come within `within`.
fn logon_within(addr: SocketAddr, logon: &[u8], within: Duration) -> Result<Duration, String> {
    let mut sock = connect(addr);
    sock.set_read_timeout(Some(within)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), 0x70, "HELLO");
    let started = Instant::now();
    sock.write_all(logon).expect("logon");
    let mut h = [0u8; 2];
    if sock.read_exact(&mut h).is_err() {
        return Err(format!("no reply to the LOGON within {within:?}"));
    }
    let took = started.elapsed();
    let mut payload = Vec::new();
    let mut size = u16::from_be_bytes(h) as usize;
    while size > 0 {
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
        sock.read_exact(&mut h).expect("a chunk header");
        size = u16::from_be_bytes(h) as usize;
    }
    let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
        panic!("an undecodable LOGON reply");
    };
    assert_eq!(tag, 0x70, "LOGON");
    sock.write_all(&msg(0x02, Vec::new())).expect("goodbye");
    let mut rest = [0u8; 64];
    while matches!(sock.read(&mut rest), Ok(n) if n > 0) {}
    Ok(took)
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn logon_cost_grows_at_most_linearly_with_grants() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = Secrets(std::env::temp_dir().join(format!("engram-v12-grants-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&secrets.0);
    std::fs::create_dir_all(&secrets.0).expect("dir");
    let arms: Vec<(usize, SocketAddr)> = GRANT_ARMS
        .iter()
        .map(|&n| {
            let (addr, parsed) = serve_grants(n, &secrets);
            println!("  a configuration of {n} grants parsed, and its policy built, in {:.1} ms", parsed.as_secs_f64() * 1e3);
            (n, addr)
        })
        .collect();
    // Arm identity, both ways: alice's last grant, and only it, reaches graph
    // 1/2, so she logs on bound to it; no grant reaches 1/3, and she is
    // refused it. A server that compiled less of its catalogue, or let a
    // session reach a graph none of it grants, answers otherwise.
    let alice = engram_bolt::client::Logon::Basic {
        principal: "alice",
        password: "pw",
    };
    for &(n, addr) in &arms {
        let bound = |ns: u32| engram_test_tls::connect_in(addr, alice, ns);
        if let Err(e) = bound(2) {
            panic!("{n} grants: alice did not log on bound to graph 1/2, which her last grant reaches: {e}");
        }
        assert!(bound(3).is_err(), "{n} grants: alice was bound to graph 1/3, which no grant reaches");
    }
    let logon = msg(0x6A, vec![map(&[("scheme", "basic"), ("principal", "alice"), ("credentials", "pw")])]);
    for &(_, addr) in &arms {
        let _ = sample(addr, &logon, GRANT_LOGONS.min(10));
    }
    // The time a LOGON at 100,000 grants may take: from the one at 1,000,
    // growing at most linearly, with room for the host.
    let (p50_1k, _) = sample(arms[1].1, &logon, GRANT_LOGONS);
    let within = Duration::from_secs_f64(p50_1k * 1e-6 * 100.0 * (1.0 + GRANT_TOLERANCE)) * 4 + Duration::from_secs(2);
    let mut p50s: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
    for round in 0..ROUNDS {
        // The arm that goes first rotates round by round.
        for k in 0..arms.len() {
            let i = (k + round) % arms.len();
            let (n, addr) = arms[i];
            let mut us: Vec<f64> = (0..GRANT_LOGONS)
                .map(|_| match logon_within(addr, &logon, within) {
                    Ok(took) => took.as_secs_f64() * 1e6,
                    Err(why) => panic!(
                        "round {round}, {n} grants: {why}, the time a LOGON growing at most linearly with its grants \
                         may take: it grows faster than its grants"
                    ),
                })
                .collect();
            us.sort_by(|a, b| a.total_cmp(b));
            p50s[i].push(us[us.len() / 2]);
        }
    }
    println!(
        "V12 — LOGON p50 against the grants in the catalogue, over {GRANT_LOGONS} LOGONs a sample, median of {ROUNDS} \
         [range], arms rotating:"
    );
    let medians: Vec<f64> = arms
        .iter()
        .zip(&p50s)
        .map(|(&(n, _), v)| {
            let (m, lo, hi) = median(v.clone());
            println!("  {n:>7} grants: {m:>9.1} us [{lo:.1} .. {hi:.1}]");
            m
        })
        .collect();
    let ratio = medians[2] / medians[1];
    let most = 100.0 * (1.0 + GRANT_TOLERANCE);
    let per_grant_ns = (medians[2] - medians[1]) * 1e3 / (GRANT_ARMS[2] - GRANT_ARMS[1]) as f64;
    println!(
        "  100,000 grants against 1,000: {ratio:.1} times (at most {most:.0}); each grant past 1,000 adds {per_grant_ns:.1} ns \
         to a LOGON"
    );
    assert!(
        ratio <= most,
        "a LOGON took {ratio:.1} times as long at 100,000 grants as at 1,000, past the {most:.0} that growing at most \
         linearly allows: it grows faster than its grants"
    );
}
