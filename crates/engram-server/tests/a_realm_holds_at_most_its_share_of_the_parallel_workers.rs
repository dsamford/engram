#![allow(clippy::disallowed_methods)]
//! `[limits] realm_parallel_percent` is the share of the query-parallelism
//! width one realm may hold at once while the server serves another (§5.2's
//! concurrency row). Without it the parallel workers are first come, first
//! served across tenants: one tenant's analytical statement takes every
//! one, and another tenant's statements run serially behind it.
//!
//! Set in the file, it is what a statement is given. The same statement, in
//! a realm beside another with a graph open, on a width of four: at 50 its
//! parallel runs are held to two workers, and each run held there is counted
//! (`engram_server_parallel_grants_capped_at_a_realms_share_total`); at 100,
//! no share, none is. This file is its own test binary, so the process-wide
//! width it sets reaches no other test, and its servers run one at a time,
//! so the counter moves for one of them alone.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::PARALLEL_GRANTS_CAPPED_AT_A_REALMS_SHARE as CAPPED;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::pki;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-parallel-share-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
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

/// Realm 1 (the default coordinate) with `alice`, who writes and reads it,
/// and realm 2 with `bob`, who reads it, each realm held to
/// `realm_parallel_percent` of the parallel workers: served over TLS, as a
/// deployment is.
fn serve(secrets: &Secrets, percent: u8) -> SocketAddr {
    let mut text = format!(
        "{}\n\
         [limits]\nrealm_parallel_percent = {percent}\n\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:2\"\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n",
        pki().tls_section()
    );
    for (who, realm, role) in [("alice", 1, "writer"), ("bob", 2, "reader")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"{role}\"]\n",
            secrets.verifier(who)
        ));
    }
    let security = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(60)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A session logged on as `who`, over TLS through the harness, once the
/// server listens.
fn session(addr: SocketAddr, who: &str) -> engram_test_tls::Client {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match engram_test_tls::connect_with_credentials(addr, who, "pw") {
            Ok(c) => return c,
            Err(e) if std::time::Instant::now() >= deadline => panic!("{who} could not log on: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// The statement whose parallel runs are counted: a stage of 2,000 rows,
/// each expanded by one relationship, which the server splits across its
/// workers.
const SPLIT: &str = "MATCH (a:P) WITH a ORDER BY a.i MATCH (a)-[:R]->(b) RETURN count(b)";

/// How many of `SPLIT`'s parallel runs were held at their realm's share, on
/// a server whose realms may each hold `percent` of the workers, with realm
/// 2's graph open beside realm 1's.
fn capped_at(percent: u8) -> u64 {
    let secrets = Secrets::new();
    let addr = serve(&secrets, percent);
    let mut alice = session(addr, "alice");
    alice
        .run("UNWIND range(1, 2000) AS i CREATE (:P {i: i})-[:R]->(:Q {i: i})")
        .expect("alice writes realm 1");
    // A second realm with a graph open: the share applies only while the
    // server serves more than one.
    let mut bob = session(addr, "bob");
    assert_eq!(
        bob.query("MATCH (n) RETURN count(n)").expect("bob reads realm 2"),
        vec![Value::List(vec![Value::Int(0)].into())],
        "realm 2 holds what realm 1 wrote"
    );
    let before = CAPPED.load(Ordering::Relaxed);
    let rows = alice.query(SPLIT).expect("alice's statement");
    let capped = CAPPED.load(Ordering::Relaxed) - before;
    assert_eq!(rows, vec![Value::List(vec![Value::Int(2000)].into())], "the statement's answer at {percent}%");
    capped
}

#[test]
fn a_realm_holds_at_most_the_share_of_the_parallel_workers_the_file_gives_it() {
    // A width of four whatever this machine has: the realm's share at 50% is
    // then two, below what the statement's runs ask for.
    engram_server::set_query_parallelism(4);
    let halved = capped_at(50);
    assert!(
        halved > 0,
        "at realm_parallel_percent = 50, with a second realm's graph open, no parallel run of the statement \
         was held to the realm's two workers of four"
    );
    let unshared = capped_at(100);
    assert_eq!(
        unshared, 0,
        "at realm_parallel_percent = 100, no share, {unshared} parallel run(s) of the statement were held at \
         a realm's share (at 50, {halved} were)"
    );
}
