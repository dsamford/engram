#![allow(clippy::disallowed_methods)]
//! `engram_server_parallel_grants_capped_at_a_realms_share_total` counts the
//! parallel runs `[limits] realm_parallel_percent` held at their realm's
//! share. It also counted every run its realm's own statements had left short
//! of slots — on a server with no share at all, at 100, where the cap is the
//! whole query-parallelism width and only the realm's other statements stood
//! in the way. A tenancy measurement read that counter as the share at work,
//! and refused a heavier neighbour by it.
//!
//! At 100, with a second realm's graph open, several of one realm's sessions
//! run the same split statement at once on a width of four: the realm's own
//! statements hold the slots a later run asks for, and none of it is counted
//! as the share's cap. It is counted apart
//! (`engram_server_parallel_grants_short_of_their_realms_own_slots_total`),
//! which is also what shows the runs did meet each other. This file is its own test binary, so the process-wide
//! width it sets reaches no other test, and it starts one server.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::PARALLEL_GRANTS_CAPPED_AT_A_REALMS_SHARE as CAPPED;
use engram_server::counters::PARALLEL_GRANTS_SHORT_OF_THEIR_REALMS_OWN_SLOTS as SHORT;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::pki;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-share-off-{}-{}",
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

/// Realm 1 with `alice`, who writes and reads it, and realm 2 with `bob`,
/// who reads it, on a server with no share (`realm_parallel_percent = 100`),
/// served over TLS, as a deployment is.
fn serve(secrets: &Secrets) -> SocketAddr {
    let mut text = format!(
        "{}\n\
         [limits]\nrealm_parallel_percent = 100\n\n\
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

/// A stage of 4,000 rows, each expanded by one relationship, which the
/// server splits across its workers.
const SPLIT: &str = "MATCH (a:P) WITH a ORDER BY a.i MATCH (a)-[:R]->(b) RETURN count(b)";

/// Sessions of realm 1 running `SPLIT` at once, and how often each runs it.
const SESSIONS: usize = 6;
const RUNS: usize = 8;

#[test]
fn a_share_off_server_never_fires_the_realm_shares_counter() {
    engram_server::set_query_parallelism(4);
    let secrets = Secrets::new();
    let addr = serve(&secrets);
    let mut alice = session(addr, "alice");
    alice
        .run("UNWIND range(1, 4000) AS i CREATE (:P {i: i})-[:R]->(:Q {i: i})")
        .expect("alice writes realm 1");
    // A second realm with a graph open, as a share would need.
    let mut bob = session(addr, "bob");
    assert_eq!(
        bob.query("MATCH (n) RETURN count(n)").expect("bob reads realm 2"),
        vec![Value::List(vec![Value::Int(0)].into())],
        "realm 2 holds what realm 1 wrote"
    );
    let (before, short_before) = (CAPPED.load(Ordering::Relaxed), SHORT.load(Ordering::Relaxed));
    let barrier = std::sync::Barrier::new(SESSIONS);
    std::thread::scope(|s| {
        for _ in 0..SESSIONS {
            let barrier = &barrier;
            s.spawn(move || {
                let mut a = session(addr, "alice");
                barrier.wait();
                for _ in 0..RUNS {
                    let rows = a.query(SPLIT).expect("alice's statement");
                    assert_eq!(rows, vec![Value::List(vec![Value::Int(4000)].into())], "the statement's answer");
                }
            });
        }
    });
    let capped = CAPPED.load(Ordering::Relaxed) - before;
    let short = SHORT.load(Ordering::Relaxed) - short_before;
    // That the runs met each other, counted under either name: a server that
    // counted them as held at the share meets this, and fails below for it.
    assert!(
        capped + short > 0,
        "no parallel run of the realm's {SESSIONS} sessions was left short of slots at all, so this proves nothing"
    );
    assert_eq!(
        capped, 0,
        "at realm_parallel_percent = 100, no share, {capped} parallel run(s) of one realm's statements were \
         counted as held at its share, where only its own statements held the slots ({short} counted as such)"
    );
}
