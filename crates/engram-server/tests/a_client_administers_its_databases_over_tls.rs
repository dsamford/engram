#![allow(clippy::disallowed_methods)]
//! The statements on databases as a client sends them, over TLS and logged
//! on: one is made, listed, stopped, started, closed to writes, opened to
//! them and dropped. And what a server's file says of how many a namespace
//! has, and how many a realm drops in a day, holds the client.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_bolt::client::failure_code;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Client, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A file of the test's own, removed as it ends.
struct Verifier(PathBuf);

impl Drop for Verifier {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A server of namespace 1 of realm 7, whose administrator is tad, on
/// `limits` beside.
fn serve(limits: &str) -> (Verifier, SocketAddr) {
    engram_bolt::server::serve_databases_for_test(true);
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let file = std::env::temp_dir().join(format!(
        "engram-srv-administers-databases-{}-{}.phc",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&file, format!("{phc}\n")).expect("write");
    let text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.local]]\nsubject = \"tad\"\nverifier = 'file:{}'\nrealms = [7]\nroles = [\"tenant_admin:7\", \"reader\"]\n\n\
         {}\n{limits}",
        file.display(),
        pki().tls_section(),
    );
    let security = SecurityConfig::parse(&text).expect("the configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(7), Namespace(1)), cfg);
    });
    (Verifier(file), addr)
}

fn tad(addr: SocketAddr) -> Client {
    engram_test_tls::connect_with_credentials(addr, "tad", "pw").expect("tad logs on")
}

/// `q`, answered: its records, written out.
fn told(c: &mut Client, q: &str) -> String {
    format!("{:?}", c.query(q).unwrap_or_else(|e| panic!("{q}: {e}")))
}

/// The code `q` is refused with, and all that is said of it.
fn refused(c: &mut Client, q: &str) -> (String, String) {
    let e = c.query(q).map(|rows| format!("{rows:?}")).expect_err("a refusal");
    (failure_code(&e).unwrap_or("no code").to_string(), e.to_string())
}

#[test]
fn a_client_makes_lists_stops_starts_closes_and_drops_one() {
    let (_file, addr) = serve("");
    let mut c = tad(addr);
    let made = told(&mut c, "CREATE DATABASE harbor");
    assert!(made.contains("harbor"), "{made}");
    let listed = |c: &mut Client| {
        told(c, "SHOW DATABASES YIELD name, currentStatus, access WHERE name = 'harbor' RETURN currentStatus, access")
    };
    for (q, status, access) in [
        ("STOP DATABASE harbor", "offline", "read-write"),
        ("START DATABASE harbor", "online", "read-write"),
        ("ALTER DATABASE harbor SET ACCESS READ ONLY", "online", "read-only"),
        ("ALTER DATABASE harbor SET ACCESS READ WRITE", "online", "read-write"),
    ] {
        told(&mut c, q);
        // Asked by another session of the server, too.
        for said in [listed(&mut c), listed(&mut tad(addr))] {
            assert!(said.contains(status) && said.contains(access), "after {q} it is listed as {said}");
        }
    }
    told(&mut c, "DROP DATABASE harbor");
    let left = told(&mut c, "SHOW DATABASES");
    assert!(left.contains("neo4j") && !left.contains("harbor"), "a dropped database is listed: {left}");
}

#[test]
fn a_client_is_held_to_what_the_file_says() {
    const FULL: &str = "Neo.ClientError.Database.DatabaseLimitReached";
    let (_file, addr) = serve("[limits]\ndatabases_per_namespace = 2\ndatabase_drops_per_day = 1\n");
    let mut c = tad(addr);
    told(&mut c, "CREATE DATABASE harbor");
    told(&mut c, "CREATE DATABASE quarry");
    let (code, said) = refused(&mut c, "CREATE DATABASE meadow");
    assert_eq!(code, FULL, "a namespace has more databases than the file says: {said}");
    told(&mut c, "DROP DATABASE harbor");
    let (code, said) = refused(&mut c, "DROP DATABASE quarry");
    assert_eq!(code, FULL, "a realm drops more databases in a day than the file says: {said}");
    assert!(told(&mut c, "SHOW DATABASES").contains("quarry"), "a refused drop took the database");
}
