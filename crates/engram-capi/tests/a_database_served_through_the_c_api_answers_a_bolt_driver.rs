//! A database served over Bolt through the C ABI answers a driver, on the
//! same graph the caller's own sessions see — and an open port has to be
//! asked for.
//!
//! # What this guards
//!
//! * **One database, two ways in.** What a driver writes over the socket, a
//!   session opened through the C ABI reads, and the other way round. A
//!   listener that served a second engine beside the embedded one would
//!   pass every test that used only one side.
//! * **An open port is refused unless the flags say so.** A database that
//!   authenticates nobody, served, is every statement to anyone who can
//!   reach the port. Through C the "say so" is two bits of an integer, and
//!   an integer has a default — zero — which must mean "accept nothing".
//! * **Stopping a listener stops that listener.** Its port is free and its
//!   clients are gone; the database and its sessions never noticed; and
//!   freeing the handle is not what stopped it.
//!
//! The listener serves TLS, as production's does: the database is opened
//! with the test authority's `[tls]` (`crates/engram-test-tls`), given
//! through the C ABI as `security.toml`. The driver is the workspace's own
//! Bolt client, speaking the protocol a real driver speaks, over a TLS
//! session through the test harness, which verifies the certificate the
//! listener presents.

#![allow(unsafe_code)]

mod common;

use std::net::TcpListener;
use std::ptr;
use std::time::Duration;

use common::*;
use engram_cypher::Value;
use engram_test_tls::{connect, nothing_listens_at};

fn serve_on(db: u64, address: &str, flags: u32) -> Result<u64, Failure> {
    let mut server = 0u64;
    // SAFETY: the address is a live `&str`, and `server` is a local.
    checked(|e| unsafe { engram_database_serve(db, address.as_ptr(), address.len(), flags, &mut server, e) })
        .map(|()| server)
}

fn accepting(server: u64) -> bool {
    let mut accepting = -1i32;
    // SAFETY: `accepting` is a local.
    checked(|e| unsafe { engram_server_accepting(server, &mut accepting, e) }).expect("a server");
    accepting == 1
}

fn first_int(rows: &[Value]) -> Option<i64> {
    match rows.first()? {
        Value::Int(n) => Some(*n),
        Value::List(row) => match row.first()? {
            Value::Int(n) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn a_database_served_through_the_c_api_answers_a_bolt_driver() {
    let db = open_memory_over_tls();
    let s = session(db).expect("a session");

    // Nothing accepted: a database that authenticates nobody is not served.
    let refused = serve_on(db, "127.0.0.1:0", 0).expect_err("nobody asked for an open port");
    assert_eq!(refused.code, code(ErrorCode::NotOffered));
    assert!(refused.message.contains("authenticates nobody"), "{}", refused.message);
    // Off loopback it has to be said twice.
    let refused =
        serve_on(db, "0.0.0.0:0", ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect_err("reachable from other machines");
    assert_eq!(refused.code, code(ErrorCode::NotOffered));
    // A flag the call does not know is refused, not ignored.
    let refused = serve_on(db, "127.0.0.1:0", 0x100).expect_err("an unknown flag");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    // And an address that is not one.
    let refused = serve_on(db, "not an address", ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect_err("no such address");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{refused:?}");
    assert!(refused.message.contains("address"), "{}", refused.message);
    assert_eq!(live_handles(), 2, "a refused serve left a handle behind");

    // Served.
    let (server, address) = serve(db, ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect("the database is served");
    assert!(address.starts_with("127.0.0.1:"), "{address}");
    assert!(!address.ends_with(":0"), "the address is the one that was bound: {address}");
    assert!(accepting(server));

    // One graph: the driver writes, the session reads; and the reverse.
    let mut driver = connect(address.as_str()).expect("a driver connects");
    driver.run("CREATE (:Shared {by: 'driver'})").expect("the driver writes");
    exec(s, "CREATE (:Shared {by: 'session'})").expect("the session writes");
    assert_eq!(count(s, "MATCH (n:Shared) RETURN count(n)"), 2, "the session sees the driver's write");
    assert_eq!(
        first_int(&driver.query("MATCH (n:Shared) RETURN count(n)").expect("the driver reads")),
        Some(2),
        "the driver sees the session's write"
    );

    // A second listener on the same database; stopping the first leaves it.
    let (second, second_address) = serve(db, ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect("a second listener");
    assert_ne!(address, second_address);

    let mut stopped = -1i32;
    // SAFETY: `stopped` is a local.
    checked(|e| unsafe { engram_server_shutdown(server, 5_000, &mut stopped, e) }).expect("a shutdown");
    assert_eq!(stopped, 1, "the listener stopped within its time");
    assert!(!accepting(server));
    let socket: std::net::SocketAddr = address.parse().expect("an address");
    assert!(nothing_listens_at(socket, Duration::from_millis(500)), "nothing listens there any more");
    assert!(TcpListener::bind(socket).is_ok(), "the port is free");
    assert!(driver.query("RETURN 1").is_err(), "its client was disconnected");

    // The database never noticed, and nor did the other listener.
    assert_eq!(count(s, "MATCH (n:Shared) RETURN count(n)"), 2);
    assert!(accepting(second));
    let mut other = connect(second_address.as_str()).expect("the second listener still accepts");
    assert_eq!(first_int(&other.query("MATCH (n:Shared) RETURN count(n)").expect("reads")), Some(2));

    // Freeing a server's handle does not stop its listener.
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_server_free(second) }, 0);
    assert_eq!(
        first_int(&other.query("RETURN 7").expect("the listener outlived its handle")),
        Some(7),
        "freeing the handle stopped the listener"
    );
    let mut late = connect(second_address.as_str()).expect("and still accepts");
    assert_eq!(first_int(&late.query("RETURN 8").expect("reads")), Some(8));

    // The address is the server's until ITS handle is freed: the first
    // one's is still readable after its shutdown.
    // SAFETY: the out-pointers are `text_of`'s locals.
    let still = text_of(|at, len| unsafe { engram_server_address(server, at, len, ptr::null_mut()) });
    assert_eq!(still.as_deref(), Ok(address.as_str()));
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_server_free(server) }, 0);

    // Closing the database stops what is left.
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    let socket: std::net::SocketAddr = second_address.parse().expect("an address");
    assert!(
        nothing_listens_at(socket, Duration::from_millis(500)),
        "closing the database stops its listeners"
    );
    assert_eq!(live_handles(), 0);
}
