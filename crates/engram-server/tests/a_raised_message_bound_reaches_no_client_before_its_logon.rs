#![allow(clippy::disallowed_methods)]
//! The largest message a client may send, raised (ledger L-2632): a client
//! that has logged on sends one past the 64 MiB it was held to, a node of
//! 100 MiB written and read back whole among them, and one that has not is held to 64 KiB as before, whatever the bound says. Over a real
//! socket against a started server.

use std::io::Write;
use std::sync::Arc;

use engram_bolt::{MAX_MESSAGE_BYTES, PREAUTH_MAX_MESSAGE_BYTES, Pack};
use engram_cypher::Value;
use engram_server::ServerConfig;

/// The started server and its clients.
#[path = "support/hostile_socket.rs"]
mod socket;

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

use socket::*;

/// What `RETURN size($t)` sends for a text of `bytes`.
fn sized(bytes: usize) -> Vec<u8> {
    let mut b = msg(0x10, vec![Pack::Value(s("RETURN size($t) AS n")), map(&[("t", s(&"x".repeat(bytes)))]), map(&[])]);
    b.extend(pull());
    b
}

#[test]
fn a_raised_message_bound_reaches_a_client_that_has_logged_on_and_no_other() {
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let past = MAX_MESSAGE_BYTES + (1 << 20);

    // As a server starts without the setting: 64 MiB, and a byte count past
    // it drops the connection.
    let held = serve(config(&secrets, "", ""));
    let before = drops();
    let mut alice = log_on(held.addr, "alice");
    send(&mut alice, &sized(past));
    assert_eq!(next(&mut alice), Answer::Closed, "a message past 64 MiB was answered");
    refused_at_the_wire(before, &format!("larger than {MAX_MESSAGE_BYTES} bytes"), "a message past the default bound");
    drop(held);

    let writer = format!(
        "[[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"bob\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\", \"writer\"]\n",
        secrets.verifier("bob")
    );
    // Secured with the harness's [tls], as `serve_with` secures every
    // configuration it is handed.
    let cfg = ServerConfig {
        max_message_bytes: 2 * MAX_MESSAGE_BYTES,
        security: Some(Arc::new(config(&secrets, "", &writer))),
        ..ServerConfig::default()
    };
    let raised = serve_with(config(&secrets, "", &writer), cfg);
    let mut alice = log_on(raised.addr, "alice");
    alice.write_all(&sized(past)).expect("a message under the raised bound");
    assert_eq!(the_record(&exchange(&mut alice)), [Value::Int(past as i64)], "a message under the raised bound was not answered");

    // A node larger than the default bound is written in one message, two
    // properties of 50 MiB, and both are read back whole.
    let mut bob = log_on(raised.addr, "bob");
    let (left, right) = ("l".repeat(50 << 20), "r".repeat(50 << 20));
    let mut b = msg(
        0x10,
        vec![
            Pack::Value(s("CREATE (n:Wide {l: $l, r: $r}) RETURN count(n) AS n")),
            map(&[("l", s(&left)), ("r", s(&right))]),
            map(&[]),
        ],
    );
    b.extend(pull());
    bob.write_all(&b).expect("a node of 100 MiB");
    assert_eq!(the_record(&exchange(&mut bob)), [Value::Int(1)], "a node of 100 MiB was not written in one message");
    let read = the_record(&run(&mut bob, "MATCH (n:Wide) RETURN n.l AS l, n.r AS r"));
    assert!(read == [s(&left), s(&right)], "a node of 100 MiB was not read back as it was written");

    // Before its LOGON a client is held to 64 KiB all the same.
    let before = drops();
    let mut stranger = hello(raised.addr);
    let credential = "a".repeat(2 * PREAUTH_MAX_MESSAGE_BYTES);
    send(&mut stranger, &msg(0x6A, vec![map(&[("scheme", s("bearer")), ("principal", s("")), ("credentials", s(&credential))])]));
    assert_eq!(next(&mut stranger), Answer::Closed, "a message past 64 KiB before LOGON was answered");
    refused_at_the_wire(
        before,
        &format!("larger than {PREAUTH_MAX_MESSAGE_BYTES} bytes before authentication"),
        "a message before LOGON under the raised bound",
    );
}
