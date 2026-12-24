#![allow(clippy::disallowed_methods)]
//! An embedded database that governs a memory ceiling names its statements
//! with their age (ledger L-2105).
//!
//! The memory lines name each statement in flight, result held and
//! transaction open by its connection, with how long it has run or when it
//! was made: `running <n> s`, `made <n> s ago`. A Bolt session stamps a
//! statement's name with the wall clock the server registers, and only the
//! server binary's `main` registered it, so a program embedding the database
//! — the library, a `Host` started in-process — governed its ceiling and
//! named its statements with no age. The governor registers it as it starts.
//! A process of its own: the clock is registered once for the process, and
//! nothing here may register it but the governor.

use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_graph::stmt_memory::HolderKind;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;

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

/// The process's memory as the governor reads it here: nothing to speak of.
fn read() -> Option<usize> {
    Some(64 << 20)
}

/// AN EMBEDDED DATABASE NAMES A RUNNING STATEMENT WITH ITS AGE. A database
/// started in-process, its ceiling governed as an embedding governs it, runs
/// a statement that runs until it is stopped: its name on its meter carries
/// the time it began, which the lines read as `running <n> s`, where it
/// carried none.
#[test]
fn an_embedded_database_names_a_running_statement_with_its_age() {
    let mut cfg = ServerConfig::default();
    engram_server::govern_memory_reading(&mut cfg, Some(64 << 30), read);
    assert!(!cfg.memory_ceiling_unenforced, "the fixture: the ceiling is governed");
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("the database starts");
    let c = host.connect().expect("an in-process connection");
    for bytes in [
        DRIVER_HANDSHAKE.to_vec(),
        msg(0x01, vec![map(&[("user_agent", Value::Str("embedded-age-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        c.send(bytes).expect("sent");
        assert!(!c.recv_timeout(Duration::from_secs(60)).expect("answered").is_empty());
    }
    // A hundred million rows, none kept: it runs until it is stopped.
    let long = "UNWIND range(1, 10000) AS a UNWIND range(1, 10000) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n";
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(long.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    c.send(bytes).expect("run and pull");
    let until = Instant::now() + Duration::from_secs(30);
    let mut named = None;
    while named.is_none() && Instant::now() < until {
        named = engram_graph::stmt_memory::named_holders().into_iter().find(|h| {
            h.look.kind == HolderKind::Statement && h.name.as_ref().is_some_and(|n| &*n.text == long)
        });
        if named.is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let named = named.expect("the running statement is named on its meter");
    let _ = engram_graph::stmt_memory::stop(named.look.id);
    let _ = c.recv_timeout(Duration::from_secs(60));
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    assert!(report.still_running.is_empty(), "the database did not stop: {report:?}");
    let began = named.name.as_ref().map_or(0, |n| n.began_ms);
    assert!(
        began > 0,
        "an embedded database named its running statement with no start time: its memory lines say no age"
    );
}
