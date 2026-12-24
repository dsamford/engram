// Real sockets, a real audit trail and a real clock: what is pinned is the
// order replies reach a client while a reply before them waits for its
// audit record on another thread.
#![allow(clippy::disallowed_methods)]
//! A reply that needs nothing goes to its connection at once, though a
//! reply its worker produced before it still waits for an audit record on
//! the audit-release thread: the connection's own order puts it after that
//! one (`ReplyTo`, `InOrder`). Without group commit a worker with a hold
//! out once sent every later reply by the release thread too, which cost a
//! thread hop and kept nothing in order that the connection's order does
//! not.
//!
//! Pinned here, on one worker without group commit, so every turn is the
//! same worker's and the second runs while the first's hold is out: a
//! session sends a read of an audited column — whose reply waits for its
//! record — and, in a separate write, a plain read, many times over, and
//! reads every reply in the order sent; and a session that says GOODBYE
//! behind an audited read is answered whole before it is closed, its close
//! marker after the held reply.

#[path = "support/audit_wire.rs"]
mod audit_wire;

use std::io::{Read, Write};

use audit_wire::{AUDITED, Dirs, PLAIN, config, seed, serve_on, session};
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::Stream;

const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const GOODBYE: u8 = 0x02;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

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

/// RUN `q` and PULL all, as one write.
fn run(q: &str) -> Vec<u8> {
    let mut b = msg(RUN, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    b
}

/// The next message, or `None` once the connection is closed.
fn read_one(sock: &mut Stream) -> Option<(u8, Vec<Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// The one row `q`'s replies carry, read in order: SUCCESS, the record,
/// SUCCESS.
fn answered(sock: &mut Stream, q: &str) -> Vec<Value> {
    let tags = |m: Option<(u8, Vec<Value>)>| m.unwrap_or_else(|| panic!("{q}: the connection closed"));
    let (t, f) = tags(read_one(sock));
    assert_eq!(t, SUCCESS, "{q}: its RUN: {f:?}");
    let (t, f) = tags(read_one(sock));
    assert_eq!(t, RECORD, "{q}: its record, in its place: {f:?}");
    let row = match f.into_iter().next() {
        Some(Value::List(l)) => l.to_vec(),
        other => panic!("{q}: a record of {other:?}"),
    };
    let (t, f) = tags(read_one(sock));
    assert_eq!(t, SUCCESS, "{q}: its PULL: {f:?}");
    row
}

#[test]
fn replies_keep_their_order_beside_a_workers_audit_hold() {
    let d = Dirs::new("order");
    let addr = serve_on(config(&d, &[]), 1, false);
    seed(addr);
    let mut alice = session(addr, "alice");
    for round in 0..50 {
        alice.write_all(&run(AUDITED)).expect("the audited read");
        alice.write_all(&run(PLAIN)).expect("the plain read");
        assert_eq!(answered(&mut alice, AUDITED), vec![Value::Int(1003)], "round {round}");
        assert_eq!(answered(&mut alice, PLAIN), vec![Value::Str("p3".into())], "round {round}");
    }

    // GOODBYE behind a reply held for its record: the reply, whole, and then
    // the close — never the close first.
    let mut bye = session(addr, "alice");
    bye.write_all(&run(AUDITED)).expect("the audited read");
    bye.write_all(&msg(GOODBYE, Vec::new())).expect("goodbye");
    assert_eq!(answered(&mut bye, AUDITED), vec![Value::Int(1003)]);
    assert!(read_one(&mut bye).is_none(), "something followed the close");
}
