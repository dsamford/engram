//! The harnesses' client reads its replies buffered, as a driver does.
//!
//! A reply is read as a two-byte chunk header, its chunk, and the
//! zero-length chunk that ends it. Read straight off a socket, that is three
//! system calls per record, which no driver makes: every harness built on this client (portbench, stress,
//! lsqb, snbconc, libfloor's Bolt arm, the backend) paid them in its
//! multi-row figures, and the Bolt floor's plaintext arm, unbuffered, read a
//! thousand rows about a fifth slower than TLS. The owner's decision
//! (2026-10-17, item 10): buffer the client's reads in the client itself.
//!
//! The peer is a fake server on a local socket that answers one RUN + PULL
//! with a thousand records, every reply in one write. The client counts each
//! read of the transport under it (`bolt.client reads of its transport`), so
//! the test reads what the client asked of the transport for those records.
//!
//! The fake speaks TLS, as every server a test reaches does: it completes
//! the server's side of the handshake with the test authority's certificate
//! (`engram_test_tls::pki().accept`), and the client connects through the
//! harness, which verifies it. Every constructor of the client (`connect_as`
//! over a socket, `over` and `over_in` over a stream a caller opened) builds
//! it through the one place that buffers, so a TLS session shows it as a
//! socket would.
//!
//! Canary: taking the buffer out of `Client::open` fails
//! `a_multi_record_read_makes_fewer_reads_than_records` with three reads a
//! record (3,006 for 1,000 records, before the buffer).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use engram_bolt::packstream::{Pack, encode_struct};
use engram_cypher::Value;
use engram_test_tls::{ServerStream, pki};

const MSG_HELLO: u8 = 0x01;
const MSG_RUN: u8 = 0x10;
const MSG_PULL: u8 = 0x3F;
const MSG_LOGON: u8 = 0x6A;
const MSG_SUCCESS: u8 = 0x70;
const MSG_RECORD: u8 = 0x71;

/// The records the fake answers its one statement with.
const RECORDS: u64 = 1_000;

/// The client's counter of the reads it makes of its transport.
const READS: &str = "bolt.client reads of its transport";

/// Read one chunked message off the client and return its struct tag.
fn read_tag(s: &mut ServerStream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).expect("chunk header");
        let n = u16::from_be_bytes(len) as usize;
        if n == 0 {
            if payload.is_empty() {
                continue;
            }
            break;
        }
        let start = payload.len();
        payload.resize(start + n, 0);
        s.read_exact(&mut payload[start..]).expect("chunk body");
    }
    // A struct header is a marker byte (0xB0 | field count), then the tag.
    payload[1]
}

/// `tag` and its `fields`, framed as one chunked message, onto `out`.
fn frame(out: &mut Vec<u8>, tag: u8, fields: &[Pack]) {
    let mut payload = Vec::new();
    encode_struct(tag, fields, &mut payload).expect("encode");
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
}

fn map(kv: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// A fake Bolt 5 peer on one accepted connection, over TLS: handshake,
/// HELLO, LOGON, then one RUN + PULL answered with [`RECORDS`] records, the
/// whole of each reply in one write.
fn serve(l: &TcpListener) {
    let (sock, _) = l.accept().expect("accept");
    let mut s = pki().accept(sock).expect("the client completes a TLS handshake");
    let mut hs = [0u8; 20];
    s.read_exact(&mut hs).expect("handshake");
    assert_eq!(&hs[..4], &[0x60, 0x60, 0xB0, 0x17], "bolt magic");
    s.write_all(&[0, 0, 8, 5]).expect("version");
    assert_eq!(read_tag(&mut s), MSG_HELLO);
    let mut reply = Vec::new();
    frame(&mut reply, MSG_SUCCESS, &[map(&[("server", Value::Str("fake/1".to_string()))])]);
    s.write_all(&reply).expect("HELLO's reply");
    assert_eq!(read_tag(&mut s), MSG_LOGON);
    reply.clear();
    frame(&mut reply, MSG_SUCCESS, &[map(&[])]);
    s.write_all(&reply).expect("LOGON's reply");
    // The client pipelines PULL behind RUN, so both arrive before any reply.
    assert_eq!(read_tag(&mut s), MSG_RUN);
    assert_eq!(read_tag(&mut s), MSG_PULL);
    reply.clear();
    frame(
        &mut reply,
        MSG_SUCCESS,
        &[map(&[("fields", Value::List((vec![Value::Str("n".to_string())]).into()))])],
    );
    for n in 0..RECORDS {
        frame(&mut reply, MSG_RECORD, &[Pack::Value(Value::List((vec![Value::Int(n as i64)]).into()))]);
    }
    frame(&mut reply, MSG_SUCCESS, &[map(&[])]);
    s.write_all(&reply).expect("the statement's replies");
    s.flush().expect("flush");
    // Hold the session open until the client has read every reply and
    // hung up, so no reply is cut short by this end's close.
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
}

#[test]
fn a_multi_record_read_makes_fewer_reads_than_records() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr").to_string();
    // A scope joins the peer before the test returns, so a peer that panics
    // fails the test (the workspace forbids a free `std::thread::spawn`).
    thread::scope(|scope| {
        scope.spawn(|| serve(&l));
        let mut c = engram_test_tls::connect(addr.as_str()).expect("connect");
        assert_eq!(c.server_agent(), "fake/1");
        let (rows, trace) = engram_observe::with_trace(|| c.run("UNWIND range(0, 999) AS n RETURN n"));
        let rows = rows.expect("the statement is answered");
        drop(c);
        assert_eq!(rows, RECORDS, "every record arrives");
        let reads = trace.counters().get(READS).copied().unwrap_or(0);
        // The counter is live in this arm: the records were read through it.
        assert!(reads > 0, "the client counted no read of its transport for {rows} records");
        assert!(
            reads < RECORDS,
            "the client made {reads} reads of its transport for {RECORDS} records ({:.2} a record): \
             its replies are read unbuffered, a chunk header, a chunk and an end marker each",
            reads as f64 / RECORDS as f64
        );
        println!("{RECORDS} records read in {reads} reads of the transport");
    });
}
