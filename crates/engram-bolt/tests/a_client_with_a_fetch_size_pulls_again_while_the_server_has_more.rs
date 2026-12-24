//! A client given a fetch size reads a statement's records that many at a
//! time, as a driver does (the official driver's is 1,000 records): RUN, a
//! PULL of that many, and another PULL of as many each time the server's
//! summary says `has_more`, until a summary does not. Only then is the
//! statement answered, and the last summary's bookmark is the one it keeps.
//!
//! The benchmark machine's battery times a mutual-TLS session's paging PULLs this way
//! (`boltfloor --fetch`, ledger L-1745): a PULL that leaves records to come
//! is where a held result gives back what it freed, and a client that asked
//! for every record at once (`n: -1`) would never make one.
//!
//! The peer is a fake server on a local socket that answers a PULL of `n`
//! with at most `n` records and says `has_more` while records are left,
//! keeping the `n` of each PULL it was sent. It speaks TLS, as every server a
//! test reaches does: it completes the server's side of the handshake with
//! the test authority's certificate (`engram_test_tls::pki().accept`), and the
//! client connects through the harness, which verifies it. The control is a
//! statement on the same connection without a fetch size: one PULL of every
//! record (`n: -1`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::num::NonZeroU64;
use std::thread;

use engram_bolt::client::Fetched;
use engram_bolt::packstream::{Decoder, Pack, decode_value, encode_struct};
use engram_cypher::Value;
use engram_test_tls::{ServerStream, pki};

const MSG_HELLO: u8 = 0x01;
const MSG_RUN: u8 = 0x10;
const MSG_PULL: u8 = 0x3F;
const MSG_LOGON: u8 = 0x6A;
const MSG_SUCCESS: u8 = 0x70;
const MSG_RECORD: u8 = 0x71;

/// The records the fake answers each statement with.
const RECORDS: i64 = 2_500;

/// The fetch size the first statement is read with.
const FETCH: u64 = 1_000;

/// One chunked message off the client, `(tag, fields)`; `None` once the
/// client has hung up.
fn read_msg(s: &mut ServerStream) -> Option<(u8, Vec<Pack>)> {
    let mut payload = Vec::new();
    loop {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).ok()?;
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
    match Decoder::new(&payload).decode().expect("a message the client encoded") {
        Pack::Struct { tag, fields } => Some((tag, fields)),
        other => panic!("the client sent a bare value, not a message: {other:?}"),
    }
}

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

/// The `n` a PULL asked for.
fn n_of(fields: Vec<Pack>) -> i64 {
    match fields.into_iter().next().map(decode_value) {
        Some(Ok(Value::Map(m))) => match m.get("n") {
            Some(Value::Int(n)) => *n,
            other => panic!("a PULL whose n is {other:?}"),
        },
        other => panic!("a PULL whose extras are {other:?}"),
    }
}

/// A fake Bolt 5 peer on one accepted connection, over TLS: handshake,
/// HELLO, LOGON, then each RUN answered with [`RECORDS`] records, as many at
/// a time as each PULL asks for. Returns the `n` of every PULL of each
/// statement, in order.
fn serve(l: &TcpListener) -> Vec<Vec<i64>> {
    let (sock, _) = l.accept().expect("accept");
    let mut s = pki().accept(sock).expect("the client completes a TLS handshake");
    let mut hs = [0u8; 20];
    s.read_exact(&mut hs).expect("handshake");
    assert_eq!(&hs[..4], &[0x60, 0x60, 0xB0, 0x17], "bolt magic");
    s.write_all(&[0, 0, 8, 5]).expect("version");
    let mut reply = Vec::new();
    assert_eq!(read_msg(&mut s).map(|m| m.0), Some(MSG_HELLO));
    frame(&mut reply, MSG_SUCCESS, &[map(&[("server", Value::Str("fake/1".to_string()))])]);
    s.write_all(&reply).expect("HELLO's reply");
    assert_eq!(read_msg(&mut s).map(|m| m.0), Some(MSG_LOGON));
    reply.clear();
    frame(&mut reply, MSG_SUCCESS, &[map(&[])]);
    s.write_all(&reply).expect("LOGON's reply");
    let mut statements = Vec::new();
    let mut bookmark = 0;
    while let Some((tag, _)) = read_msg(&mut s) {
        assert_eq!(tag, MSG_RUN, "a statement begins with RUN");
        let (tag, fields) = read_msg(&mut s).expect("the PULL behind the RUN");
        assert_eq!(tag, MSG_PULL, "the client pipelines a PULL behind its RUN");
        let mut pulls = vec![n_of(fields)];
        reply.clear();
        frame(
            &mut reply,
            MSG_SUCCESS,
            &[map(&[("fields", Value::List((vec![Value::Str("i".to_string())]).into()))])],
        );
        let mut sent = 0i64;
        loop {
            let n = *pulls.last().expect("a PULL");
            let take = if n < 0 { RECORDS - sent } else { n.min(RECORDS - sent) };
            for i in sent..sent + take {
                frame(&mut reply, MSG_RECORD, &[Pack::Value(Value::List((vec![Value::Int(i)]).into()))]);
            }
            sent += take;
            if sent < RECORDS {
                frame(&mut reply, MSG_SUCCESS, &[map(&[("has_more", Value::Bool(true))])]);
                s.write_all(&reply).expect("a batch of records");
                reply.clear();
                let (tag, fields) = read_msg(&mut s).expect("the next PULL");
                assert_eq!(tag, MSG_PULL, "the client asks for more with PULL");
                pulls.push(n_of(fields));
            } else {
                bookmark += 1;
                frame(&mut reply, MSG_SUCCESS, &[map(&[("bookmark", Value::Str(format!("fake-bookmark-{bookmark}")))])]);
                s.write_all(&reply).expect("the last batch");
                break;
            }
        }
        s.flush().expect("flush");
        statements.push(pulls);
    }
    statements
}

#[test]
fn a_client_with_a_fetch_size_pulls_again_while_the_server_has_more() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr").to_string();
    // A scope joins the peer before the test returns, so a peer that panics
    // fails the test (the workspace forbids a free `std::thread::spawn`).
    let (fetched, plain, last_bookmark, asked) = thread::scope(|scope| {
        let peer = scope.spawn(|| serve(&l));
        let mut c = engram_test_tls::connect(addr.as_str()).expect("connect");
        let fetched = c
            .run_fetching("UNWIND range(0, 2499) AS i RETURN i", NonZeroU64::new(FETCH).expect("non-zero"))
            .expect("the statement is answered");
        let last_bookmark = c.last_bookmark().map(str::to_string);
        let plain = c.run("UNWIND range(0, 2499) AS i RETURN i").expect("the plain statement is answered");
        drop(c);
        (fetched, plain, last_bookmark, peer.join().expect("the fake peer"))
    });
    let want = i64::try_from(FETCH).expect("a fetch an i64 holds");
    assert_eq!(
        asked.first().cloned().unwrap_or_default(),
        vec![want, want, want],
        "a fetch of {FETCH} asks for {FETCH} records at each PULL, and PULLs again while the server has more: \
         the PULLs of every statement asked for {asked:?}"
    );
    assert_eq!(
        fetched,
        Fetched { rows: RECORDS as u64, pulls: 3 },
        "every record arrived, in the three PULLs that read them"
    );
    assert_eq!(
        last_bookmark.as_deref(),
        Some("fake-bookmark-1"),
        "the statement keeps the bookmark of its last summary, the one the stream ended with"
    );
    // The control: without a fetch size, one PULL of every record.
    assert_eq!(asked.get(1), Some(&vec![-1]), "a statement run without a fetch size pulls every record at once");
    assert_eq!(plain, RECORDS as u64, "and reads every record");
}
