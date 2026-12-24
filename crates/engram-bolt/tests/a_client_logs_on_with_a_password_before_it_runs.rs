//! The harnesses' client logs on with a password, and runs nothing until the
//! server has accepted it.
//!
//! The Bolt floor (`engram-bench`'s `boltfloor`) measured only servers that
//! let a client in with scheme `none`, because this client could send no
//! other LOGON: a secured server's per-statement costs — the policy, the
//! statement registry's standing, the result ledger, the sealed bookmark —
//! were never on its floor. A client that could log on with a password but
//! went on to RUN after a refusal would be worse than none: a floor arm timed
//! on refusals reads as a fast server.
//!
//! The peer here is a fake server on a local socket that records every
//! message the client sends, in order, and answers LOGON by the password it
//! was given. So the tests pin what the client sends — HELLO, then LOGON
//! with the basic scheme, its principal and its credentials, then RUN and
//! PULL — and that a refused LOGON is an error naming the server's refusal,
//! with no RUN behind it.
//!
//! The fake speaks TLS, as every server a test reaches does: it completes
//! the server's side of the handshake with the test authority's certificate
//! (`engram_test_tls::pki().accept`), and the client connects through the
//! harness, which verifies that certificate before it sends a byte of Bolt,
//! so the password goes over a verified TLS session, as it does to a
//! deployment.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use engram_bolt::packstream::{Pack, decode_value, encode_struct};
use engram_bolt::Decoder;
use engram_cypher::Value;
use engram_test_tls::{ServerStream, pki};

const MSG_HELLO: u8 = 0x01;
const MSG_RUN: u8 = 0x10;
const MSG_PULL: u8 = 0x3F;
const MSG_LOGON: u8 = 0x6A;
const MSG_SUCCESS: u8 = 0x70;
const MSG_RECORD: u8 = 0x71;
const MSG_FAILURE: u8 = 0x7F;

const PASSWORD: &str = "correct horse battery staple";
const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";

/// One message the client sent: its tag, and its first field when that is
/// a map.
type Sent = (u8, BTreeMap<String, Value>);

/// Read one chunked message off the client, or `None` once it has closed.
fn read_msg(s: &mut ServerStream) -> Option<Sent> {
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
        s.read_exact(&mut payload[start..]).ok()?;
    }
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
        panic!("the client sent something that is not a message");
    };
    let first = match fields.into_iter().next().map(decode_value) {
        Some(Ok(Value::Map(m))) => m,
        _ => BTreeMap::new(),
    };
    Some((tag, first))
}

fn send(s: &mut ServerStream, tag: u8, fields: &[Pack]) {
    let mut payload = Vec::new();
    encode_struct(tag, fields, &mut payload).expect("encode");
    let mut framed = Vec::new();
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(&payload);
    framed.extend_from_slice(&[0, 0]);
    s.write_all(&framed).expect("write");
}

fn map(kv: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(
        kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// A fake Bolt 5 peer on one accepted connection, over TLS. It accepts
/// HELLO, accepts LOGON only for the basic scheme with [`PASSWORD`], answers
/// each RUN + PULL with one record and a bookmark, and returns everything
/// the client sent, in order, once the client closes.
fn serve(l: &TcpListener) -> Vec<Sent> {
    let (sock, _) = l.accept().expect("accept");
    let mut sock = pki().accept(sock).expect("the client completes a TLS handshake");
    let mut hs = [0u8; 20];
    sock.read_exact(&mut hs).expect("handshake");
    assert_eq!(&hs[..4], &[0x60, 0x60, 0xB0, 0x17], "bolt magic");
    sock.write_all(&[0, 0, 8, 5]).expect("version");
    let mut sent = Vec::new();
    while let Some((tag, m)) = read_msg(&mut sock) {
        sent.push((tag, m.clone()));
        match tag {
            MSG_HELLO => send(&mut sock, MSG_SUCCESS, &[map(&[("server", s("scripted/1"))])]),
            MSG_LOGON => {
                let basic = m.get("scheme") == Some(&s("basic")) && m.get("credentials") == Some(&s(PASSWORD));
                if basic {
                    send(&mut sock, MSG_SUCCESS, &[map(&[])]);
                } else {
                    send(
                        &mut sock,
                        MSG_FAILURE,
                        &[map(&[("code", s(UNAUTHORIZED)), ("message", s("the client is unauthorized"))])],
                    );
                }
            }
            // The client pipelines PULL behind RUN; both are answered once
            // PULL is in. A RUN on a connection that never logged on is
            // answered too, so a client that runs after a refusal is seen
            // running, not stalled.
            MSG_RUN => {}
            MSG_PULL => {
                send(&mut sock, MSG_SUCCESS, &[map(&[("fields", Value::List(vec![s("n")].into()))])]);
                send(&mut sock, MSG_RECORD, &[Pack::Value(Value::List(vec![Value::Int(1)].into()))]);
                send(&mut sock, MSG_SUCCESS, &[map(&[("bookmark", s("scripted:bookmark-7"))])]);
            }
            other => panic!("the client sent an unexpected message 0x{other:02X}"),
        }
    }
    sent
}

/// Run `body` against a fake peer on a scoped thread, and return what the
/// client sent it. `body` must drop its client, or the peer never sees the
/// close it waits for.
fn against_the_peer(body: impl FnOnce(&str)) -> Vec<Sent> {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr").to_string();
    thread::scope(|scope| {
        let peer = scope.spawn(|| serve(&l));
        body(&addr);
        peer.join().expect("the peer")
    })
}

fn tags(sent: &[Sent]) -> Vec<u8> {
    sent.iter().map(|(t, _)| *t).collect()
}

#[test]
fn a_client_logs_on_with_a_password_before_it_runs() {
    let sent = against_the_peer(|addr| {
        let mut c =
            engram_test_tls::connect_with_credentials(addr, "alice", PASSWORD).expect("a client logs on");
        assert_eq!(c.server_agent(), "scripted/1");
        let rows = c.query("RETURN 1 AS n").expect("a statement runs once the client is logged on");
        assert_eq!(rows, vec![Value::List(vec![Value::Int(1)].into())]);
        assert_eq!(
            c.last_bookmark(),
            Some("scripted:bookmark-7"),
            "the bookmark the statement's summary carried is kept"
        );
    });
    assert_eq!(
        tags(&sent),
        vec![MSG_HELLO, MSG_LOGON, MSG_RUN, MSG_PULL],
        "HELLO, then LOGON, and only then the statement"
    );
    let logon = &sent[1].1;
    assert_eq!(
        logon,
        &[
            ("credentials".to_string(), s(PASSWORD)),
            ("principal".to_string(), s("alice")),
            ("scheme".to_string(), s("basic")),
        ]
        .into_iter()
        .collect::<BTreeMap<_, _>>(),
        "LOGON carries the basic scheme, the principal and its password, and nothing else"
    );
}

#[test]
fn a_refused_logon_is_an_error_and_nothing_is_run_behind_it() {
    let sent = against_the_peer(|addr| {
        let refused = match engram_test_tls::connect_with_credentials(addr, "alice", "a wrong password") {
            Ok(_) => panic!("a refused LOGON connected"),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains("LOGON was refused") && refused.contains(UNAUTHORIZED),
            "the error names the refusal in the server's own words: {refused}"
        );
        assert!(!refused.contains("a wrong password"), "the error never repeats the password: {refused}");
    });
    assert_eq!(tags(&sent), vec![MSG_HELLO, MSG_LOGON], "nothing was sent after the refused LOGON");
}

#[test]
fn a_client_without_credentials_still_logs_on_with_scheme_none() {
    let sent = against_the_peer(|addr| {
        // The fake refuses scheme none, so `connect` fails here; what is
        // pinned is that it asked for nothing more than scheme none.
        assert!(engram_test_tls::connect(addr).is_err(), "the fake accepts only a password");
    });
    assert_eq!(tags(&sent), vec![MSG_HELLO, MSG_LOGON]);
    assert_eq!(
        sent[1].1,
        [("scheme".to_string(), s("none"))].into_iter().collect::<BTreeMap<_, _>>(),
        "connect's LOGON is scheme none, as it always was"
    );
}
