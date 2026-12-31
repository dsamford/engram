//! `[limits] snapshot_pin_max_secs` reaches the graphs a server opens: a pin of that long is
//! taken, and one of a second more is refused by the setting's name. The one test of its
//! file, since the longest is kept once for a process.

use std::sync::Arc;
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;

const FAILURE: u8 = 0x7F;

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// The answer to one message that no record answers: its tag, and what it says.
fn ask(c: &mut Connection, tag: u8, fields: Vec<Pack>) -> (u8, String) {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    c.send(out).expect("send");
    let mut came = Vec::new();
    loop {
        came.extend(c.recv_timeout(Duration::from_secs(30)).expect("an answer"));
        let (mut at, mut payload) = (0, Vec::new());
        while at + 2 <= came.len() {
            let size = u16::from_be_bytes([came[at], came[at + 1]]) as usize;
            at += 2;
            if size > 0 {
                payload.extend_from_slice(came.get(at..at + size).unwrap_or_default());
                at += size;
            } else if !payload.is_empty() {
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("an undecodable message");
                };
                return (tag, format!("{:?}", fields.into_iter().next().and_then(|f| f.into_value().ok())));
            }
        }
    }
}

#[test]
fn a_pin_is_taken_for_as_long_as_the_file_says_and_no_longer() {
    let text = format!("{}\n[limits]\nsnapshot_pin_max_secs = 90\n", engram_test_tls::pki().unauthenticated_config());
    let config = ServerConfig {
        security: Some(Arc::new(SecurityConfig::parse(&text).expect("the configuration parses"))),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), config, HostOptions::default()).expect("the host boots");
    let mut c = host.connect().expect("an in-process connection");
    let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05];
    hello.extend([0u8; 12]);
    c.send(hello).expect("handshake");
    assert_eq!(c.recv_timeout(Duration::from_secs(30)).expect("a version").len(), 4);
    for tag in [0x01, 0x6A] {
        assert_ne!(ask(&mut c, tag, vec![map(&[])]).0, FAILURE);
    }
    let pin = |secs: u32| {
        let q = format!("CALL engram.snapshot.pin('p{secs}', {secs}) YIELD name RETURN name");
        vec![Pack::Value(Value::Str(q)), map(&[]), map(&[])]
    };
    let (tag, said) = ask(&mut c, 0x10, pin(90));
    assert_ne!(tag, FAILURE, "a pin of the longest time is refused: {said}");
    assert_ne!(ask(&mut c, 0x2F, vec![map(&[("n", Value::Int(-1))])]).0, FAILURE, "DISCARD");
    let (tag, said) = ask(&mut c, 0x10, pin(91));
    assert!(
        tag == FAILURE && said.contains("at most 90 seconds") && said.contains("snapshot_pin_max_secs"),
        "a pin longer than the file's longest was taken: {said}"
    );
    let _ = host.shutdown(Duration::from_secs(10));
}
