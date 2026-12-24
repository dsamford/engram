//! A server's build identity travels in HELLO SUCCESS under `engram_build`,
//! and only when the build was given one (`ENGRAM_BUILD_ID` at compile time).
//!
//! The `server` agent is `engram/<crate version>`, which did not move across a
//! month of builds: every recorded benchmark document from the rev64..rev70b
//! builds says `engram/0.1.0` and none can say which build produced it. The
//! agent string itself must not carry the build, because drivers parse it for
//! a product and a version; the identity goes beside it instead, where every
//! driver ignores a key it does not know.
//!
//! This holds in both build configurations the suite runs under: a default
//! build sends no key and an unchanged agent, and a build given an identity
//! sends exactly that identity.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::serving::{BUILD_ID, BUILD_KEY, build_from_meta};
use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const HELLO: u8 = 0x01;

/// The 6.x driver's handshake: manifest v1, offering 5.8..5.0 as a range.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

/// The SUCCESS metadata of the first reply in `bytes`.
fn success_meta(bytes: &[u8]) -> BTreeMap<String, Value> {
    let size = u16::from_be_bytes(bytes[0..2].try_into().expect("2")) as usize;
    let mut d = Decoder::new(&bytes[2..2 + size]);
    let Pack::Struct { tag, fields } = d.decode().expect("reply decodes") else {
        panic!("reply was not a structure");
    };
    assert_eq!(tag, SUCCESS, "HELLO must succeed");
    let Some(Pack::Value(Value::Map(m))) = fields.into_iter().next() else {
        panic!("SUCCESS carries a metadata map");
    };
    m
}

#[test]
fn hello_carries_the_build_identity_exactly_when_the_build_was_given_one() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = BoltServer::shared(g);
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    let hello = msg(HELLO, vec![Pack::Value(Value::Map(BTreeMap::new()))]);
    let meta = success_meta(&s.feed(&hello).expect("hello"));

    // Present iff this build was given one, and then exactly that string.
    assert_eq!(meta.contains_key(BUILD_KEY), BUILD_ID.is_some());
    assert_eq!(build_from_meta(&meta), BUILD_ID.map(str::to_string));

    // The agent a driver parses is never decorated with the build.
    let Some(Value::Str(agent)) = meta.get("server") else {
        panic!("HELLO names the server");
    };
    assert_eq!(agent, &format!("engram/{}", env!("CARGO_PKG_VERSION")));
}
