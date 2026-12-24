//! A Bolt client that keeps the BYTES.
//!
//! The tests that compare the C ABI with the wire need what a driver is sent
//! before a driver decodes it: a record's bytes, a failure's code and
//! message. `engram_bolt::client::Client` hands back decoded values, so this
//! is a second, smaller client — a TLS session, the handshake, and the five
//! messages a statement needs — that returns each `RECORD`'s payload as it
//! arrived.
//!
//! Its session is the test harness's (`crates/engram-test-tls`), completed
//! and verified against the test authority before a Bolt byte is sent, so
//! what it reads is what a driver over TLS is sent.

use std::io::{Read, Write};

use engram_bolt::packstream::{Decoder, Pack, encode_struct};
use engram_cypher::Value;
use engram_test_tls::Stream;

const HELLO: u8 = 0x01;
const RESET: u8 = 0x0F;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;

/// A connection, logged on as nobody.
pub struct Wire {
    stream: Stream,
    /// The protocol version the server picked: `(major, minor)`.
    pub version: (u8, u8),
}

/// What a statement was answered with over the wire.
pub enum Answer {
    /// Each record's fields, as the bytes of one list — exactly what
    /// followed the `RECORD` message's two-byte header.
    Records(Vec<Vec<u8>>),
    /// A failure: its Neo4j status and its message.
    Failure { status: String, message: String },
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
}

impl Wire {
    /// Connect to `address` over TLS, verifying the certificate it presents
    /// for that address against the test authority; negotiate Bolt 5; and
    /// log on with no credentials.
    pub fn connect(address: &str) -> Wire {
        let mut stream = engram_test_tls::stream(address).expect("the listener accepts and completes a TLS handshake");
        stream.set_nodelay(true).expect("nodelay");
        // The magic, then one proposal: 5.8 and the eight minors below it.
        let mut handshake = vec![0x60, 0x60, 0xB0, 0x17, 0, 8, 8, 5];
        handshake.extend_from_slice(&[0u8; 12]);
        stream.write_all(&handshake).expect("the handshake is sent");
        let mut picked = [0u8; 4];
        stream.read_exact(&mut picked).expect("the server picks a version");
        assert_ne!(picked, [0, 0, 0, 0], "the server declined Bolt 5");
        let mut wire = Wire {
            stream,
            version: (picked[3], picked[2]),
        };
        let agent = map(&[
            ("user_agent", text("engram-capi-test/1")),
            (
                "bolt_agent",
                Value::Map(
                    [("product", "engram-capi-test/1"), ("platform", "test"), ("language", "Rust")]
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), text(v)))
                        .collect(),
                ),
            ),
        ]);
        wire.send(HELLO, &[agent]);
        assert_eq!(wire.receive().0, SUCCESS, "HELLO");
        wire.send(LOGON, &[map(&[("scheme", text("none"))])]);
        assert_eq!(wire.receive().0, SUCCESS, "LOGON");
        wire
    }

    fn send(&mut self, tag: u8, fields: &[Pack]) {
        let mut payload = Vec::new();
        encode_struct(tag, fields, &mut payload).expect("a message encodes");
        let mut framed = Vec::with_capacity(payload.len() + 4);
        for chunk in payload.chunks(0xFFFF) {
            framed.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            framed.extend_from_slice(chunk);
        }
        framed.extend_from_slice(&[0, 0]);
        self.stream.write_all(&framed).expect("a message is sent");
    }

    /// One message: its tag, and everything after its two-byte header.
    fn receive(&mut self) -> (u8, Vec<u8>) {
        let mut message = Vec::new();
        loop {
            let mut size = [0u8; 2];
            self.stream.read_exact(&mut size).expect("a chunk's size");
            let size = usize::from(u16::from_be_bytes(size));
            if size == 0 {
                if message.is_empty() {
                    // A keep-alive between messages.
                    continue;
                }
                break;
            }
            let at = message.len();
            message.resize(at + size, 0);
            self.stream.read_exact(&mut message[at..]).expect("a chunk");
        }
        assert!(message.len() >= 2 && message[0] & 0xF0 == 0xB0, "a message is a structure");
        (message[1], message[2..].to_vec())
    }

    fn failure(body: &[u8]) -> Answer {
        let meta = match Decoder::new(body).decode().expect("a failure's map").into_value() {
            Ok(Value::Map(m)) => m,
            other => panic!("a failure carries a map, not {other:?}"),
        };
        let get = |key: &str| match meta.get(key) {
            Some(Value::Str(s)) => Some(s.clone()),
            _ => None,
        };
        Answer::Failure {
            // Bolt 5.7 and later carry the Neo4j status as `neo4j_code`.
            status: get("neo4j_code").or_else(|| get("code")).unwrap_or_default(),
            message: get("message").unwrap_or_default(),
        }
    }

    /// Run a statement with parameters, and pull everything it returns.
    pub fn run(&mut self, statement: &str, params: Value) -> Answer {
        self.send(
            RUN,
            &[
                Pack::Value(text(statement)),
                Pack::Value(params),
                Pack::Value(Value::Map(Default::default())),
            ],
        );
        let (tag, body) = self.receive();
        if tag == FAILURE {
            // Clear the failure, as a driver does, so the connection takes
            // the next statement.
            self.send(RESET, &[]);
            assert_eq!(self.receive().0, SUCCESS, "RESET");
            return Wire::failure(&body);
        }
        assert_eq!(tag, SUCCESS, "RUN");
        self.send(PULL, &[map(&[("n", Value::Int(-1))])]);
        let mut records = Vec::new();
        loop {
            let (tag, body) = self.receive();
            match tag {
                RECORD => records.push(body),
                SUCCESS => return Answer::Records(records),
                FAILURE => {
                    self.send(RESET, &[]);
                    assert_eq!(self.receive().0, SUCCESS, "RESET");
                    return Wire::failure(&body);
                }
                other => panic!("message 0x{other:02X} in a result"),
            }
        }
    }
}
