//! The seeds the Bolt wire's older fuzz targets start from (ledger L-839):
//!
//! - `bolt_handshake`: what a driver sends first — a 6.x driver's manifest
//!   handshake, its pick and its first messages; an older driver's four
//!   proposals and the HELLO that logs it on; the preamble alone;
//! - `bolt_messages`: what follows the handshake — HELLO and LOGON, reads
//!   and writes, a transaction committed and one rolled back, parameters of
//!   every shape, ROUTE, TELEMETRY, RESET and LOGOFF;
//! - `packstream_decode`: values of every shape the codec carries —
//!   scalars at each width, nested lists and maps, graph values, temporal
//!   values and vectors —
//!
//! each committed as `fuzz/corpus/<target>/*.seed`, built here from the same
//! message encoders the authenticating session's seeds use
//! (`support/logon.rs`), and each run here through what its target runs.
//! The encoders are pure, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "support/logon.rs"]
mod logon;

use engram_bolt::packstream::encode_value_for;
use engram_bolt::{BoltServer, Decoder, Pack, decode_value};
use engram_cypher::{Value, VectorValue};
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;
use logon::{PASSWORD, PRINCIPAL, a_transaction, basic, hello, logoff, logon as log_on, map, message, reset, route, run_and_pull, telemetry, text};

/// A seed: the target it is for, its file name without `.seed`, its bytes.
struct Seed {
    target: &'static str,
    name: &'static str,
    bytes: Vec<u8>,
}

/// The targets the seeds are for.
const TARGETS: [&str; 3] = ["bolt_handshake", "bolt_messages", "packstream_decode"];

/// A 6.x driver's handshake: manifest v1, then 5.8 to 5.0 as a range, then
/// 4.4 to 4.2, then 3.0 (`bolt_messages`'s own, and the driver's).
const MANIFEST: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02, 0x04, 0x04, 0x00, 0x00,
    0x00, 0x03,
];
/// The pick of 6.0 with no capabilities.
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];
/// An older driver's handshake with no manifest: four proposals, 5.0 first,
/// where HELLO carries the credential.
const LEGACY: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x04, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x00, 0x00,
];

const MSG_BEGIN: u8 = 0x11;
const MSG_RUN: u8 = 0x10;
const MSG_PULL: u8 = 0x3F;
const MSG_DISCARD: u8 = 0x2F;
const MSG_ROLLBACK: u8 = 0x13;

/// `pieces` behind the first byte that sets the size the target feeds them
/// in: `split` bytes at a time, as the target reads it (`b % modulus + 1`).
fn split_into(split: u8, pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![split];
    for p in pieces {
        out.extend_from_slice(p);
    }
    out
}

/// A RUN of `query` with `params`, then a PULL of everything.
fn run_with(query: &str, params: &[(&str, Value)]) -> Vec<u8> {
    let mut out = message(MSG_RUN, &[Pack::Value(text(query)), map(params), map(&[])]);
    out.extend(message(MSG_PULL, &[map(&[("n", Value::Int(-1))])]));
    out
}

/// Parameters of every shape a client sends.
fn every_parameter() -> Vec<(&'static str, Value)> {
    let nested = Value::Map(
        [
            ("list".to_string(), Value::List(Arc::new(vec![Value::Int(1), Value::Str("two".into()), Value::Null]))),
            ("flag".to_string(), Value::Bool(true)),
        ]
        .into_iter()
        .collect(),
    );
    vec![
        ("i", Value::Int(-129)),
        ("f", Value::Float(2.5)),
        ("s", Value::Str("\u{e9}t\u{e9}".into())),
        ("m", nested),
        ("d", Value::Date(20_000)),
        (
            "v",
            Value::Vector(Arc::new(VectorValue::F32(vec![0.25, -1.0, 3.5]))),
        ),
    ]
}

/// Values of `shape`, PackStream-encoded one after another, as Bolt 6 writes them.
fn packed(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in values {
        encode_value_for(v, &mut out, 6).expect("encodes");
    }
    out
}

/// The values of each `packstream_decode` seed.
fn packstream_values() -> Vec<(&'static str, Vec<Value>)> {
    let props: BTreeMap<String, Value> =
        [("name".to_string(), Value::Str("Ann".into())), ("age".to_string(), Value::Int(37))].into_iter().collect();
    let node = |id: u64| Value::Node {
        id,
        labels: vec!["Person".into()],
        props: props.clone(),
    };
    let rel = Value::Rel {
        id: 5,
        src: 1,
        dst: 2,
        rel_type: "KNOWS".into(),
        props: BTreeMap::new(),
    };
    vec![
        (
            "scalars-at-every-width",
            vec![
                Value::Null,
                Value::Bool(false),
                Value::Int(0),
                Value::Int(-16),
                Value::Int(-17),
                Value::Int(200),
                Value::Int(-40_000),
                Value::Int(3_000_000_000),
                Value::Int(i64::MIN),
                Value::Float(-0.0),
                Value::Float(1e300),
                Value::Str(String::new()),
                Value::Str("x".repeat(20)),
                Value::Str("y".repeat(300)),
            ],
        ),
        (
            "nested-lists-and-maps",
            vec![
                Value::List(Arc::new(vec![
                    Value::List(Arc::new(vec![Value::Int(1), Value::List(Arc::new(vec![]))])),
                    Value::Map(BTreeMap::new()),
                ])),
                Value::Map(
                    [("k".to_string(), Value::Map([("in".to_string(), Value::List(Arc::new(vec![Value::Null])))].into_iter().collect()))]
                        .into_iter()
                        .collect(),
                ),
            ],
        ),
        (
            "a-node-a-relationship-and-a-path",
            vec![node(1), rel.clone(), Value::Path(Arc::new(vec![node(1), rel, node(2)]))],
        ),
        (
            "temporal-values",
            vec![
                Value::Date(-719_162),
                Value::Time {
                    nanos: 3_600_000_000_000,
                    offset_seconds: -18_000,
                },
                Value::LocalTime(86_399_999_999_999),
                Value::DateTime {
                    epoch_seconds: 1_760_000_000,
                    nanos: 123,
                    offset_seconds: 3_600,
                    zone: None,
                },
                // By its zone id, which is all the wire carries of it: the
                // decoder resolves the zone's offset at the instant (ledger
                // L-2271), +02:00 in Paris on 2025-10-09.
                Value::DateTime {
                    epoch_seconds: 1_760_000_000,
                    nanos: 0,
                    offset_seconds: 7_200,
                    zone: Some("Europe/Paris".into()),
                },
                Value::LocalDateTime {
                    epoch_seconds: -1,
                    nanos: 999_999_999,
                },
                Value::Duration {
                    months: 14,
                    days: 3,
                    seconds: 14_706,
                    nanos: 500_000_000,
                },
            ],
        ),
        (
            "vectors-of-every-coordinate",
            vec![
                Value::Vector(Arc::new(VectorValue::I8(vec![-1, 0, 1]))),
                Value::Vector(Arc::new(VectorValue::I16(vec![-300, 300]))),
                Value::Vector(Arc::new(VectorValue::I32(vec![70_000]))),
                Value::Vector(Arc::new(VectorValue::I64(vec![i64::MAX]))),
                Value::Vector(Arc::new(VectorValue::F32(vec![0.5, -0.25]))),
                Value::Vector(Arc::new(VectorValue::F64(vec![1e-9]))),
            ],
        ),
    ]
}

/// Every seed.
fn seeds() -> Vec<Seed> {
    let agent = [("user_agent", text("engram-fuzz/1"))];
    let right = || map(&basic(PRINCIPAL, PASSWORD));
    let mut legacy_hello = basic(PRINCIPAL, PASSWORD);
    legacy_hello.extend(agent.clone());
    let mut seeds = vec![
        Seed {
            target: "bolt_handshake",
            name: "a-6x-driver-negotiates-and-logs-on",
            bytes: split_into(
                16,
                &[&MANIFEST, &PICK_6_0, &hello(&agent), &log_on(right()), &run_and_pull("RETURN 1"), &logoff()],
            ),
        },
        Seed {
            target: "bolt_handshake",
            name: "an-older-driver-proposes-four-versions",
            bytes: split_into(7, &[&LEGACY, &hello(&legacy_hello), &run_and_pull("MATCH (n) RETURN count(n)")]),
        },
        Seed {
            target: "bolt_handshake",
            name: "a-handshake-a-byte-at-a-time",
            bytes: split_into(0, &[&MANIFEST, &PICK_6_0, &hello(&agent)]),
        },
        Seed {
            target: "bolt_handshake",
            name: "the-preamble-alone",
            bytes: split_into(3, &[&MANIFEST[..4]]),
        },
        Seed {
            target: "bolt_messages",
            name: "a-logon-then-reads-and-a-logoff",
            bytes: split_into(
                63,
                &[
                    &hello(&agent),
                    &log_on(right()),
                    &run_and_pull("CREATE (:Seed {n: 1})"),
                    &run_and_pull("MATCH (n:Seed) RETURN n"),
                    &logoff(),
                ],
            ),
        },
        Seed {
            target: "bolt_messages",
            name: "parameters-of-every-shape",
            bytes: split_into(
                9,
                &[
                    &hello(&agent),
                    &log_on(right()),
                    &run_with("RETURN $i, $f, $s, $m, $d, $v", &every_parameter()),
                    &message(MSG_RUN, &[Pack::Value(text("UNWIND range(1, 5) AS x RETURN x")), map(&[]), map(&[])]),
                    &message(MSG_DISCARD, &[map(&[("n", Value::Int(2))])]),
                    &message(MSG_PULL, &[map(&[("n", Value::Int(2))])]),
                ],
            ),
        },
        Seed {
            target: "bolt_messages",
            name: "a-transaction-committed-and-one-rolled-back",
            bytes: split_into(
                31,
                &[
                    &hello(&agent),
                    &log_on(right()),
                    &a_transaction(),
                    &message(MSG_BEGIN, &[map(&[("mode", text("r"))])]),
                    &run_and_pull("MATCH (n) RETURN n LIMIT 1"),
                    &message(MSG_ROLLBACK, &[]),
                ],
            ),
        },
        Seed {
            target: "bolt_messages",
            name: "route-telemetry-and-reset",
            bytes: split_into(1, &[&hello(&agent), &log_on(right()), &route(), &telemetry(), &reset()]),
        },
    ];
    seeds.extend(packstream_values().into_iter().map(|(name, values)| Seed {
        target: "packstream_decode",
        name,
        bytes: packed(&values),
    }));
    seeds
}

/// The message tags in `bytes`, a session's chunked replies, in order.
fn reply_tags(bytes: &[u8]) -> Vec<u8> {
    let (mut tags, mut message, mut at) = (Vec::new(), Vec::new(), 0usize);
    while at + 2 <= bytes.len() {
        let len = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if len == 0 {
            if let Ok(Pack::Struct { tag, .. }) = Decoder::new(&message).decode() {
                tags.push(tag);
            }
            message.clear();
            continue;
        }
        let end = (at + len).min(bytes.len());
        message.extend_from_slice(&bytes[at..end]);
        at = end;
    }
    tags
}

/// A session fed `input` as the target feeds it: past `prefix` first, then
/// in pieces of the size its first byte sets (`b % modulus + 1`). What it
/// sent back, and whether every piece was taken.
fn fed(prefix: &[&[u8]], input: &[u8], modulus: usize) -> (BoltServer, Vec<u8>, bool) {
    let mut s = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut out = Vec::new();
    for p in prefix {
        out.extend(s.feed(p).expect("the prefix is taken"));
    }
    let after_prefix = out.len();
    let (split, rest) = input.split_first().expect("a mode byte");
    let mut taken = true;
    for chunk in rest.chunks(usize::from(*split) % modulus + 1) {
        match s.feed(chunk) {
            Ok(r) => out.extend(r),
            Err(_) => {
                taken = false;
                break;
            }
        }
    }
    let replies = out.split_off(after_prefix);
    (s, replies, taken)
}

/// Where the fuzz lane is.
fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz")
}

/// The `.seed` files committed for `target`, by name.
fn committed(target: &str) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(fuzz_dir().join("corpus").join(target)) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds each target starts from are the ones written here, name for
/// name and byte for byte, and each target feeds its input as this suite
/// does.
#[test]
fn the_committed_bolt_wire_seeds_are_the_ones_written_here() {
    let seeds = seeds();
    for target in TARGETS {
        let written: BTreeMap<String, Vec<u8>> = seeds
            .iter()
            .filter(|s| s.target == target)
            .map(|s| (s.name.to_string(), s.bytes.clone()))
            .collect();
        let committed = committed(target);
        let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
        let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
        assert!(
            differ.is_empty(),
            "fuzz/corpus/{target} and the seeds written here disagree on {differ:?}; rewrite them with \
             `cargo test -p engram-bolt --test fuzz_seeds -- --ignored write_the_bolt_wire_fuzz_seeds`"
        );
    }
    let source = |t: &str| std::fs::read_to_string(fuzz_dir().join("fuzz_targets").join(format!("{t}.rs"))).expect("a target");
    assert!(source("bolt_handshake").contains("(*b as usize % 17) + 1"), "bolt_handshake no longer splits as its seeds expect");
    assert!(source("bolt_messages").contains("(*b as usize % 64) + 1"), "bolt_messages no longer splits as its seeds expect");
    assert!(
        source("bolt_messages").contains("0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x01, 0xFF")
            && source("bolt_messages").contains("const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];"),
        "bolt_messages no longer negotiates 6.0 by the manifest before its input"
    );
    assert!(source("packstream_decode").contains("decode_value(p)"), "packstream_decode no longer maps what it decodes");
}

/// Every seed reaches what its target is for: a handshake negotiates a
/// version and its HELLO is answered SUCCESS; messages after the handshake
/// are taken, HELLO answered SUCCESS and the session answers a statement;
/// every value decodes and maps back to what was encoded. A seed that is
/// refused would leave the fuzzer starting from the refusal.
#[test]
fn every_bolt_wire_seed_reaches_what_its_target_is_for() {
    for seed in seeds() {
        match seed.target {
            "bolt_handshake" => {
                let (s, replies, taken) = fed(&[], &seed.bytes, 17);
                assert!(taken, "{}: a piece was refused", seed.name);
                if seed.name == "the-preamble-alone" {
                    assert_eq!(s.version(), (0, 0), "{}", seed.name);
                    continue;
                }
                assert_ne!(s.version(), (0, 0), "{}: no version was negotiated", seed.name);
                // Behind the handshake's own reply, HELLO's SUCCESS: a
                // structure of one field, its metadata, tagged 0x70.
                assert!(
                    replies.windows(2).any(|w| w == [0xB1, 0x70]),
                    "{}: HELLO was not answered SUCCESS: {replies:?}",
                    seed.name
                );
            }
            "bolt_messages" => {
                let (_, replies, taken) = fed(&[&MANIFEST, &PICK_6_0], &seed.bytes, 64);
                assert!(taken, "{}: a piece was refused", seed.name);
                let tags = reply_tags(&replies);
                assert_eq!(tags.first(), Some(&0x70), "{}: HELLO was not answered SUCCESS: {tags:?}", seed.name);
                assert!(tags.len() >= 3, "{}: the session answered {tags:?}", seed.name);
            }
            _ => {
                let values = packstream_values().into_iter().find(|(n, _)| *n == seed.name).expect("its values").1;
                let mut d = Decoder::new(&seed.bytes);
                let mut decoded = Vec::new();
                while !d.done() {
                    decoded.push(decode_value(d.decode().expect("decodes")).expect("maps to a value"));
                }
                assert_eq!(decoded.len(), values.len(), "{}", seed.name);
                for (got, want) in decoded.iter().zip(&values) {
                    // A graph value comes back as the driver would decode it,
                    // its element id beside it; everything else is itself.
                    if !matches!(want, Value::Node { .. } | Value::Rel { .. } | Value::Path(_)) {
                        assert_eq!(got, want, "{}", seed.name);
                    }
                }
            }
        }
    }
}

/// Writes `fuzz/corpus/<target>/*.seed` for each target above from the seeds
/// above, and removes any `.seed` there it no longer writes. Run it when
/// they change:
/// `cargo test -p engram-bolt --test fuzz_seeds -- --ignored write_the_bolt_wire_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_bolt_wire_fuzz_seeds() {
    let seeds = seeds();
    for target in TARGETS {
        let dir = fuzz_dir().join("corpus").join(target);
        std::fs::create_dir_all(&dir).expect("the corpus directory");
        for stale in committed(target).into_keys().filter(|n| !seeds.iter().any(|s| s.target == target && s.name == n)) {
            std::fs::remove_file(dir.join(format!("{stale}.seed"))).expect("remove a seed no longer written");
        }
        for seed in seeds.iter().filter(|s| s.target == target) {
            std::fs::write(dir.join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
        }
    }
}
