#![allow(clippy::disallowed_methods)]
//! What refusing entity parameters costs a decode (remediation plan §4, RP2:
//! none measurable, a tag check in decode). H2 changed how a server reads a
//! client's RUN in three ways. [`Decoder::client_input`] maps each item of a
//! list or map, as it is read, through the decoder's `item` function
//! pointer to `decode_client_value`, which refuses a node, relationship or
//! path at any depth by its tag; before H2 the decoder passed each item to
//! `decode_value` directly, which builds entities. The server scans a
//! message's own fields and refuses a structure sent as a whole field. And
//! the parameters are mapped by `decode_client_value` where they were
//! mapped by `decode_value`.
//!
//! One binary, three arms over the same bytes, interleaved — their order
//! rotating by round, after a warm-up round that is dropped — and medians
//! of seven with ranges. Each sample is the mean time of a fixed number of
//! decodes of one RUN message, read as the server's `run` reads one: the
//! extras read in place, as a map of the message, the query taken as a
//! value, and the parameters mapped.
//!
//! - **client**: what the server does: `Decoder::client_input`, the scan of
//!   the message's fields, and the parameters through `decode_client_value`;
//! - **graph**: `Decoder::new` and `decode_value`, the full graph mapping
//!   through the same per-item `item` dispatch, and no scan;
//! - **before**: the server's reading without H2: a copy, in this file, of
//!   `Decoder`'s reading with each item of a list or map passed to
//!   `decode_value` directly, as release 0.2.1's decoder did, no scan, and
//!   the parameters through `decode_value`. The rest of the copy is today's
//!   reading, the value cap's unarmed check (M6) included, so it differs
//!   from `Decoder::new` by H2's dispatch alone.
//!
//! Client against before is what H2 costs a decode; client against graph is
//! the tag checks and the scan; graph against before is the dispatch. The
//! copy calls `decode_value` across the crate boundary, which the release
//! profile (no LTO) does not inline, where release 0.2.1's decoder called it
//! inside engram-bolt. If that call was inlined there, 0.2.1 was faster than
//! the before arm by a call an item, and the dispatch costs more than this
//! shows by as much.
//!
//! Over three parameter maps: flat (eight scalars), nested four deep (a map
//! at each level holding scalars, a list and the next level), and 1,000
//! entries. Before anything is timed, every arm must read each shape to the
//! same query, parameters and extras, the parameters being the map sent:
//! that holds the copy to reading what `Decoder` reads.
//!
//! Arm identity is checked both ways before anything is timed and again
//! after the rounds, by what each arm makes of three probes: a RUN whose
//! parameters carry a node one level down, one whose parameters field is
//! itself a node, and one whose query field is. The client arm refuses all
//! three as `NotAParameter` naming the node's tag, the first in its
//! decoder's mapping of an item and the other two in its scan of the
//! fields. The graph and before arms build the first two nodes, and refuse
//! the third only as a structure where the query's value should be. Neither
//! decoder counts anything, so a fired counter cannot tell the arms apart;
//! what each one does with the probes can. The graph and before arms read
//! alike by design, so no probe separates them: each is built on its own
//! reader, a different type, not picked by a switch at run time.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! The verdict printed for each pair of arms on each shape is whether their
//! ranges overlap; RP2's is client against before.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::packstream::{SIG_NODE, encode_struct};
use engram_bolt::{Decoder, Pack, PackError, decode_client_value, decode_value};
use engram_cypher::Value;

const ROUNDS: usize = 7;
/// How long one sample runs, about: the number of decodes a sample makes
/// is set in the warm-up round so that each takes this long.
const SAMPLE_FOR: Duration = Duration::from_millis(100);
/// A RUN message's signature.
const RUN: u8 = 0x10;

/// What reading a RUN hands on: the query, the parameters, and how many
/// entries the extras hold, read in place and not mapped.
#[derive(Debug, PartialEq)]
struct Read {
    query: Value,
    params: Value,
    extras: Option<usize>,
}

/// One arm: how it reads a RUN message.
struct Arm {
    name: &'static str,
    run: fn(&[u8]) -> Result<Read, PackError>,
}

const CLIENT: Arm = Arm {
    name: "client",
    run: client_run,
};

const GRAPH: Arm = Arm {
    name: "graph",
    run: graph_run,
};

const BEFORE: Arm = Arm {
    name: "before",
    run: before_run,
};

/// The server's reading: the message decoded as client input, a structure
/// sent as one of its fields refused, and the parameters mapped as a
/// client's value.
fn client_run(payload: &[u8]) -> Result<Read, PackError> {
    let fields = fields_of(Decoder::client_input(payload).decode()?);
    // The server's step before it hands a message to its handler: the
    // decoder maps what sits inside a list or map, and a message's own
    // fields stay raw.
    let bare = fields.iter().find_map(|f| match f {
        Pack::Struct { tag, .. } => Some(*tag),
        _ => None,
    });
    if let Some(tag) = bare {
        return Err(PackError::NotAParameter { tag });
    }
    read(fields, decode_client_value)
}

/// The full graph mapping, through today's decoder and its `item` dispatch.
fn graph_run(payload: &[u8]) -> Result<Read, PackError> {
    read(fields_of(Decoder::new(payload).decode()?), decode_value)
}

/// The server's reading without H2.
fn before_run(payload: &[u8]) -> Result<Read, PackError> {
    read(fields_of(before_h2::Decoder::new(payload).decode()?), decode_value)
}

/// A RUN's fields.
fn fields_of(pack: Pack) -> Vec<Pack> {
    match pack {
        Pack::Struct { tag: RUN, fields } => fields,
        other => panic!("a RUN did not decode as a RUN: {other:?}"),
    }
}

/// The rest of the server's `run`, the same in every arm: the extras read
/// in place, as a map of the message, the query taken as a value, and the
/// parameters mapped by `params`.
fn read(fields: Vec<Pack>, params: impl FnOnce(Pack) -> Result<Value, PackError>) -> Result<Read, PackError> {
    let extras = match fields.get(2) {
        Some(Pack::Value(Value::Map(extra))) => Some(extra.len()),
        _ => None,
    };
    let mut it = fields.into_iter();
    let query = it.next().expect("a query").into_value()?;
    let params = params(it.next().expect("parameters"))?;
    Ok(Read {
        query,
        params,
        extras,
    })
}

/// Today's [`Decoder`] reading with H2's dispatch taken out: a copy of it,
/// but that each item of a list or map goes to `decode_value` directly, as
/// release 0.2.1's decoder did, where today's goes through the `item`
/// pointer (`Decoder::list` and `Decoder::map` in packstream.rs). The value
/// cap is unarmed, as it is after authentication.
mod before_h2 {
    use std::collections::BTreeMap;

    use engram_bolt::packstream::MAX_DEPTH;
    use engram_bolt::{Pack, PackError, decode_value};
    use engram_cypher::Value;

    /// A positioned decoder over a byte slice.
    pub struct Decoder<'a> {
        buf: &'a [u8],
        at: usize,
        depth: u32,
        values_left: Option<(usize, usize)>,
    }

    impl<'a> Decoder<'a> {
        /// Over `buf`, its value cap unarmed.
        pub fn new(buf: &'a [u8]) -> Decoder<'a> {
            Decoder {
                buf,
                at: 0,
                depth: 0,
                values_left: None,
            }
        }

        fn nested<T>(
            &mut self,
            f: impl FnOnce(&mut Self) -> Result<T, PackError>,
        ) -> Result<T, PackError> {
            if self.depth >= MAX_DEPTH {
                return Err(PackError::TooDeep {
                    limit: MAX_DEPTH,
                    at: self.at,
                });
            }
            self.depth += 1;
            let r = f(self);
            self.depth -= 1;
            r
        }

        fn take(&mut self, n: usize) -> Result<&'a [u8], PackError> {
            let s = self
                .buf
                .get(self.at..self.at + n)
                .ok_or(PackError::Truncated { at: self.buf.len() })?;
            self.at += n;
            Ok(s)
        }

        fn byte(&mut self) -> Result<u8, PackError> {
            Ok(self.take(1)?[0])
        }

        /// Decode one item.
        pub fn decode(&mut self) -> Result<Pack, PackError> {
            let at = self.at;
            if let Some((left, limit)) = self.values_left.as_mut() {
                if *left == 0 {
                    return Err(PackError::TooManyValues { limit: *limit, at });
                }
                *left -= 1;
            }
            let marker = self.byte()?;
            Ok(match marker {
                0xC0 => Pack::Value(Value::Null),
                0xC2 => Pack::Value(Value::Bool(false)),
                0xC3 => Pack::Value(Value::Bool(true)),
                0x00..=0x7F => Pack::Value(Value::Int(i64::from(marker))),
                0xF0..=0xFF => Pack::Value(Value::Int(i64::from(marker as i8))),
                0xC8 => Pack::Value(Value::Int(i64::from(self.byte()? as i8))),
                0xC9 => {
                    let b = self.take(2)?;
                    Pack::Value(Value::Int(i64::from(i16::from_be_bytes(
                        b.try_into().expect("2"),
                    ))))
                }
                0xCA => {
                    let b = self.take(4)?;
                    Pack::Value(Value::Int(i64::from(i32::from_be_bytes(
                        b.try_into().expect("4"),
                    ))))
                }
                0xCB => {
                    let b = self.take(8)?;
                    Pack::Value(Value::Int(i64::from_be_bytes(b.try_into().expect("8"))))
                }
                0xC1 => {
                    let b = self.take(8)?;
                    Pack::Value(Value::Float(f64::from_be_bytes(b.try_into().expect("8"))))
                }
                0xCC => {
                    let n = self.byte()? as usize;
                    Pack::Bytes(self.take(n)?.to_vec())
                }
                0xCD => {
                    let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
                    Pack::Bytes(self.take(n)?.to_vec())
                }
                0xCE => {
                    let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize;
                    Pack::Bytes(self.take(n)?.to_vec())
                }
                0x80..=0x8F => self.string_value((marker & 0x0F) as usize, at)?,
                0xD0 => {
                    let n = self.byte()? as usize;
                    self.string_value(n, at)?
                }
                0xD1 => {
                    let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
                    self.string_value(n, at)?
                }
                0xD2 => {
                    let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize;
                    self.string_value(n, at)?
                }
                0x90..=0x9F => self.list((marker & 0x0F) as usize)?,
                0xD4 => {
                    let n = self.byte()? as usize;
                    self.list(n)?
                }
                0xD5 => {
                    let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
                    self.list(n)?
                }
                0xD6 => {
                    let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize;
                    self.list(n)?
                }
                0xA0..=0xAF => self.map((marker & 0x0F) as usize)?,
                0xD8 => {
                    let n = self.byte()? as usize;
                    self.map(n)?
                }
                0xD9 => {
                    let n = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
                    self.map(n)?
                }
                0xDA => {
                    let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize;
                    self.map(n)?
                }
                0xB0..=0xBF => {
                    let n = (marker & 0x0F) as usize;
                    let tag = self.byte()?;
                    self.nested(|d| {
                        let mut fields = Vec::with_capacity(n);
                        for _ in 0..n {
                            fields.push(d.decode()?);
                        }
                        Ok(Pack::Struct { tag, fields })
                    })?
                }
                other => return Err(PackError::UnknownMarker { marker: other, at }),
            })
        }

        fn string_value(&mut self, n: usize, at: usize) -> Result<Pack, PackError> {
            let bytes = self.take(n)?;
            let s = std::str::from_utf8(bytes).map_err(|_| PackError::BadUtf8 { at })?;
            Ok(Pack::Value(Value::Str(s.to_string())))
        }

        fn list(&mut self, n: usize) -> Result<Pack, PackError> {
            self.nested(|d| {
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    // Where today's decoder calls `(d.item)(..)`.
                    items.push(decode_value(d.decode()?)?);
                }
                Ok(Pack::Value(Value::List(items.into())))
            })
        }

        fn map(&mut self, n: usize) -> Result<Pack, PackError> {
            self.nested(|d| {
                let mut entries = BTreeMap::new();
                for _ in 0..n {
                    let k = match d.decode()?.into_value()? {
                        Value::Str(s) => s,
                        other => {
                            return Err(PackError::Unrepresentable(format!(
                                "a map key must be a string, got {}",
                                other.type_name()
                            )));
                        }
                    };
                    // Where today's decoder calls `(d.item)(..)`.
                    entries.insert(k, decode_value(d.decode()?)?);
                }
                Ok(Pack::Value(Value::Map(entries)))
            })
        }
    }
}

/// A RUN message's payload from its three fields.
fn message(fields: [Pack; 3]) -> Vec<u8> {
    let mut payload = Vec::new();
    encode_struct(RUN, &fields, &mut payload).expect("encodes");
    payload
}

/// A RUN message's payload: the query, `params`, and an empty extras map.
fn run_message(query: &str, params: BTreeMap<String, Value>) -> Vec<u8> {
    message([
        Pack::Value(str(query)),
        Pack::Value(Value::Map(params)),
        Pack::Value(Value::Map(BTreeMap::new())),
    ])
}

fn str(s: &str) -> Value {
    Value::Str(s.into())
}

/// Eight scalars, as a driver sends for a point lookup or a small write.
fn flat() -> BTreeMap<String, Value> {
    [
        ("id", Value::Int(4_711)),
        ("name", str("alice")),
        ("age", Value::Int(42)),
        ("score", Value::Float(0.875)),
        ("active", Value::Bool(true)),
        ("city", str("Lisbon")),
        ("since", Value::Int(1_700_000_000)),
        ("note", Value::Null),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// A map at each of four levels, each holding two scalars, a list of three
/// integers, and the next level.
fn nested(depth: usize) -> BTreeMap<String, Value> {
    let mut m: BTreeMap<String, Value> = [
        ("n", Value::Int(depth as i64)),
        ("s", str("level")),
        (
            "xs",
            Value::List(Arc::new(vec![Value::Int(1), Value::Int(2), Value::Int(3)])),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    if depth > 1 {
        m.insert("next".into(), Value::Map(nested(depth - 1)));
    }
    m
}

/// 1,000 entries, integers and strings alternating.
fn thousand() -> BTreeMap<String, Value> {
    (0..1_000)
        .map(|i| {
            let v = if i % 2 == 0 {
                Value::Int(i)
            } else {
                Value::Str(format!("value-{i}"))
            };
            (format!("k{i:04}"), v)
        })
        .collect()
}

/// The node every probe carries, as a client that chose an entity's id
/// would send it.
fn node() -> Value {
    Value::Node {
        id: 7,
        labels: vec!["Person".into()],
        props: BTreeMap::new(),
    }
}

/// Arm identity, both ways: the client arm refuses each probe's node by its
/// tag, and the graph and before arms build it, or refuse it only as a
/// structure where the query's value should be.
fn assert_identity(when: &str) {
    let empty = || Pack::Value(Value::Map(BTreeMap::new()));
    let one_down = run_message("RETURN $n", [("n".to_string(), node())].into_iter().collect());
    let as_params = message([Pack::Value(str("RETURN $n")), Pack::Value(node()), empty()]);
    let as_query = message([Pack::Value(node()), empty(), empty()]);
    for (probe, payload) in [
        ("a node parameter", &one_down),
        ("a node sent as the parameters field", &as_params),
        ("a node sent as the query field", &as_query),
    ] {
        match client_run(payload) {
            Err(PackError::NotAParameter { tag: SIG_NODE }) => {}
            other => panic!("{when}: the client arm did not refuse {probe}: {other:?}"),
        }
    }
    for arm in [GRAPH, BEFORE] {
        let name = arm.name;
        match (arm.run)(&one_down) {
            Ok(Read {
                params: Value::Map(params),
                ..
            }) if matches!(params.get("n"), Some(Value::Node { id: 7, .. })) => {}
            other => panic!("{when}: the {name} arm did not build a node parameter: {other:?}"),
        }
        match (arm.run)(&as_params) {
            Ok(Read {
                params: Value::Node { id: 7, .. },
                ..
            }) => {}
            other => panic!("{when}: the {name} arm did not build a node sent as the parameters field: {other:?}"),
        }
        match (arm.run)(&as_query) {
            Err(PackError::BadStructure { tag: SIG_NODE, .. }) => {}
            other => panic!(
                "{when}: the {name} arm did not refuse a node sent as the query field as a structure \
                 where a value should be: {other:?}"
            ),
        }
    }
}

/// Every arm reads `payload` alike, its parameters the map sent.
fn assert_read_alike(shape: &str, payload: &[u8], query: &str, params: BTreeMap<String, Value>) {
    let sent = Read {
        query: str(query),
        params: Value::Map(params),
        extras: Some(0),
    };
    for arm in [CLIENT, GRAPH, BEFORE] {
        assert_eq!(
            (arm.run)(payload).expect("reads the shape"),
            sent,
            "{shape}: the {} arm did not read what was sent",
            arm.name
        );
    }
}

/// The mean nanoseconds of one decode over `reps` decodes of `payload`.
fn sample(arm: &Arm, payload: &[u8], reps: usize) -> f64 {
    let started = Instant::now();
    for _ in 0..reps {
        black_box((arm.run)(black_box(payload)).expect("decodes"));
    }
    started.elapsed().as_secs_f64() * 1e9 / reps as f64
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// `a / b - 1` per round, as `median% [low .. high]`, and whether the two
/// arms' ranges overlap.
fn against(a: &[f64], b: &[f64]) -> String {
    let (d, lo, hi) = median(a.iter().zip(b).map(|(a, b)| (a / b - 1.0) * 100.0).collect());
    let (_, a_lo, a_hi) = median(a.to_vec());
    let (_, b_lo, b_hi) = median(b.to_vec());
    let verdict = if a_lo <= b_hi && b_lo <= a_hi {
        "ranges overlap: no measurable delta"
    } else {
        "ranges apart: a measurable delta"
    };
    format!("{d:+.2}% [{lo:+.2} .. {hi:+.2}], {verdict}")
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_refusing_entity_parameters_costs_a_decode() {
    assert_identity("before the rounds");
    let shapes: Vec<(&str, Vec<u8>)> = [
        ("flat, 8 scalars", "MATCH (p:Person {id: $id}) RETURN p.name", flat()),
        ("nested four deep", "RETURN $next", nested(4)),
        ("1,000 entries", "RETURN size(keys($m))", thousand()),
    ]
    .into_iter()
    .map(|(shape, query, params)| {
        let payload = run_message(query, params.clone());
        assert_read_alike(shape, &payload, query, params);
        (shape, payload)
    })
    .collect();
    let arms = [CLIENT, GRAPH, BEFORE];
    // Every arm decodes a shape the same number of times, set from the
    // client arm in the warm-up round, which is dropped.
    let mut reps = vec![0usize; shapes.len()];
    for (s, (_, payload)) in shapes.iter().enumerate() {
        let probe_reps = 200;
        let per = sample(&CLIENT, payload, probe_reps);
        reps[s] = ((SAMPLE_FOR.as_secs_f64() * 1e9 / per) as usize).max(probe_reps);
        for arm in &arms {
            let _ = sample(arm, payload, reps[s]);
        }
    }
    let mut ns = vec![[Vec::new(), Vec::new(), Vec::new()]; shapes.len()];
    for round in 0..ROUNDS {
        for (s, (_, payload)) in shapes.iter().enumerate() {
            // The arms' order rotates by round.
            for k in 0..arms.len() {
                let arm = (round + k) % arms.len();
                ns[s][arm].push(sample(&arms[arm], payload, reps[s]));
            }
        }
    }
    assert_identity("after the rounds");
    println!(
        "RP2 — a RUN's decode, ns per message, median of {ROUNDS} [range]; client = what the server does \
         (Decoder::client_input, the scan of the fields, decode_client_value), graph = Decoder::new + \
         decode_value, before = the decoder without H2's item dispatch + decode_value:"
    );
    for (s, (shape, payload)) in shapes.iter().enumerate() {
        let [client, graph, before] = &ns[s];
        let spread = |v: &[f64]| {
            let (m, lo, hi) = median(v.to_vec());
            format!("{m:.1} [{lo:.1} .. {hi:.1}]")
        };
        println!(
            "  {shape} ({} bytes, {} decodes a sample): client {}, graph {}, before {}",
            payload.len(),
            reps[s],
            spread(client),
            spread(graph),
            spread(before),
        );
        println!("    client / before - 1, per round (H2, RP2's verdict): {}", against(client, before));
        println!("    client / graph - 1, per round (the tag checks and the scan): {}", against(client, graph));
        println!("    graph / before - 1, per round (the item dispatch): {}", against(graph, before));
    }
}
