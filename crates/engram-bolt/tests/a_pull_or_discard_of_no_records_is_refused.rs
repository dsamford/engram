//! A `PULL` or a `DISCARD` takes `n` records: at least one, or `-1` for every
//! record left. Any other `n` is refused by name, as Neo4j refuses a size
//! below one, never answered. Answered, `n: 0` took nothing, said
//! `has_more`, and counted as the client reading its result: a client whose
//! credential had expired kept its rows, and its principal's charge for
//! them, for as long as it sent one every minute.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;
const RUN: u8 = 0x10;
const DISCARD: u8 = 0x2F;
const PULL: u8 = 0x3F;
const RESET: u8 = 0x0F;

const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// `(tag, first field as a map)` per reply message.
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// A session past HELLO and LOGON, on a server that authenticates nobody.
fn session() -> BoltServer {
    let mut s = BoltServer::shared(Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1))));
    s.feed(&V54).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, SUCCESS);
    let logon = replies(&s.feed(&msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon"));
    assert_eq!(logon[0].0, SUCCESS, "logon: {logon:?}");
    s
}

fn open(s: &mut BoltServer) {
    let run = msg(RUN, vec![Pack::Value(Value::Str("UNWIND range(1, 5) AS i RETURN i".into())), map(&[]), map(&[])]);
    let r = replies(&s.feed(&run).expect("run"));
    assert_eq!(r[0].0, SUCCESS, "RUN: {r:?}");
}

fn ask(s: &mut BoltServer, tag: u8, n: i64) -> Vec<(u8, BTreeMap<String, Value>)> {
    replies(&s.feed(&msg(tag, vec![map(&[("n", Value::Int(n))])])).expect("feed"))
}

#[test]
fn a_pull_or_discard_of_fewer_than_one_record_is_refused_by_name() {
    for (what, tag) in [("PULL", PULL), ("DISCARD", DISCARD)] {
        for n in [0, -2, i64::MIN] {
            let mut s = session();
            open(&mut s);
            let r = ask(&mut s, tag, n);
            assert_eq!(r.len(), 1, "{what} {{n: {n}}} sent records: {r:?}");
            let (answer, m) = &r[0];
            assert_eq!(*answer, FAILURE, "{what} {{n: {n}}} was answered: {m:?}");
            assert_eq!(m.get("code"), Some(&Value::Str("Neo.ClientError.Request.Invalid".into())), "{m:?}");
            let Some(Value::Str(told)) = m.get("message") else {
                panic!("no message: {m:?}");
            };
            assert!(told.contains(what) && told.contains("`n`") && told.contains(&n.to_string()), "{told}");
            // The session has failed: what follows is ignored until RESET.
            assert_eq!(ask(&mut s, PULL, 1)[0].0, IGNORED);
            assert_eq!(replies(&s.feed(&msg(RESET, vec![])).expect("reset"))[0].0, SUCCESS);
        }
    }
}

/// The sizes a driver sends are as they were: one or more records, or every
/// record left.
#[test]
fn a_pull_of_one_or_more_records_or_of_all_of_them_is_answered() {
    let mut s = session();
    open(&mut s);
    let r = ask(&mut s, PULL, 2);
    assert_eq!(r.iter().filter(|(t, _)| *t == RECORD).count(), 2, "{r:?}");
    assert_eq!(r.last().and_then(|x| x.1.get("has_more")), Some(&Value::Bool(true)), "{r:?}");
    let r = ask(&mut s, DISCARD, 1);
    assert_eq!(r.len(), 1, "a DISCARD sends no records: {r:?}");
    assert_eq!(r[0].1.get("has_more"), Some(&Value::Bool(true)), "{r:?}");
    let r = ask(&mut s, PULL, -1);
    assert_eq!(r.iter().filter(|(t, _)| *t == RECORD).count(), 2, "{r:?}");
    assert_eq!(r.last().map(|x| x.0), Some(SUCCESS), "{r:?}");
    assert!(r.last().is_some_and(|x| !x.1.contains_key("has_more")), "{r:?}");
}
