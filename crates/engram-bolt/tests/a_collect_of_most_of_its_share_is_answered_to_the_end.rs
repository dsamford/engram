//! A collect of most of its statement's share is answered to the end, as a
//! session holds it (ledger L-2622b1, the reviewer's question). The
//! statement's charge ends as its run returns; the result its session holds
//! for its client is charged from there, in the pool too (`RESULT_BYTES`),
//! until its client has pulled it. Were the list charged as the statement's
//! and as the result's at once, a list of 0.6 of a share would stand at 1.2
//! of it in a pool no larger.
//!
//! On the pipeline, one hub's 70,000 values collected by hub; on the batch
//! walk, 154 texts of 64 KiB collected by a computed key over one label, one
//! group. Each statement is run and pulled first under a ceiling and no pool,
//! which warms the columns it reads and counts what its fold keeps; then run
//! under a pool and a share floor of 5/3 of that: answered, the statement
//! holding none of it once run, the result held and counted, and pulled
//! whole. Each run asserts its road. The statement's own charge is
//! `engram-graph`'s test of the same question
//! (`a_collect_of_most_of_its_share_is_charged_once_on_its_way_to_its_answer`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, UNCHARGED_KEPT};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The ceiling, the pool and the counts are process-wide: the tests here run
/// one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

const LEAVES: i64 = 70_000;
const DOCS: i64 = 154;
const TEXT: usize = 64 * 1024;
const MIB: u64 = 1 << 20;

const ON_PIPELINE: &str = "MATCH (hub:Hub)-[:R]->(l:Leaf) RETURN hub.id AS h, collect(l.v) AS vs";
const ON_BATCH: &str = "MATCH (d:Doc) WHERE d.i >= 0 WITH d.i % 1 AS g, collect(d.t) AS ts RETURN g, ts";

/// Counted as the pipeline's fold begins, so a run refused in it shows it.
const PIPELINE: &str = "interp.pipeline aggregate native-key group-by";
/// Counted as the batch walk's scan begins, before its fold.
const SCANS: &str = "interp.columnar aggregate scans";
const CACHED: &str = "interp.columnar aggregate folded over cached columns";

/// b0's roads: what each counts its fold kept (`UNCHARGED_KEPT`).
const BATCH_ROAD: usize = 0;
const PIPELINE_ROAD: usize = 1;

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = Vec::new();
    for chunk in payload.chunks(u16::MAX as usize) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply in `bytes`: its tag and its fields.
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("a reply that is not a structure");
                };
                let fields = fields.into_iter().map(|f| f.into_value().expect("a value")).collect();
                out.push((tag, fields));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn ddl(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// One hub with 70,000 leaves; 154 Docs of a 64 KiB text.
fn world() -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(2_628), Namespace(1));
    ddl(&g, "CREATE (:Hub {id: 0})", BTreeMap::new());
    ddl(
        &g,
        &format!("MATCH (hub:Hub) UNWIND range(0, {}) AS k CREATE (hub)-[:R]->(:Leaf {{v: k}})", LEAVES - 1),
        BTreeMap::new(),
    );
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("x".repeat(TEXT)));
    ddl(&g, &format!("UNWIND range(1, {DOCS}) AS i CREATE (:Doc {{i: i, t: $t}})"), params);
    g.set_columnar_scans(true);
    Arc::new(g)
}

/// A ceiling, and a pool with a share floor of its size, for a run, put back
/// as it drops. A pool of 0 bounds nothing, and leaves the floor as it was.
struct Governed(u64, u64, u64);

impl Governed {
    fn with_pool(pool: u64) -> Governed {
        let floor = STATEMENT_SHARE_FLOOR.load(Relaxed);
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(if pool > 0 { pool } else { floor }, Relaxed),
        )
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

/// The replies, the counters moved, and the bytes b0 counted as kept.
type Ran = (Vec<(u8, Vec<Value>)>, BTreeMap<String, u64>, u64);

/// RUN `q`: its replies, the counters its run moved, and what b0 counted its
/// fold kept on `road`.
fn run(s: &mut BoltServer, q: &str, road: usize) -> Ran {
    let before = UNCHARGED_KEPT.bytes[road].load(Relaxed);
    let bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let (r, t) = engram_observe::with_trace(|| replies(&s.feed(&bytes).expect("run")));
    (r, t.counters().clone(), UNCHARGED_KEPT.bytes[road].load(Relaxed) - before)
}

/// PULL every record: the replies.
fn pull(s: &mut BoltServer) -> Vec<(u8, Vec<Value>)> {
    let mut all = BTreeMap::new();
    all.insert("n".to_string(), Value::Int(-1));
    replies(&s.feed(&msg(PULL, vec![Pack::Value(Value::Map(all))])).expect("pull"))
}

/// The list the one record holds, by its length, and whether the pull ended
/// in a SUCCESS.
fn pulled(r: &[(u8, Vec<Value>)]) -> (usize, bool) {
    let records: Vec<&Vec<Value>> = r.iter().filter(|(tag, _)| *tag == RECORD).map(|(_, f)| f).collect();
    let n = match records.as_slice() {
        [fields] => match fields.first() {
            Some(Value::List(row)) => match row.as_slice() {
                [_, Value::List(vs)] => vs.len(),
                other => panic!("a record of a key and a list, got {} values", other.len()),
            },
            other => panic!("a record's values, got {other:?}"),
        },
        other => panic!("one record, got {}", other.len()),
    };
    (n, r.last().is_some_and(|(tag, _)| *tag == SUCCESS))
}

/// Run and pull `q` warm, then run it under a pool of 5/3 of what its fold
/// keeps and pull it: answered to the end, `n` values.
fn answered_to_the_end(q: &str, road: usize, on_road: impl Fn(&BTreeMap<String, u64>) -> bool, n: usize) {
    let g = world();
    let mut s = session(&g);
    let counted = {
        let _ceiling = Governed::with_pool(0);
        let (r, counters, counted) = run(&mut s, q, road);
        assert_eq!(r.first().map(|(tag, _)| *tag), Some(SUCCESS), "the fixture: `{q}` was not answered with no pool");
        assert!(on_road(&counters), "the fixture: `{q}` did not take its road: {counters:?}");
        assert_eq!(pulled(&pull(&mut s)), (n, true), "the fixture: `{q}` was not pulled whole with no pool");
        counted
    };
    assert!(counted > MIB, "the fixture: `{q}`'s fold kept {counted} bytes, by b0's count");
    let pool = counted * 5 / 3;
    let _ceiling = Governed::with_pool(pool);
    let (r, counters, counted) = run(&mut s, q, road);
    assert!(on_road(&counters), "the fixture: `{q}` under its pool did not take its road: {counters:?}");
    assert_eq!(
        r.first().map(|(tag, _)| *tag),
        Some(SUCCESS),
        "a collect of 0.6 of its share was refused under a pool of {pool} bytes, the size of its share: its {counted} \
         bytes were charged more than once on their way to its client: {r:?}"
    );
    let statement = engram_graph::stmt_memory::statement_bytes();
    let result = engram_graph::stmt_memory::result_bytes();
    assert!(result > 0, "the fixture: the result its session holds is not counted in the pool");
    assert!(
        statement < counted / 2,
        "the statement still held {statement} bytes once its run returned, beside the {result} its result holds: \
         its list stood in the pool twice"
    );
    assert_eq!(pulled(&pull(&mut s)), (n, true), "`{q}` was not pulled whole under a pool the size of its share");
}

/// THE PIPELINE: one hub's 70,000 values, answered to the end.
#[test]
fn the_pipelines_collect_of_most_of_its_share_is_answered_to_the_end() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    answered_to_the_end(ON_PIPELINE, PIPELINE_ROAD, |c| c.get(PIPELINE).copied().unwrap_or(0) > 0, LEAVES as usize);
}

/// THE BATCH WALK: 154 texts of 64 KiB, answered to the end.
#[test]
fn the_batch_walks_collect_of_most_of_its_share_is_answered_to_the_end() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let moved = |c: &BTreeMap<String, u64>, k: &str| c.get(k).copied().unwrap_or(0) > 0;
    answered_to_the_end(ON_BATCH, BATCH_ROAD, |c| moved(c, SCANS) && !moved(c, CACHED), DOCS as usize);
}
