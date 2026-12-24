//! `engram.export.file` writes a label's nodes through the server's sink a
//! chunk at a time, and it walks the label the same way: its membership rows
//! in id order, in parts, each a bounded range of ids that the store walks
//! with a stop at one chunk ([`EXPORT_CHUNK`]) — never every id of the label
//! gathered first. Each part is counted where the store hands its ids back,
//! with the ids it gave, and a part that gave more than a chunk is counted on
//! its own: the counters this holds the walk to. A walk that gathered the
//! label and cut it into chunks makes no ranged part, and fails here.
//!
//! A part's range bounds what the store reads for it, too. On a store whose
//! tail holds writes, or that has more than one segment, a ranged walk reads
//! its range a window at a time, a window ending where the tail holds more of
//! the range than one copy takes of it. A copy takes up to its cap of the
//! tail's rows in the span, in rounds across the tail's shards, a shard that
//! holds the whole span taking the room the others leave. So no part spans
//! more than [`EXPORT_PART_SPAN`] ids, however far from the first id the
//! label's members start: here a copy's cap is that many rows, so a part
//! within the bound is read in one window, and one past it is cut at the
//! tail's edge, which the store counts.
//!
//! The walk is the label's whole membership, every node once and in order,
//! and inside a transaction it is what the transaction sees: its own nodes
//! in, the ones it deleted out.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::export::{EXPORT_CHUNK, EXPORT_PART_SPAN, ExportFile, ExportSink, ExportWriter, ExportWritten};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// The ids each file was given, in the order it was given them.
#[derive(Default)]
struct Files(Mutex<BTreeMap<String, Vec<u64>>>);

struct Sink(Arc<Files>);

struct Writer {
    files: Arc<Files>,
    name: String,
    ids: Vec<u64>,
}

impl ExportSink for Sink {
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        Ok(Box::new(Writer {
            files: Arc::clone(&self.0),
            name: file.name.to_string(),
            ids: Vec::new(),
        }))
    }
}

impl ExportWriter for Writer {
    fn record(&mut self, _json: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn node(&mut self, id: u64, _labels: Vec<String>, _props: BTreeMap<String, Value>) -> Result<(), String> {
        self.ids.push(id);
        Ok(())
    }
    fn finish(self: Box<Self>, _rows: u64) -> Result<ExportWritten, String> {
        self.files.0.lock().expect("files").insert(self.name.clone(), self.ids.clone());
        Ok(ExportWritten {
            path: self.name.clone(),
            key: Some("the rig's".into()),
            note: None,
        })
    }
    fn abandon(self: Box<Self>) {}
}

/// The label's ids, as `MATCH` reads them, ascending.
fn label_ids(g: &Graph) -> Vec<u64> {
    ok(g, "MATCH (n:Big) RETURN id(n) AS id ORDER BY id")
        .into_iter()
        .map(|r| match r[..] {
            [Value::Int(id)] => id as u64,
            _ => panic!("an id: {r:?}"),
        })
        .collect()
}

#[test]
fn a_file_export_of_a_large_label_holds_one_chunk_of_ids_at_a_time() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Three chunks and a part, with another label's nodes between them, so
    // the walk is of the label's own rows.
    let n = 3 * EXPORT_CHUNK + 5;
    ok(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:Big {{i: i}}) WITH i WHERE i % 7 = 0 CREATE (:Other {{i: i}})"));
    let files = Arc::new(Files::default());
    g.set_export_sink(Some(Arc::new(Sink(Arc::clone(&files)))));
    let (rows, trace) =
        engram_observe::with_trace(|| run(&g, "CALL engram.export.file('Big', 'big.jsonl') YIELD rows RETURN rows"));
    assert_eq!(rows.expect("the export"), vec![vec![Value::Int(n as i64)]]);
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    let (parts, given) = (counted("graph.export id parts walked"), counted("graph.export ids walked"));
    assert_eq!(
        counted("graph.export id parts past the chunk size"),
        0,
        "a part of the walk held more than one chunk of the label's ids at once: {given} ids in {parts} parts",
    );
    assert_eq!(given, n as u64, "every id of the label walked once, as the store gave it");
    assert!(
        parts >= n.div_ceil(EXPORT_CHUNK) as u64,
        "{n} ids in {parts} ranged parts: the walk did not take the label from the store a bounded part at a time"
    );
    // Every node of the label, once, in id order.
    assert_eq!(files.0.lock().expect("files")["big.jsonl"], label_ids(&g));

    // Inside a transaction the walk is what the transaction sees: the nodes
    // it made are in, the ones it deleted are out.
    let txn = g.open_txn();
    let (txn, (seen, exported)) = g.with_txn(txn, || {
        ok(&g, "UNWIND range(1, 10) AS i CREATE (:Big {i: -i})");
        ok(&g, &format!("MATCH (n:Big) WHERE n.i IN [1, {}, {n}] DELETE n", EXPORT_CHUNK + 1));
        ok(&g, "CALL engram.export.file('Big', 'txn.jsonl') YIELD rows RETURN rows");
        (label_ids(&g), files.0.lock().expect("files")["txn.jsonl"].clone())
    });
    g.rollback_owned(txn);
    assert_eq!(seen.len(), n + 10 - 3);
    assert_eq!(exported, seen, "the export inside a transaction is not what the transaction sees");
}

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A label whose members start ten million ids from the first, on a paged
/// store whose tail holds writes: the walk crosses the gap, and takes the
/// label, in parts no wider than [`EXPORT_PART_SPAN`] ids, so the store
/// reads no more than that many of the label's rows of the tail for any
/// part, each in one window. A walk whose parts widen across the gap without
/// a bound reaches the label in a part that spans all of it, more than one
/// copy of the tail takes, and the store cuts its windows at the tail's edge
/// there.
#[test]
fn a_label_far_from_the_first_id_is_copied_out_of_a_paged_store_a_bounded_part_at_a_time() {
    let dir = Scratch(std::env::temp_dir().join(format!("engram-export-far-label-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("a scratch directory");
    let store = Store::new();
    // Ten million ids before the label's first, as a restart leaves them: a
    // reservation of that many abandoned, and the next graph over the store
    // minting past it.
    const GAP: u64 = 10_000_000;
    {
        let first = Graph::new(store.clone(), Realm(1), Namespace(1));
        first.set_id_reservation(GAP as usize);
        ok(&first, "CREATE (:Other)");
    }
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // A chunk of the label sealed into a paged segment, and three parts'
    // spans of it and more written after, into the tail: more than one copy
    // of the tail takes below.
    let (sealed, tail) = (EXPORT_CHUNK, 3 * EXPORT_PART_SPAN + EXPORT_CHUNK);
    ok(&g, &format!("UNWIND range(1, {sealed}) AS i CREATE (:Big {{i: i}})"));
    let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
    ok(&g, &format!("UNWIND range(1, {tail}) AS i CREATE (:Big {{i: -i}})"));
    let ids = label_ids(&g);
    assert_eq!(ids.len(), sealed + tail);
    assert!(ids[0] > GAP, "the label starts past the gap, at {}", ids[0]);
    // The tail's copy for one window of a ranged walk: a part's span of rows.
    // A label's membership rows share one shard of the tail — a key's first
    // bytes choose it, and an id's first bytes are its high ones — and a copy
    // takes the room the empty shards leave from the one that holds them
    // (the review of ledgers L-2095 and L-2102: it took a 64th of its cap
    // from each shard, so such a span was cut at a 64th of the cap). So the
    // rows a part within the bound holds of the tail fit one copy; a part
    // holding more is read in more windows, cut at the tail's edge.
    let copy = EXPORT_PART_SPAN;
    store.set_tail_copyout_cap(copy);
    let files = Arc::new(Files::default());
    g.set_export_sink(Some(Arc::new(Sink(Arc::clone(&files)))));
    let (rows, trace) =
        engram_observe::with_trace(|| run(&g, "CALL engram.export.file('Big', 'far.jsonl') YIELD rows RETURN rows"));
    assert_eq!(rows.expect("the export"), vec![vec![Value::Int((sealed + tail) as i64)]]);
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    let parts = counted("graph.export id parts walked");
    assert!(
        counted("store.span copied the tail out per shard") > 0,
        "no part copied the tail out: the walk never took the copying path this measures"
    );
    assert_eq!(
        counted("store.span window ended at the tail's edge"),
        0,
        "a part of the walk held more of the tail's rows in its span than one copy of {copy} rows takes: a part \
         spanned more than {EXPORT_PART_SPAN} ids ({parts} parts)"
    );
    assert_eq!(counted("graph.export id parts past the chunk size"), 0);
    assert_eq!(counted("graph.export ids walked"), (sealed + tail) as u64);
    // The gap costs a part per span of it, each copying nothing.
    let most = GAP / EXPORT_PART_SPAN as u64 + 2 * (sealed + tail).div_ceil(EXPORT_CHUNK) as u64 + 16;
    assert!(parts <= most, "{parts} parts to cross a gap of {GAP} ids and walk {} ids", sealed + tail);
    assert_eq!(files.0.lock().expect("files")["far.jsonl"], ids, "the export is not the label, once, in id order");
    // The count above is not idle: with a copy taking a quarter of a part's
    // span, every part of the label holds more of the tail than one copy
    // takes, and each is cut at the tail's edge.
    store.set_tail_copyout_cap(EXPORT_PART_SPAN / 4);
    let (rows, trace) =
        engram_observe::with_trace(|| run(&g, "CALL engram.export.file('Big', 'cut.jsonl') YIELD rows RETURN rows"));
    store.set_tail_copyout_cap(65_536);
    assert_eq!(rows.expect("the export"), vec![vec![Value::Int((sealed + tail) as i64)]]);
    assert!(
        trace.counters().get("store.span window ended at the tail's edge").copied().unwrap_or(0) > 0,
        "parts holding four times what a copy of the tail takes were never cut at the tail's edge"
    );
}
