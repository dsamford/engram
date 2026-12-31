//! A graph that goes while a file export of it is written leaves no file: the export hears no
//! stop here, and its writer is told to give the file up all the same. An export of another
//! graph of the store is finished.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::export::{ExportFile, ExportSink, ExportWriter, ExportWritten};
use engram_graph::going::{What, begins};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DROPPED: What = What::Graph(Realm(1), Namespace(1));
const GONE: &str = "gone.jsonl";

/// How each file ended, by name: whether it was finished.
type Ended = Arc<Mutex<BTreeMap<String, bool>>>;

/// Files, and as the first record of [`GONE`] is written graph 1 is dropped.
struct Sink(Store, Ended);

struct Writer {
    store: Store,
    ended: Ended,
    name: String,
    records: usize,
}

impl ExportSink for Sink {
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        Ok(Box::new(Writer {
            store: self.0.clone(),
            ended: Arc::clone(&self.1),
            name: file.name.to_string(),
            records: 0,
        }))
    }
}

impl ExportWriter for Writer {
    fn record(&mut self, _json: &[u8]) -> Result<(), String> {
        if self.records == 0 && self.name == GONE {
            let _going = begins(&self.store, DROPPED);
        }
        self.records += 1;
        Ok(())
    }
    fn finish(self: Box<Self>, _rows: u64) -> Result<ExportWritten, String> {
        self.ended.lock().expect("ended").insert(self.name.clone(), true);
        Ok(ExportWritten { path: self.name.clone(), key: Some("the rig's".into()), note: None })
    }
    fn abandon(self: Box<Self>) {
        self.ended.lock().expect("ended").insert(self.name.clone(), false);
    }
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

#[test]
fn a_file_is_finished_only_of_a_graph_that_stands() {
    let store = Store::new();
    let ended = Ended::default();
    let graphs: Vec<Graph> = [1, 2].into_iter().map(|ns| Graph::new(store.clone(), Realm(1), Namespace(ns))).collect();
    for g in &graphs {
        run(g, "UNWIND range(1, 5) AS i CREATE (:Crate {n: i})").expect("a write");
        g.set_export_sink(Some(Arc::new(Sink(store.clone(), Arc::clone(&ended)))));
    }
    let export = |g: &Graph, name: &str| run(g, &format!("CALL engram.export.file('Crate', '{name}') YIELD rows RETURN rows"));
    assert_eq!(export(&graphs[1], "stands.jsonl").expect("an export"), vec![vec![Value::Int(5)]]);
    let gone = export(&graphs[0], GONE);
    assert!(matches!(gone, Err(RunError::Cancelled)), "the export of a graph that went is answered: {gone:?}");
    let ended = ended.lock().expect("ended");
    assert_eq!(
        (ended.get("stands.jsonl"), ended.get(GONE)),
        (Some(&true), Some(&false)),
        "a file of a graph that went was finished"
    );
}
