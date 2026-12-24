//! `engram.export.file` writes a label's nodes through the server's sink a
//! chunk at a time — as JSON lines, which the sink writes as they come. A
//! Parquet file (`{format: 'parquet'}`) is written whole at its finish, each
//! column typed by every value it holds, so its sink keeps every node until
//! then: the export holds the label in memory, as `engram.export.nodes`
//! does, and is held to the statement's row budget as that is — past its
//! share, refused by name, with the file given up. A JSON lines export of
//! the same label under the same budget is not.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::export::{ExportFile, ExportSink, ExportWriter, ExportWritten};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

/// What became of each file the sink was asked for, by name: `Some(rows)`
/// once finished, `None` once given up.
#[derive(Default)]
struct Files(Mutex<BTreeMap<String, Option<u64>>>);

struct Sink(Arc<Files>);

struct Writer {
    files: Arc<Files>,
    name: String,
}

impl ExportSink for Sink {
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        Ok(Box::new(Writer {
            files: Arc::clone(&self.0),
            name: file.name.to_string(),
        }))
    }
}

impl ExportWriter for Writer {
    fn record(&mut self, _json: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn finish(self: Box<Self>, rows: u64) -> Result<ExportWritten, String> {
        self.files.0.lock().expect("files").insert(self.name.clone(), Some(rows));
        Ok(ExportWritten {
            path: self.name.clone(),
            key: Some("the rig's".into()),
            note: None,
        })
    }
    fn abandon(self: Box<Self>) {
        self.files.0.lock().expect("files").insert(self.name.clone(), None);
    }
}

#[test]
fn a_parquet_file_export_past_its_row_budget_is_refused_by_name() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 50) AS i CREATE (:Big {i: i, pad: 'x'})").expect("seeded");
    let files = Arc::new(Files::default());
    g.set_export_sink(Some(Arc::new(Sink(Arc::clone(&files)))));
    g.set_row_budget(Some(10));
    let parquet = |name: &str| format!("CALL engram.export.file('Big', '{name}', {{format: 'parquet'}}) YIELD rows RETURN rows");
    match run(&g, &parquet("big.parquet")) {
        Err(RunError::Semantic(m)) if m.contains("row budget") => {}
        other => panic!("a Parquet export of 50 nodes under a 10-row budget was not refused by the budget: {other:?}"),
    }
    assert_eq!(
        files.0.lock().expect("files").get("big.parquet"),
        Some(&None),
        "a Parquet export the budget refused was not given up"
    );
    // A JSON lines file streams, and is not held to it.
    assert_eq!(
        run(&g, "CALL engram.export.file('Big', 'big.jsonl') YIELD rows RETURN rows").expect("a JSON lines export streams"),
        vec![vec![Value::Int(50)]]
    );
    // Within its budget the Parquet export is written, every node.
    g.set_row_budget(Some(1_000));
    assert_eq!(run(&g, &parquet("all.parquet")).expect("within its budget"), vec![vec![Value::Int(50)]]);
    assert_eq!(files.0.lock().expect("files").get("all.parquet"), Some(&Some(50)));
}
