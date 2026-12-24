//! An export of one relationship type — `engram.export.relationships`, or a
//! file export of `{relationships: true}` — reads that type's relationships
//! and no other's (the follow-up L-1356). With no index by type it walked the
//! whole relationship partition a chunk at a time and read each
//! relationship's type and ends by a point read, so a small type in a large
//! graph cost a read of every relationship.
//!
//! It takes the type's ids and ends from the type's population
//! (`Graph::rel_members`). Kept current by the shared cache, that costs the
//! export no walk at all. Built, it is read from the type's adjacency table
//! (ledger L-2287), which its first reading asks for and, where no build
//! thread makes it, builds: one walk of every relationship's out-adjacency
//! entry, its key alone, once. After that a build reads the type's rows and
//! nothing of the side, which this counts as it is.
//! A write of the type moves its population's epoch and the next export
//! builds it again; a write of another type does not. A population is built
//! only while the type's relationships fit the statement's share of the row
//! budget: past it the export walks the partition a chunk at a time, as it
//! did, and is not refused for it. Inside a transaction with buffered writes,
//! whose relationships no shared population holds, it walks the partition
//! too. Every way, it exports the relationships `MATCH` reads, each once.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::export::{ExportFile, ExportSink, ExportWriter, ExportWritten};
use engram_graph::{Graph, RelRow, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::Trace;
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

fn ids(rows: Vec<Vec<Value>>) -> Vec<i64> {
    let mut out: Vec<i64> = rows
        .into_iter()
        .map(|r| match r[..] {
            [Value::Int(id)] => id,
            _ => panic!("an id: {r:?}"),
        })
        .collect();
    out.sort_unstable();
    out
}

/// The relationship ids each file was given, in the order it was given them.
#[derive(Default)]
struct Files(Mutex<BTreeMap<String, Vec<i64>>>);

struct Sink(Arc<Files>);

struct Writer {
    files: Arc<Files>,
    name: String,
    ids: Vec<i64>,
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
    fn relationship(&mut self, rel: RelRow) -> Result<(), String> {
        self.ids.push(i64::try_from(rel.id).expect("an id"));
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

const EXPORT: &str = "CALL engram.export.relationships('PAID') YIELD id RETURN id";
const MATCHED: &str = "MATCH ()-[r:PAID]->() RETURN id(r)";

/// What one export cost, by its counters.
#[derive(Debug, PartialEq, Eq)]
struct Cost {
    /// Populations built.
    built: u64,
    /// Adjacency entries a population's own walk of the out side visited:
    /// none where it was built from the type's table.
    entries: u64,
    /// Populations the shared cache served current.
    reused: u64,
    /// Relationship ids whose records the export read.
    records: u64,
}

fn cost(trace: &Trace) -> Cost {
    let c = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    Cost {
        built: c("graph.relationship populations built"),
        entries: c("graph.relationship population adjacency rows walked"),
        reused: c("graph.export relationship populations reused"),
        records: c("graph.export ids walked"),
    }
}

#[test]
fn a_relationship_types_export_reads_only_that_types_relationships() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Five of the type among two thousand of another.
    ok(&g, "UNWIND range(1, 2000) AS i CREATE (:A {i: i})-[:KNOWS {i: i}]->(:B {i: i})");
    ok(&g, "UNWIND range(1, 5) AS i CREATE (:A {i: -i})-[:PAID {amount: i}]->(:B {i: -i})");

    // The first export builds the population, from the type's adjacency
    // table, which it asks for and builds (ledger L-2287): the out side is
    // walked once, by the table's build, then the type's five records.
    let (rows, trace) = engram_observe::with_trace(|| run(&g, EXPORT));
    assert_eq!(ids(rows.expect("the export")), ids(ok(&g, MATCHED)), "every relationship of the type, once");
    let cold = cost(&trace);
    assert_eq!((cold.built, cold.reused), (1, 0), "the first export builds the type's population: {cold:?}");
    assert_eq!(cold.entries, 0, "the population walked the out side itself: {cold:?}");
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(counted("graph.adjacency tables built"), 1, "the type's table, built once");
    assert_eq!(counted("graph.relationship population read from its types' adjacency table"), 1);
    assert_eq!(cold.records, 5, "the export read records of another type: {cold:?}");

    // The next reads it from the shared cache: no walk, the five records.
    let (rows, trace) = engram_observe::with_trace(|| run(&g, EXPORT));
    assert_eq!(ids(rows.expect("the export")), ids(ok(&g, MATCHED)));
    assert_eq!(cost(&trace), Cost { built: 0, entries: 0, reused: 1, records: 5 }, "a warm export");

    // A write of another type leaves the type's population current.
    ok(&g, "MATCH (a:A {i: 1}), (b:B {i: 2}) CREATE (a)-[:KNOWS]->(b)");
    let (_, trace) = engram_observe::with_trace(|| run(&g, EXPORT));
    assert_eq!(cost(&trace), Cost { built: 0, entries: 0, reused: 1, records: 5 }, "after another type's write");

    // A write of the type builds it again, from the table and not from
    // the side: a relationship made and one deleted since are exported as
    // MATCH reads them.
    ok(&g, "MATCH (a:A {i: 1}), (b:B {i: 1}) CREATE (a)-[:PAID {amount: 99}]->(b)");
    ok(&g, "MATCH ()-[r:PAID {amount: 3}]->() DELETE r");
    let (rows, trace) = engram_observe::with_trace(|| run(&g, EXPORT));
    assert_eq!(ids(rows.expect("the export")), ids(ok(&g, MATCHED)), "after a write of the type");
    assert_eq!(ok(&g, MATCHED).len(), 5);
    let rebuilt = cost(&trace);
    assert_eq!((rebuilt.built, rebuilt.reused, rebuilt.records), (1, 0, 5), "after a write of the type: {rebuilt:?}");
    assert_eq!(rebuilt.entries, 0, "after a write of the type the out side was walked again: {rebuilt:?}");

    // Past the statement's share of the row budget no population is built:
    // a file export walks the partition a chunk at a time, as it did, and is
    // not refused for it.
    let files = Arc::new(Files::default());
    g.set_export_sink(Some(Arc::new(Sink(Arc::clone(&files)))));
    ok(&g, "MATCH ()-[r:PAID {amount: 99}]->() SET r.amount = 98");
    ok(&g, "MATCH (a:A {i: 2}), (b:B {i: 2}) CREATE (a)-[:PAID {amount: 6}]->(b)");
    g.set_row_budget(Some(3));
    let (written, trace) = engram_observe::with_trace(|| {
        run(&g, "CALL engram.export.file('PAID', 'paid.jsonl', {relationships: true}) YIELD rows RETURN rows")
    });
    g.set_row_budget(None);
    assert_eq!(written.expect("the file export past the budget"), vec![vec![Value::Int(6)]]);
    let walked = cost(&trace);
    assert_eq!((walked.built, walked.reused), (0, 0), "a population built past the row budget: {walked:?}");
    assert!(walked.records >= 2006, "past the budget the export walks every relationship: {walked:?}");
    assert_eq!(
        trace.counters().get("graph.export relationship populations not built: past the row budget").copied(),
        Some(1)
    );
    let mut file = files.0.lock().expect("files")["paid.jsonl"].clone();
    file.sort_unstable();
    assert_eq!(file, ids(ok(&g, MATCHED)), "the walk past the budget exports the type");

    // Inside a transaction with writes the export is what the transaction
    // sees: its own relationship in, the one it deleted out.
    let txn = g.open_txn();
    let (txn, (exported, matched)) = g.with_txn(txn, || {
        ok(&g, "MATCH (a:A {i: 3}), (b:B {i: 3}) CREATE (a)-[:PAID {amount: 7}]->(b)");
        ok(&g, "MATCH ()-[r:PAID {amount: 1}]->() DELETE r");
        (ids(ok(&g, EXPORT)), ids(ok(&g, MATCHED)))
    });
    g.rollback_owned(txn);
    assert_eq!(matched.len(), 6);
    assert_eq!(exported, matched, "the export inside a transaction is not what the transaction sees");
}
