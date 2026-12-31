#![allow(clippy::disallowed_methods)]
//! A Parquet file export (`engram.export.file` with `{format: 'parquet'}`)
//! through the server's export directory, in process: the graph's statement
//! and the server's sink, no server between them.
//!
//! - A column's type is fixed by every value it holds, so the file was
//!   written whole at its finish and its sink kept every node until then:
//!   the export held the label in memory and was held to the statement's
//!   row budget, past which it was refused. The engine now walks the label
//!   once to type the columns, and the sink writes the rows as they come, a
//!   row group of `DATASET_BATCH_ROWS` at a time: a label larger than the
//!   row budget is written, its file a row group per batch.
//! - Each node's labels are a column of the file, as they are a field of
//!   each JSON line, and an import skips them, as it skips the node's id.
//! - A relationship type's relationships are written as Parquet too: a row
//!   each of its id, element id, type and two ends, and its properties.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use arrow_array::Array;
use arrow_array::cast::AsArray;
use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::dataset::DATASET_BATCH_ROWS;
use engram_store::Store;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-parquet-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A graph whose file exports go into `d`'s export directory, in the clear.
fn graph(d: &Scratch) -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let sec = SecurityConfig { export_dir: Some(d.p("exports")), data_dir: Some(d.p("data")), ..SecurityConfig::default() };
    let sink = engram_server::export::sink_for(Some(&sec), None).expect("the directory").expect("a sink");
    g.set_export_sink(Some(sink));
    g
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// The file's columns, its row groups, and its batches as a reader takes
/// them.
fn read(path: &Path) -> (Vec<String>, usize, Vec<arrow_array::RecordBatch>) {
    let builder = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(std::fs::File::open(path).expect("open"))
        .unwrap_or_else(|e| panic!("{} is not a Parquet file: {e}", path.display()));
    let groups = builder.metadata().num_row_groups();
    let columns = builder.schema().fields().iter().map(|f| f.name().clone()).collect();
    let batches = builder.build().expect("a reader").map(|b| b.expect("a batch")).collect();
    (columns, groups, batches)
}

/// Column `name`'s values as unsigned integers, across `batches`.
fn u64s(batches: &[arrow_array::RecordBatch], name: &str) -> Vec<u64> {
    batches
        .iter()
        .flat_map(|b| {
            let c = b.column_by_name(name).unwrap_or_else(|| panic!("no column `{name}`"));
            c.as_primitive::<arrow_array::types::UInt64Type>().values().to_vec()
        })
        .collect()
}

/// Column `name`'s values as strings, across `batches`.
fn strs(batches: &[arrow_array::RecordBatch], name: &str) -> Vec<String> {
    batches
        .iter()
        .flat_map(|b| {
            let c = b.column_by_name(name).unwrap_or_else(|| panic!("no column `{name}`"));
            let c = c.as_string::<i32>();
            (0..c.len()).map(|i| c.value(i).to_string()).collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn a_parquet_file_export_of_a_large_label_holds_one_row_group_at_a_time() {
    let d = Scratch::new("large");
    let g = graph(&d);
    let n = 2 * DATASET_BATCH_ROWS + 5;
    ok(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:Big {{i: i, half: i / 2.0}})"));
    // A budget the label is far past: an export that held the label in
    // memory was refused at it.
    g.set_row_budget(Some(1_000));
    let rows = ok(&g, "CALL engram.export.file('Big', 'big.parquet', {format: 'parquet', cleartext: true}) YIELD rows RETURN rows");
    assert_eq!(rows, vec![vec![Value::Int(n as i64)]]);
    let (columns, groups, batches) = read(&d.p("exports/7/1/big.parquet"));
    assert_eq!(columns, ["id", "element_id", "labels", "half", "i"]);
    assert_eq!(groups, n.div_ceil(DATASET_BATCH_ROWS), "a row group a batch: {groups} of them for {n} rows");
    let ids = u64s(&batches, "id");
    assert_eq!(ids.len(), n);
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "in id order");
    // And JSON lines, which were never held: the same rows.
    let rows = ok(&g, "CALL engram.export.file('Big', 'big.jsonl', {cleartext: true}) YIELD rows RETURN rows");
    assert_eq!(rows, vec![vec![Value::Int(n as i64)]]);
}

/// Each node's labels are a column of a Parquet export, every label it
/// carries, as each JSON line has them; an import of the file skips them, as
/// it skips the node's id, and loads the properties. A property named
/// `labels` would be a second column of that name, and is refused by name.
#[test]
fn a_parquet_export_carries_each_nodes_labels_and_an_import_skips_them() {
    let d = Scratch::new("labels");
    let g = graph(&d);
    ok(&g, "CREATE (:P {name: 'ann'}), (:P:Q {name: 'bob'}), (:P:Q:R {name: 'cy'})");
    ok(&g, "CALL engram.export.file('P', 'p.parquet', {format: 'parquet', cleartext: true}) YIELD rows RETURN rows");
    let file = d.p("exports/7/1/p.parquet");
    let (columns, _, batches) = read(&file);
    assert_eq!(columns, ["id", "element_id", "labels", "name"]);
    let labels: Vec<Vec<String>> = batches
        .iter()
        .flat_map(|b| {
            let c = b.column_by_name("labels").expect("labels").as_list::<i32>().clone();
            (0..c.len())
                .map(|i| {
                    let v = c.value(i);
                    let v = v.as_string::<i32>();
                    let mut ls: Vec<String> = (0..v.len()).map(|j| v.value(j).to_string()).collect();
                    ls.sort();
                    ls
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let s = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(labels, vec![s(&["P"]), s(&["P", "Q"]), s(&["P", "Q", "R"])]);
    assert_eq!(strs(&batches, "name"), s(&["ann", "bob", "cy"]));
    let loaded = engram_server::dataset::import(&d.p("loaded"), &file, "Person", true).expect("it loads");
    assert_eq!((loaded.rows, loaded.columns), (3, s(&["name"])), "the labels column loaded as a property");
    // A property of that name would be a second column of it.
    ok(&g, "CREATE (:L {labels: 'mine'})");
    let e = run(&g, "CALL engram.export.file('L', 'l.parquet', {format: 'parquet', cleartext: true}) YIELD rows RETURN rows")
        .expect_err("a property named labels");
    assert!(e.to_string().contains("`labels`") && e.to_string().contains("JSON lines"), "{e}");
    assert!(!d.p("exports/7/1/l.parquet").exists(), "a refused export left its file");
}

/// A relationship type's relationships are written as Parquet, as a label's
/// nodes are: a row each, its id, its element id, its type, the ids of its
/// start and end nodes, and a column per property, each typed by every value
/// it holds. It was refused by name, as JSON lines only.
#[test]
fn a_relationship_types_export_is_written_as_parquet() {
    let d = Scratch::new("rels");
    let g = graph(&d);
    ok(
        &g,
        "CREATE (a:P {name: 'ann'})-[:PAID {amount: 10, memo: 'june'}]->(b:P {name: 'bob'}), \
         (b)-[:PAID {amount: 20}]->(a), (a)-[:KNOWS {since: 2020}]->(b)",
    );
    let rows = ok(
        &g,
        "CALL engram.export.file('PAID', 'paid.parquet', {format: 'parquet', cleartext: true, relationships: true}) \
         YIELD rows RETURN rows",
    );
    assert_eq!(rows, vec![vec![Value::Int(2)]]);
    let (columns, _, batches) = read(&d.p("exports/7/1/paid.parquet"));
    assert_eq!(columns, ["id", "element_id", "type", "start_id", "end_id", "amount", "memo"]);
    let matched = ok(&g, "MATCH (s)-[r:PAID]->(e) RETURN id(r), id(s), id(e), r.amount ORDER BY id(r)");
    let want = |col: usize| matched.iter().map(|r| match r[col] { Value::Int(x) => x as u64, _ => panic!("{r:?}") }).collect::<Vec<_>>();
    assert_eq!(u64s(&batches, "id"), want(0));
    assert_eq!(u64s(&batches, "start_id"), want(1));
    assert_eq!(u64s(&batches, "end_id"), want(2));
    assert_eq!(strs(&batches, "type"), ["PAID", "PAID"]);
    let ids = want(0);
    assert_eq!(strs(&batches, "element_id"), ids.iter().map(|i| format!("r:{i}")).collect::<Vec<_>>());
    let amounts: Vec<i64> = batches
        .iter()
        .flat_map(|b| b.column_by_name("amount").expect("amount").as_primitive::<arrow_array::types::Int64Type>().values().to_vec())
        .collect();
    assert_eq!(amounts, [10, 20]);
    // A property named after one of a relationship's own columns.
    ok(&g, "MATCH (a:P {name: 'ann'}), (b:P {name: 'bob'}) CREATE (a)-[:ODD {start_id: 1}]->(b)");
    let e = run(
        &g,
        "CALL engram.export.file('ODD', 'odd.parquet', {format: 'parquet', cleartext: true, relationships: true}) \
         YIELD rows RETURN rows",
    )
    .expect_err("a property named start_id");
    assert!(e.to_string().contains("`start_id`"), "{e}");
}
