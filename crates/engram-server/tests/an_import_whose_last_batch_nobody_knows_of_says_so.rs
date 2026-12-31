//! AN IMPORT WHOSE LAST BATCH NOBODY KNOWS OF SAYS SO. Each batch of an offline import is
//! a commit that syncs by itself. Where that sync fails, the batch may be in the directory
//! all the same: the import says which, what is certainly there before it, and to look
//! before importing again, since a row imported twice is there twice.
//!
//! The failure is the disk's own: the import runs in this test's binary started again, in
//! a process whose files may grow only so far, where the log's growth is refused with
//! `File too large` as a full disk refuses it.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use arrow_array::{ArrayRef, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use engram_cypher::Value;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_server::dataset::import;
use engram_store::Store;

/// Names, to the process started again, the folder it imports in.
const RUNS_HERE: &str = "ENGRAM_TEST_IMPORT_THAT_CANNOT_GROW";

/// The most bytes a file of that process may hold: past what the log is made with,
/// 256 KiB of room, and short of what its first growth asks for.
const FILE_BYTES: u64 = 700 << 10;

/// Three batches of three rows. The second is long, and takes the log past three quarters
/// of its room, at which its sync writes more.
fn write_dataset(file: &Path) {
    let schema = Arc::new(Schema::new(vec![Field::new("text", DataType::Utf8, true)]));
    let mut w = arrow_ipc::writer::FileWriter::try_new(std::fs::File::create(file).expect("create"), &schema).expect("a writer");
    for long in [10, 75_000, 10] {
        let texts: ArrayRef = Arc::new(StringArray::from(vec!["x".repeat(long); 3]));
        w.write(&RecordBatch::try_new(Arc::clone(&schema), vec![texts]).expect("a batch")).expect("written");
    }
    w.finish().expect("finished");
}

/// How many crates the directory holds.
fn found(data: &Path) -> i64 {
    let store = Store::open_wal(&data.join("engram.wal")).expect("the log opens again");
    let graph = Graph::new(store, Realm(1), Namespace(1));
    let read = engram_cypher::parse_statement("MATCH (n:Crate) RETURN count(n)").expect("parses");
    let rows = run_query(&graph, &read, BTreeMap::new()).expect("read").rows;
    let Value::Int(n) = rows[0][0] else { panic!("a count: {rows:?}") };
    n
}

#[test]
fn it_names_the_batch_and_says_to_look() {
    if let Ok(at) = std::env::var(RUNS_HERE) {
        let at = PathBuf::from(at);
        let told = import(&at.join("data"), &at.join("crates.arrow"), "Crate", true).map(|r| r.rows).map_err(|e| e.to_string());
        println!("[told] {told:?}");
        return;
    }
    let at = std::env::temp_dir().join(format!("engram-import-cannot-grow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a folder");
    write_dataset(&at.join("crates.arrow"));
    let ran = Command::new("/bin/sh")
        // A write past the bound is an error, where the signal it raises is ignored.
        // `ulimit -f` counts blocks of 512 bytes.
        .args(["-c", &format!("trap '' XFSZ; ulimit -f {}; exec \"$0\" \"$@\"", FILE_BYTES / 512)])
        .arg(std::env::current_exe().expect("this test's binary"))
        .args(["--exact", "it_names_the_batch_and_says_to_look", "--nocapture"])
        .env(RUNS_HERE, &at)
        .output()
        .expect("the test's own binary starts");
    let said = String::from_utf8_lossy(&ran.stdout);
    let all = format!("{said}\n{}", String::from_utf8_lossy(&ran.stderr));
    let told = said.split("[told] ").nth(1).and_then(|t| t.lines().next()).unwrap_or_default();
    assert!(told.starts_with("Err") && told.contains("File too large"), "the premise: no batch's sync failed: {all}");
    assert_eq!(found(&at.join("data")), 6, "the premise: the directory holds the batch whose sync failed, and none after it");
    assert!(
        told.contains("The 3 row(s) of its batch 2 may be in the directory all the same"),
        "the import does not say that its last batch may be there: {told}"
    );
    assert!(told.contains("the 3 row(s) of the 1 batch(es) before it are there"), "nor what is certain: {told}");
    assert!(told.contains("Look before importing again"), "nor what to do: {told}");
    let _ = std::fs::remove_dir_all(&at);
}
