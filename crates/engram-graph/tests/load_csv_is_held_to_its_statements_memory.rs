#![allow(clippy::disallowed_methods)]
//! The rows of a CSV file are charged to their statement before they are made:
//! a file whose rows pass its share is refused, and what it held is given back.
//!
//! The pool is the process's, so this file holds one test.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::csv_source::{CsvFile, CsvIdentity, CsvRefusal, CsvSource};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::load_csv::take_imports;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;
const LINE: &[u8] = b"1,Ada Lovelace,London\n";
/// 44 MB of text, whose rows are ten times that.
const LINES: usize = 2_000_000;

/// A file made as it is read: what a test holds of it is nothing.
struct Long(usize);

impl CsvFile for Long {
    fn identity(&self) -> CsvIdentity {
        CsvIdentity { volume: 1, index: 1, bytes: (LINES * LINE.len()) as u64, changed: 1 }
    }
    fn read(&mut self, into: &mut [u8]) -> Result<usize, CsvRefusal> {
        let n = (into.len() / LINE.len()).min(LINES - self.0);
        into[..n * LINE.len()].copy_from_slice(&LINE.repeat(n));
        self.0 += n;
        Ok(n * LINE.len())
    }
}

struct One;

impl CsvSource for One {
    fn open(&self, _: Realm, _: Namespace, _: &str) -> Result<Box<dyn CsvFile>, CsvRefusal> {
        Ok(Box::new(Long(0)))
    }
}

#[test]
fn a_file_past_the_share_is_refused_before_its_rows_are_made() {
    let share = 64 * MIB;
    MEMORY_MAX_MB.store(1000, Relaxed);
    STATEMENT_POOL.store(share, Relaxed);
    STATEMENT_SHARE_FLOOR.store(share, Relaxed);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_csv_source(Some(Arc::new(One)));
    // As a server runs it: `run_query` has no meter.
    let run = |q: &str| run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new());
    drop(take_imports());
    let r = run("LOAD CSV FROM 'long.csv' AS row RETURN count(row) AS n");
    let told = take_imports();
    assert!(r.is_err(), "two million rows were held under a share of 64 MiB: {:?}", r.map(|r| r.rows));
    assert_eq!(told.len(), 1);
    // A row of three texts is some 300 bytes: a fifth of the file at most.
    assert!(told[0].records < LINES as u64 / 5, "{} rows were made before it was refused", told[0].records);
    assert_eq!(told[0].ended, "stopped");
    assert!(last_statement_peak() <= share + 4 * MIB, "held {}", last_statement_peak());
    assert_eq!(statement_bytes(), 0);
    // A condition of the call's own keeps few, and few are held.
    let r = run("CALL engram.load.csv('long.csv') YIELD line WHERE line % 200000 = 0 RETURN count(line) AS n").expect("ten rows");
    assert_eq!(r.rows, vec![vec![Value::Int(10)]]);
    assert!(last_statement_peak() < 8 * MIB, "held {}", last_statement_peak());
}
