//! No engine crate hands a sort a comparator built on `partial_cmp`
//! (ledger L-2263).
//!
//! `a.partial_cmp(b).unwrap_or(Equal)` takes a NaN as equal to everything,
//! which is no order: a sort by it answers in no order, and the standard
//! sort panics on it. ORDER BY did exactly that over a column holding one
//! NaN. A float is ordered by `f64::total_cmp`, and a number of a statement
//! by `Value::number_order`.
//!
//! This reads the sources of the graph, store, server, cypher and bolt
//! crates and finds no call of `partial_cmp` in them. A `PartialOrd`
//! implementation that answers `Some(self.cmp(other))` defines the method
//! and calls nothing, and is not a finding.

use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_engine_crate_sorts_by_partial_cmp() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the crates directory");
    let mut read = 0;
    let mut findings = Vec::new();
    for name in ["engram-graph", "engram-store", "engram-server", "engram-cypher", "engram-bolt"] {
        let mut files = Vec::new();
        sources(&crates.join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "the premise: {name} has sources");
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            read += 1;
            for (i, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                // A call: `x.partial_cmp(y)` or `T::partial_cmp`. The
                // method's own definition (`fn partial_cmp(`) is neither.
                if code.contains(".partial_cmp(") || code.contains("::partial_cmp") {
                    findings.push(format!("{}:{}: {}", file.display(), i + 1, line.trim()));
                }
            }
        }
    }
    assert!(read >= 100, "the premise: the sources were read: {read} files");
    assert!(
        findings.is_empty(),
        "a comparator built on partial_cmp is no order when a value is NaN; use f64::total_cmp, or Value::number_order for a statement's numbers:\n{}",
        findings.join("\n")
    );
}
