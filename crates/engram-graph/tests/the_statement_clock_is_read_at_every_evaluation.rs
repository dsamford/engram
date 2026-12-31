//! Every evaluation of a statement reads the statement's clock (ledger
//! L-2666): `Graph::statement_ms`, the one its transaction names where it
//! names one. The graph's own clock, `Graph::wall_ms`, is read in the
//! crate's sources only where the engine keeps time of its own — a pinned
//! snapshot's expiry, the notes of walks given up and of entities lost, the
//! pace of its log lines — once as a statement
//! starts, for its run, and to fall back on where no clock is named. An
//! evaluation scope added later with the graph's
//! own clock would read the server's time inside a replay that named
//! another, silently; this holds the sources to the list.

use std::path::{Path, PathBuf};

/// Every line of the crate's sources that reads the graph's own clock, by
/// file, as it reads.
const OWN_CLOCK: &[(&str, &str)] = &[
    // A pinned snapshot's expiry (`engram.snapshot.pin`).
    ("interp.rs", "let now_ms = graph.wall_ms().unwrap_or(0);"),
    // Snapshots past their time let go of before a view is taken.
    ("lib.rs", "drop(self.snapshots_live(self.wall_ms().unwrap_or(0)));"),
    // The notes of walks given up, and their age.
    ("lib.rs", "let Some(now) = self.wall_ms() else {"),
    ("lib.rs", "let Some(now) = self.wall_ms() else {"),
    // How long ago an entity whose record is gone was first met: the time that
    // passed on the server since tells a delete still being recorded from an
    // entity that is lost, and a clock a transaction names doesn't pass. No
    // value of a statement: it decides whether the statement is refused.
    ("lib.rs", "let now_ms = self.wall_ms();"),
    // A log line's pace, once a minute at most: how far out a gather's estimate
    // was. The statement is told nothing of it.
    ("batch.rs", "crate::gather_gate::note_held(label, held, peak, graph.wall_ms());"),
    // A log line's pace, one in ten seconds for a name of a graph: the
    // statement is told nothing of it.
    (
        "cdc.rs",
        "let told = UNREADABLE_TOLD.lock().unwrap_or_else(|e| e.into_inner()).tell(of, self.wall_ms().unwrap_or(0));",
    ),
    // Whether a pinned snapshot is still live, by the same clock its expiry was
    // set with (`engram.snapshot.pin`): the engine's own time, no value of a
    // statement.
    ("shares.rs", "until > 0 && until > self.wall_ms().unwrap_or(0)"),
    // The statement's clock where its transaction names none.
    ("lib.rs", "statement_clock().or_else(|| self.wall_ms())"),
    // The statement's clock read once, as it starts (ledger L-2669).
    ("interp.rs", "if let Some(now) = graph.wall_ms() {"),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_graphs_own_clock_is_read_only_where_the_engine_keeps_its_own_time() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(files.len() > 10, "the premise: the crate's sources are found under {}", root.display());
    let mut found: Vec<(String, String)> = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let name = file.strip_prefix(&root).expect("under the root").to_string_lossy().replace('\\', "/");
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("//") || !line.contains("wall_ms()") {
                continue;
            }
            found.push((name.clone(), line.to_string()));
        }
    }
    found.sort();
    let mut want: Vec<(String, String)> = OWN_CLOCK.iter().map(|(f, l)| (f.to_string(), l.to_string())).collect();
    want.sort();
    assert_eq!(
        found, want,
        "the graph's own clock is read where a statement's evaluation may run: an evaluation scope takes \
         `graph.statement_ms()`, and a place the engine keeps its own time is named in OWN_CLOCK"
    );
}
