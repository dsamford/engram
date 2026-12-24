#![allow(clippy::disallowed_methods)]
//! A history purge asked of a store with a log is recorded beside the log
//! before the request returns, so a stop before the pass that serves it does
//! not lose it (remediation plan L10). A record that could not be written was
//! only counted: the purge stayed asked in memory, a stop before its pass
//! lost it, and the superseded versions it was to drop stayed in the files —
//! with nothing to tell the operator. It is said, at the request, naming the
//! record and why, as a warning; and asked again, the record is written once
//! it can be.

use std::sync::{Arc, Mutex};

use engram_observe::log::{Level, LogSink};
use engram_store::Store;

#[derive(Default)]
struct Lines(Mutex<Vec<(Level, String)>>);

impl LogSink for Lines {
    fn log(&self, level: Level, line: &str) {
        self.0.lock().expect("lines").push((level, line.to_string()));
    }
}

#[test]
fn a_purge_record_that_cannot_be_written_is_said() {
    let dir = std::env::temp_dir().join(format!("engram-purge-record-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let store = Store::open_wal(&wal).expect("open");
    // A directory where the record goes: the record cannot be created.
    let record = engram_store::history_purge_record(&wal);
    std::fs::create_dir_all(&record).expect("a directory in the record's place");
    let lines = Arc::new(Lines::default());
    let before = engram_observe::log::set_sink(Some(lines.clone()));
    store.request_history_purge();
    engram_observe::log::set_sink(before);
    let said: Vec<(Level, String)> = lines.0.lock().expect("lines").clone();
    assert!(
        said.iter().any(|(level, l)| *level == Level::Warn && l.contains("purge") && l.contains(&record.display().to_string())),
        "a purge record that could not be written was not said: {said:?}"
    );
    // Asked again once it can be written, it is.
    std::fs::remove_dir_all(&record).expect("the directory gone");
    store.request_history_purge();
    assert!(record.is_file(), "the record was written when it could be");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
