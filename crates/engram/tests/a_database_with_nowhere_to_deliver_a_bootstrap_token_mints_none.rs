//! A database that authenticates, with no security administrator and nowhere
//! to deliver a bootstrap token, mints none, and says so.
//!
//! # What this guards
//!
//! A bootstrap token is delivered in a file: beside the configuration file,
//! beside the data directory, or where `[auth] bootstrap_token_file` names
//! (remediation plan L3). A token nobody was given is never armed. The
//! server binary no longer reaches this case: with no configuration file it
//! mints no token at all (ledger L-944), and with one it has a place beside
//! it. A library still does: one opened in memory with the secure defaults
//! has no configuration file, no data directory and no named file, and its
//! open must say that no token was minted and why, rather than arm one no
//! program could read.

use std::sync::{Arc, Mutex};

use engram::{Database, LogLevel, LogSink, Options, Security};

/// Every line the process logs, kept. The sink is the process's, and this
/// binary holds this one test, so every line it keeps is this open's.
struct Lines(Mutex<Vec<(LogLevel, String)>>);

impl LogSink for Lines {
    fn log(&self, level: LogLevel, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push((level, line.to_string()));
    }
}

#[test]
fn a_database_in_memory_with_the_secure_defaults_mints_no_bootstrap_token_and_says_why() {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let db = Database::open(
        Options::in_memory()
            .workers(2)
            .security(Security::Defaults)
            .log_sink(Arc::clone(&lines) as Arc<dyn LogSink>),
    )
    .expect("a database in memory with the secure defaults opens");
    db.close().expect("it closes");
    let said: Vec<String> = lines
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, l)| l.clone())
        .collect();
    assert!(
        said.iter().any(|l| l.contains("no security administrator exists, and no bootstrap token was minted")
            && l.contains("delivered in a file beside the configuration file or the data directory")
            && l.contains("this server has none of them")),
        "the open did not say that a token has nowhere to be delivered, and that none was minted: {said:#?}"
    );
    assert!(
        !said.iter().any(|l| l.contains("bootstrap token was minted and")
            || l.contains(engram_authz::BOOTSTRAP_TOKEN_PREFIX)),
        "a bootstrap token was minted, or reached the log, with nowhere to deliver it: {said:#?}"
    );
    // Nor is one left where a relative path would have put it: the process's
    // working directory.
    let prefix = engram_authz::BOOTSTRAP_TOKEN_PREFIX.as_bytes();
    let here = std::env::current_dir().expect("the working directory");
    let holding: Vec<std::path::PathBuf> = std::fs::read_dir(&here)
        .expect("read the working directory")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && std::fs::read(p).is_ok_and(|b| b.windows(prefix.len()).any(|w| w == prefix)))
        .collect();
    assert!(holding.is_empty(), "a bootstrap token was left on disk: {holding:?}");
}
