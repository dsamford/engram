//! Every thread a database starts is started through its
//! [`Control`](engram_server::control::Control) — the one site that keeps
//! the handle a close joins — or is on the list here, with why a close does
//! not need it.
//!
//! # What this guards
//!
//! The server was written to run until its process ended, and its threads
//! were detached. A database that can be closed has to know every thread it
//! started, and "every" is the word that rots: the next background job is
//! written with `std::thread::spawn`, works, and is a thread a close leaves
//! behind — holding the store, or the directory, in a process that goes on
//! to open it again.
//!
//! This reads the source. A spawn outside the control that is not on the
//! list fails here, at the commit that adds it.

use std::path::{Path, PathBuf};

/// Spawn sites outside the control: the file, how many, and why a close
/// does not join them through it.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "engram-server/src/control.rs",
        1,
        "the control itself: the one site, which keeps every handle",
    ),
    (
        "engram-server/src/lib.rs",
        3,
        "a morsel worker, spawned INSIDE a statement's scope and joined by it; the memory governor \
         and the signal handler, which only the server binary starts and which belong to its process",
    ),
    (
        "engram-server/src/audit.rs",
        2,
        "the audit trail's own thread, which `AuditHandle::stop` joins at a close; and a syslog \
         exporter's, which ends once its trail's channel closes and it has delivered what it held, or \
         thirty seconds after, its collector down (not joined: stated in known limits)",
    ),
    (
        "engram-graph/src/column_check_steps_tests.rs",
        1,
        "a unit test's thread of a stack its size, compiled for tests alone and joined where it is started",
    ),
    (
        "engram-graph/src/suffix_demands_tests.rs",
        1,
        "a unit test's thread of a stack its size, compiled for tests alone and joined by the test",
    ),
    (
        "engram-graph/src/interp/match_paths_walk_tests.rs",
        2,
        "a unit test's threads, compiled for tests alone and each joined by the test that starts it: one that \
         sets a statement's cancel flag, and one of a small stack",
    ),
    (
        "engram-bao/src/client.rs",
        1,
        "the OpenBao token renewal, which runs for the life of the process (stated in known limits)",
    ),
    (
        "engram/src/database.rs",
        1,
        "the close itself, where the last handle went inside the database's own embedding function: the close waits \
         for that function to return, so it can neither run on its thread nor be joined by the control it closes",
    ),
    (
        "engram-graph/src/commit_ends_tests.rs",
        2,
        "a unit test's reader, and the commits it is held beside, compiled for tests alone and joined by the test",
    ),
    (
        "engram-graph/src/column_lock_tests.rs",
        4,
        "a unit test's commits, held as they publish, and its readers beside them, compiled for tests alone: \
         three are joined by the test that starts them, and one says that it has ended",
    ),
    (
        "engram-graph/src/recount_tests.rs",
        1,
        "a unit test's other thread, compiled for tests alone and joined where it is started",
    ),
    (
        "engram-graph/src/warm_ranges_tests.rs",
        1,
        "a unit test's writer, compiled for tests alone and joined where it is started",
    ),
    (
        "engram-server/src/embed/parts_tests.rs",
        1,
        "a unit test's small embedding service, compiled for tests alone, which ends with the test's process",
    ),
    (
        "engram-capi/src/safe/log.rs",
        1,
        "the C ABI's log pump, which is the PROCESS's and no database's: it calls the host's log \
         callback, and removing the callback joins it",
    ),
];

/// The crates a database opened through the library runs code from.
const CRATES: &[&str] = &[
    "engram",
    "engram-audit",
    "engram-authz",
    "engram-bao",
    "engram-blob",
    "engram-bolt",
    "engram-capi",
    "engram-crypto",
    "engram-cypher",
    "engram-exec",
    "engram-graph",
    "engram-key",
    "engram-keystore",
    "engram-log",
    "engram-objstore",
    "engram-observe",
    "engram-oidc",
    "engram-proc",
    "engram-server",
    "engram-store",
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate sits in crates/")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The lines of `text`'s non-test, non-comment code that start a thread
/// which outlives the call: `thread::spawn(` or a `thread::Builder`. A
/// scoped spawn (`s.spawn(` inside `thread::scope`) is joined by its scope
/// and is not one — but a `Builder` is counted whatever it then calls,
/// because telling the two apart needs more than a line.
fn spawns_in(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let code = lines[i].trim();
        if code.starts_with("#[cfg(test)]") || code.starts_with("#[cfg(all(test") {
            // The item under it, whole: a test may start what it likes.
            let mut j = i + 1;
            while j < lines.len() && (lines[j].trim().starts_with("#[") || lines[j].trim().is_empty()) {
                j += 1;
            }
            let mut depth = 0i64;
            let mut opened = false;
            while j < lines.len() {
                let item = lines[j];
                depth += item.matches('{').count() as i64 - item.matches('}').count() as i64;
                opened |= item.contains('{');
                j += 1;
                if (opened && depth <= 0) || (!opened && item.trim_end().ends_with(';')) {
                    break;
                }
            }
            i = j;
            continue;
        }
        if !code.starts_with("//") && (code.contains("thread::spawn(") || code.contains("thread::Builder::new()")) {
            out.push((i + 1, code.to_string()));
        }
        i += 1;
    }
    out
}

#[test]
fn no_thread_is_started_outside_the_control_that_is_not_named_here() {
    let root = crates_dir();
    let mut files = 0usize;
    let mut by_file: std::collections::BTreeMap<String, Vec<(usize, String)>> = Default::default();
    for name in CRATES {
        let src = root.join(name).join("src");
        assert!(src.is_dir(), "{name} has no src directory: the list of crates is stale");
        let mut list = Vec::new();
        rust_files(&src, &mut list);
        for path in list {
            let rel = path
                .strip_prefix(&root)
                .expect("under crates/")
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "engram-server/src/main.rs" || rel.contains("/src/bin/") {
                continue;
            }
            files += 1;
            let text = std::fs::read_to_string(&path).expect("a source file reads");
            let found = spawns_in(&text);
            if !found.is_empty() {
                by_file.insert(rel, found);
            }
        }
    }
    assert!(files > 150, "the scan read only {files} files");

    let mut wrong = Vec::new();
    for (file, found) in &by_file {
        let allowed = ALLOWED.iter().find(|(f, _, _)| f == file).map_or(0, |(_, n, _)| *n);
        if found.len() != allowed {
            wrong.push(format!(
                "{file}: {} spawn site(s), {allowed} named:\n{}",
                found.len(),
                found
                    .iter()
                    .map(|(l, c)| format!("      {l}: {c}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        }
    }
    for (file, n, _) in ALLOWED {
        if !by_file.contains_key(*file) {
            wrong.push(format!("{file}: named with {n} spawn site(s), and has none: remove it from the list"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a thread a database starts goes through `Control::spawn` (or `must_spawn`), which keeps the \
         handle a close joins. These do not, and are not named in this test with why a close can do \
         without them:\n  {}",
        wrong.join("\n  ")
    );
}

#[test]
fn the_scan_finds_a_spawn_it_is_shown_and_not_one_in_a_test_or_a_scope() {
    let planted = "fn f() {\n    std::thread::spawn(move || work());\n    // std::thread::spawn(in_a_comment);\n    std::thread::scope(|s| {\n        s.spawn(|| joined_by_the_scope());\n    });\n    let b = std::thread::Builder::new().name(n);\n}\n#[cfg(test)]\nmod tests {\n    fn t() { std::thread::spawn(|| {}); }\n}\nfn g() {\n    thread::spawn(after_the_tests);\n}\n";
    let lines: Vec<usize> = spawns_in(planted).iter().map(|(l, _)| *l).collect();
    assert_eq!(lines, vec![2, 7, 14]);
}
