#![allow(clippy::disallowed_methods)]
//! The library reads the environment in ONE place — `Options::from_env`,
//! which a program calls or does not — and every other environment read in
//! the crates it is built from is on a list here, with why it does not
//! reach an embedded database.
//!
//! # What this guards
//!
//! The server binary takes a dozen settings from `ENGRAM_*` variables. For
//! a server that is a convenience; for a library it is a defect: a variable
//! left set in a shell, or set for some other program in the same process,
//! would silently change how an embedded database plans and runs, and the
//! program that embeds it would have no way to know. So the boot an
//! embedded database goes through is handed NO environment, and the two
//! switches the engine used to read on its own are decided by that boot.
//!
//! A rule nothing checks is a preference. This reads the source: an
//! environment read that is not on the list fails here, at the commit that
//! adds it, and has to be argued onto the list or routed through the boot.

use std::path::{Path, PathBuf};

/// Every environment read allowed in the crates the library is built from:
/// the file, a fragment of the line, and why an embedded database is not
/// switched by it.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "engram/src/options.rs",
        "let Ok(value) = std::env::var(&var) else {",
        "Options::from_env: the one read a program asks for, and it reports what it read",
    ),
    (
        "engram-server/src/lib.rs",
        "pub(crate) const PROCESS: Env = Env(Some(|k| std::env::var(k).ok()));",
        "the environment the server BINARY boots with; an embedded boot is handed Env::NONE",
    ),
    (
        "engram-server/src/lib.rs",
        "let workers = std::env::var(\"ENGRAM_SERVER_WORKERS\")",
        "ServerConfig::from_env, which only the binary calls; the library starts from ServerConfig::default()",
    ),
    (
        "engram-server/src/config.rs",
        "Reference::Env(n) => std::env::var(n)",
        "a secret the CONFIGURATION names as `env:NAME`: asked for by the program, by name",
    ),
    (
        "engram-keystore/src/lib.rs",
        "SecretRef::Env(name) => std::env::var(name)",
        "the same, for the keystore's unlock secret",
    ),
    (
        "engram-server/src/audit.rs",
        "let host = std::env::var(\"HOSTNAME\").unwrap_or_default();",
        "names the host in an audit record; changes nothing a statement does",
    ),
    (
        "engram-graph/src/lib.rs",
        "std::env::var(\"ENGRAM_PATH_ESTIMATE\").as_deref(),",
        "a graph's construction default, which the boot overwrites when it consults no environment",
    ),
    (
        "engram-graph/src/pipeline.rs",
        "0 => std::env::var_os(\"ENGRAM_TRACE_PLAN\").is_some(),",
        "consulted only until a boot calls set_trace_plan, which every boot does",
    ),
    (
        "engram-graph/src/algo/run.rs",
        "0 => std::env::var(\"ENGRAM_ALGO_TIMING\").as_deref() == Ok(\"1\"),",
        "consulted only until a boot calls set_phase_timing, which every boot does",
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
    "engram-runtime",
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

/// Whether a line of code reads the process's environment at RUN time.
/// (`env!` and `option_env!` are read by the compiler, and are not this.)
fn reads_environment(code: &str) -> bool {
    ["env::var(", "env::var_os(", "env::vars(", "env::vars_os("]
        .iter()
        .any(|needle| code.contains(needle))
}

/// Every run-time environment read in `text`'s non-test, non-comment lines.
///
/// An item under `#[cfg(test)]` — a module of unit tests, or one function —
/// is skipped whole, by its braces: a test may read what it likes. Braces
/// are counted on the line as written, which a brace inside a string could
/// fool; the canary below is what says the count is right on real shapes.
fn reads_in(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let code = lines[i].trim();
        if code.starts_with("#[cfg(test)]") || code.starts_with("#[cfg(all(test") {
            // Past the item's other attributes, to the item.
            let mut j = i + 1;
            while j < lines.len()
                && (lines[j].trim().starts_with("#[") || lines[j].trim().is_empty())
            {
                j += 1;
            }
            // Past the item: until its braces close, or the `;` of an item
            // that has none.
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
        if !code.starts_with("//") && reads_environment(code) {
            out.push((i + 1, code.to_string()));
        }
        i += 1;
    }
    out
}

#[test]
fn every_environment_read_in_the_library_is_one_that_was_argued_for() {
    let root = crates_dir();
    let mut files = 0usize;
    let mut found: Vec<(String, usize, String)> = Vec::new();
    for name in CRATES {
        let src = root.join(name).join("src");
        assert!(
            src.is_dir(),
            "{} has no src directory: the list of crates is stale",
            name
        );
        let mut list = Vec::new();
        rust_files(&src, &mut list);
        for path in list {
            let rel = path
                .strip_prefix(&root)
                .expect("under crates/")
                .to_string_lossy()
                .replace('\\', "/");
            // The binary is not the library: it parses flags, reads the
            // environment and exits the process, and is allowed to.
            if rel == "engram-server/src/main.rs" || rel.contains("/src/bin/") {
                continue;
            }
            files += 1;
            let text = std::fs::read_to_string(&path).expect("a source file reads");
            for (line, code) in reads_in(&text) {
                found.push((rel.clone(), line, code));
            }
        }
    }
    // The reach floor: a scan that found nothing because it read nothing
    // would pass forever.
    assert!(files > 150, "the scan read only {files} files");

    let unargued: Vec<String> = found
        .iter()
        .filter(|(file, _, code)| {
            !ALLOWED
                .iter()
                .any(|(f, fragment, _)| f == file && code.contains(fragment))
        })
        .map(|(file, line, code)| format!("{file}:{line}: {code}"))
        .collect();
    assert!(
        unargued.is_empty(),
        "these read the process's environment on a path an embedded database runs, and are not on \
         the list in this test. Route each through the boot's `Env`, or add it to the list with why \
         it cannot switch an embedded database:\n  {}",
        unargued.join("\n  ")
    );

    // And the list describes the code: an entry whose read is gone is
    // removed, so the list stays the whole of it.
    let stale: Vec<String> = ALLOWED
        .iter()
        .filter(|(f, fragment, _)| {
            !found
                .iter()
                .any(|(file, _, code)| file == f && code.contains(fragment))
        })
        .map(|(f, fragment, _)| format!("{f}: {fragment}"))
        .collect();
    assert!(
        stale.is_empty(),
        "listed, but no longer in the code:\n  {}",
        stale.join("\n  ")
    );
}

#[test]
fn the_scan_finds_a_read_it_is_shown_and_ignores_one_in_a_comment() {
    // The canary: the scanner on text whose answer is known.
    let planted = "fn f() {\n    let x = std::env::var(\"ENGRAM_NEW_SWITCH\");\n    // std::env::var(\"IN_A_COMMENT\")\n    let v = env!(\"CARGO_PKG_VERSION\");\n    let y = std::env::var_os(\"ANOTHER\");\n}\n#[cfg(test)]\nfn only_in_tests() {\n    let _ = std::env::var(\"IN_A_TEST_FN\");\n}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = std::env::var(\"IN_A_TEST\"); }\n}\nfn after() {\n    let z = std::env::var(\"AFTER_THE_TESTS\");\n}\n";
    let found = reads_in(planted);
    let lines: Vec<usize> = found.iter().map(|(l, _)| *l).collect();
    // The two before the test items and the one AFTER them: an item under
    // `#[cfg(test)]` is skipped, and what follows it is not.
    assert_eq!(
        lines,
        vec![2, 5, 16],
        "exactly the three run-time reads: {found:?}"
    );
}

#[test]
fn an_embedded_boot_is_handed_no_environment() {
    // The facade asks the host for a boot that consults no environment, and
    // the host's default is the same. Read from the source, because the
    // alternative — setting a variable in this process — would race every
    // other test in it.
    let root = crates_dir();
    let facade = std::fs::read_to_string(root.join("engram/src/database.rs")).expect("database.rs");
    assert!(
        facade.contains("read_environment: false"),
        "the facade no longer asks for an environment-free boot"
    );
    assert!(!facade.contains("read_environment: true"));
    let host = std::fs::read_to_string(root.join("engram-server/src/host.rs")).expect("host.rs");
    assert!(
        host.contains("read_environment: false,"),
        "HostOptions::default() no longer leaves the environment unread"
    );
    // Every variable the boot honours is read through the `Env` it was
    // given — which the scan above enforces by allowing no other read in
    // the server's library.
    let server = std::fs::read_to_string(root.join("engram-server/src/lib.rs")).expect("lib.rs");
    assert!(server.contains("pub(crate) const NONE: Env = Env(None);"));
    assert!(
        server.matches(".get(\"ENGRAM_").count() >= 7,
        "the boot reads its variables through the Env it is handed"
    );
}
