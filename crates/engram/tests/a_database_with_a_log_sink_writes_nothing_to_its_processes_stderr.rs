#![allow(clippy::disallowed_methods)]
//! A database given a log sink writes its lines THERE and nothing to the
//! standard error of the process that embeds it — and no line of the
//! library's is printed any other way than through that sink.
//!
//! # What this guards
//!
//! Every diagnostic the engine writes was an `eprintln!`. For a server
//! binary, whose stderr is its log, that is right; for a library it is a
//! defect: the program that embeds the database owns its own stderr and
//! cannot route, filter or silence lines written there behind its back.
//!
//! Two things are checked, because either alone can be true while the
//! other is not:
//!
//! * BY RUNNING IT, in a child process whose stderr is captured: with a
//!   sink installed the database's lines reach the sink and stderr carries
//!   none of them; with no sink the same run DOES write them to stderr —
//!   the arm that proves the capture can see what it claims is absent.
//! * BY READING THE SOURCE: no print macro is left in the library's crates
//!   outside the sink itself and the operator's command-line tools, whose
//!   report is their standard output. A new `eprintln!` fails here.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram::{Database, LogLevel, LogSink, Options};

#[path = "support/scratch.rs"]
mod scratch;

const CHILD: &str = "ENGRAM_LIB_LOG_SINK_CHILD";
const TEST: &str = "with_a_sink_the_lines_reach_it_and_without_one_they_reach_stderr";

struct Keep(Mutex<Vec<(LogLevel, String)>>);

impl LogSink for Keep {
    fn log(&self, level: LogLevel, line: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, line.to_string()));
    }
}

/// What a program does with a database: open a directory, write, serve,
/// close, open it again. Enough to make the engine say what it says.
fn use_a_database(dir: &Path, sink: Option<Arc<Keep>>) {
    for _ in 0..2 {
        let mut options = Options::durable(dir).workers(2);
        // Where the build serves, its listener serves TLS, as production's
        // does: the test authority's [tls], authentication off.
        #[cfg(feature = "server")]
        {
            options = options.security(engram::Security::Toml(
                engram_test_tls::pki().unauthenticated_config(),
            ));
        }
        if let Some(sink) = sink.clone() {
            options = options.log_sink(sink);
        }
        let db = Database::open(options).expect("the database opens");
        let mut s = db.session().expect("a session");
        s.run("UNWIND range(1, 50) AS i CREATE (:N {i: i})", ())
            .expect("a write");
        s.run("MATCH (n:N) RETURN count(n)", ()).expect("a read");
        let _ = s.run("MATCH (n RETURN", ());
        // A listener says things too, where the build has one.
        #[cfg(feature = "server")]
        {
            let server = db
                .serve(
                    "127.0.0.1:0",
                    &engram::server::ServeOptions::new().allow_unauthenticated(),
                )
                .expect("it serves");
            assert!(server.accepting());
            assert!(server.url().starts_with("bolt+s://"), "{}", server.url());
        }
        db.admin().seal().expect("a seal");
        drop(s);
        db.close().expect("it closes");
    }
}

fn child(mode: &str) {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engram-lib-sink-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    // With what an open with security on generates beside the directory.
    scratch::clear(&dir);
    let sink = (mode == "sink").then(|| Arc::new(Keep(Mutex::new(Vec::new()))));
    use_a_database(&dir, sink.clone());
    scratch::clear(&dir);
    let lines = sink.map_or(0, |k| k.0.lock().unwrap_or_else(|e| e.into_inner()).len());
    // On stdout, where the parent reads it and the engine never writes; on
    // a line of its own, after the test harness's unfinished "test ... ".
    println!(
        "
SINK-LINES {lines}"
    );
}

fn run_child(mode: &str) -> (String, String) {
    let exe = std::env::current_exe().expect("the test binary's own path");
    let out = Command::new(exe)
        .args(["--exact", TEST, "--nocapture", "--test-threads", "1"])
        .env(CHILD, mode)
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "the child ({mode}) failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    (stdout, stderr)
}

fn engine_lines(stderr: &str) -> Vec<&str> {
    stderr.lines().filter(|l| l.contains("[engram")).collect()
}

#[test]
fn with_a_sink_the_lines_reach_it_and_without_one_they_reach_stderr() {
    if let Ok(mode) = std::env::var(CHILD) {
        child(&mode);
        return;
    }

    // WITHOUT a sink: the engine's lines are on stderr. This is the arm
    // that says the capture below could have seen them.
    let (_, stderr) = run_child("stderr");
    let on_stderr = engine_lines(&stderr).len();
    assert!(
        on_stderr >= 2,
        "with no sink the database's lines should be on stderr, and {on_stderr} were:\n{stderr}"
    );

    // WITH one: the sink has them, and stderr has none.
    let (stdout, stderr) = run_child("sink");
    let to_sink: usize = stdout
        .lines()
        .find_map(|l| l.strip_prefix("SINK-LINES "))
        .and_then(|n| n.trim().parse().ok())
        .expect("the child reports what its sink was handed");
    assert!(
        to_sink >= on_stderr,
        "the sink was handed {to_sink} line(s) where stderr had carried {on_stderr}"
    );
    assert_eq!(
        engine_lines(&stderr),
        Vec::<&str>::new(),
        "with a sink installed, the database still wrote to stderr"
    );
}

// ── The source ──────────────────────────────────────────────────────────

/// The print macros left in the library's crates, by file: how many, and
/// why they are not a library writing behind its program's back.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "engram-observe/src/log.rs",
        1,
        "the stderr sink itself: where a line goes when no sink is installed",
    ),
    (
        "engram-server/src/audit.rs",
        3,
        "`audit verify`'s report: the command-line tool's standard OUTPUT, which is its result",
    ),
    (
        "engram-server/src/keystore.rs",
        1,
        "`keystore init`'s report, likewise its standard output",
    ),
];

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

/// How many print macros `code` invokes: `print!`, `println!`, `eprint!`,
/// `eprintln!` — and `dbg!`, which writes to stderr too.
fn prints_on(code: &str) -> usize {
    let mut n = 0;
    for name in ["eprintln!", "eprint!", "println!", "print!", "dbg!"] {
        let mut from = 0;
        while let Some(at) = code[from..].find(name) {
            let start = from + at;
            // A whole identifier: `println!` inside `eprintln!` is the one
            // already counted, and `log_line!` is not `line!`.
            let whole = start == 0
                || !code[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if whole {
                n += 1;
            }
            from = start + name.len();
        }
    }
    n
}

/// The print macros in `text`'s non-test, non-comment lines, by line.
fn prints_in(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let code = lines[i].trim();
        if code.starts_with("#[cfg(test)]") || code.starts_with("#[cfg(all(test") {
            let mut j = i + 1;
            while j < lines.len()
                && (lines[j].trim().starts_with("#[") || lines[j].trim().is_empty())
            {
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
        if !code.starts_with("//") {
            for _ in 0..prints_on(code) {
                out.push((i + 1, code.to_string()));
            }
        }
        i += 1;
    }
    out
}

#[test]
fn no_print_macro_is_left_in_the_library_outside_the_sink_and_the_tools() {
    let root = crates_dir();
    let mut files = 0usize;
    let mut by_file: std::collections::BTreeMap<String, Vec<(usize, String)>> = Default::default();
    for name in CRATES {
        let src = root.join(name).join("src");
        assert!(
            src.is_dir(),
            "{name} has no src directory: the list of crates is stale"
        );
        let mut list = Vec::new();
        rust_files(&src, &mut list);
        for path in list {
            let rel = path
                .strip_prefix(&root)
                .expect("under crates/")
                .to_string_lossy()
                .replace('\\', "/");
            // A binary's stderr and stdout are its own.
            if rel == "engram-server/src/main.rs" || rel.contains("/src/bin/") {
                continue;
            }
            files += 1;
            let text = std::fs::read_to_string(&path).expect("a source file reads");
            let found = prints_in(&text);
            if !found.is_empty() {
                by_file.insert(rel, found);
            }
        }
    }
    assert!(files > 150, "the scan read only {files} files");

    let mut wrong = Vec::new();
    for (file, found) in &by_file {
        let allowed = ALLOWED
            .iter()
            .find(|(f, _, _)| f == file)
            .map_or(0, |(_, n, _)| *n);
        if found.len() != allowed {
            wrong.push(format!(
                "{file}: {} print macro(s), {allowed} allowed:\n{}",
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
            wrong.push(format!(
                "{file}: listed with {n} print macro(s), and has none: remove it from the list"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "a library writes to the log sink (`engram_observe::log_line!` and its siblings), never to \
         the standard streams of the process that embeds it:\n  {}",
        wrong.join("\n  ")
    );
}

#[test]
fn the_scan_counts_a_print_it_is_shown_and_not_one_in_a_comment_a_test_or_a_log_macro() {
    let planted = "fn f() {\n    eprintln!(\"one\");\n    // println!(\"in a comment\");\n    engram_observe::log_line!(\"through the sink\");\n    print!(\"two\"); println!(\"three\");\n}\n#[cfg(test)]\nmod tests {\n    fn t() { eprintln!(\"in a test\"); }\n}\nfn g() {\n    dbg!(1);\n}\n";
    let lines: Vec<usize> = prints_in(planted).iter().map(|(l, _)| *l).collect();
    assert_eq!(lines, vec![2, 5, 5, 12]);
}
