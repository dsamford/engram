//! Every C example under `examples/c/` compiles against the header, with
//! warnings as errors, links against the built library, runs, and exits 0.
//!
//! # What this guards
//!
//! An example is documentation that claims to work. Nothing checks that
//! claim unless something builds it: an example is not a target cargo
//! knows, and a function it calls can be renamed under it without a single
//! test noticing. The first thing a new user compiles would then be the
//! thing that does not compile.
//!
//! So each example is compiled and run here, and each is written to check
//! its own result and exit non-zero when it is wrong — an example that
//! printed the wrong answer and exited 0 would pass a test that only ran
//! it. A file under `examples/c/` that this test does not know is a
//! failure too: an example nobody builds is the rot this guards against.
//!
//! `server.c` serves over TLS, as production does: it is given a
//! configuration file holding the test authority's `[tls]`
//! (`crates/engram-test-tls`) with authentication off, and is run until a
//! driver has connected, through the harness, to the address it prints and
//! read what it wrote.

mod common;

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use common::native;
use engram_cypher::Value;

/// The examples, and something each must print.
const EXAMPLES: &[(&str, &str)] = &[
    ("hello", "Ada was born in 1815"),
    ("transactions", "a failed transaction published 0 of its nodes"),
    ("bulk_fetch", "200000 rows in"),
    ("server", "serving on bolt+s://127.0.0.1:"),
    ("embedder", "The flour goes in before the oven is hot"),
];

#[test]
fn the_c_examples_compile_and_run() {
    let dir = native::crate_dir().join("examples").join("c");

    // Every example there is, is one this test builds.
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .expect("examples/c")
        .flatten()
        .filter_map(|f| f.file_name().to_str().and_then(|n| n.strip_suffix(".c")).map(str::to_string))
        .collect();
    on_disk.sort();
    let mut known: Vec<String> = EXAMPLES.iter().map(|(name, _)| (*name).to_string()).collect();
    known.sort();
    assert_eq!(on_disk, known, "the examples on disk and the examples this test builds");

    if native::skipped("ENGRAM_CAPI_SKIP_C", "the C examples") {
        return;
    }
    for (name, says) in EXAMPLES {
        let executable = native::compile(&dir.join(format!("{name}.c")), name);
        if *name == "server" {
            serve_to_a_driver(&executable, says);
        } else {
            let ran = native::run(&executable, &[]);
            let said = native::said(&ran);
            assert!(ran.status.success(), "examples/c/{name}.c ran and failed:\n{said}");
            assert!(
                String::from_utf8_lossy(&ran.stdout).contains(says),
                "examples/c/{name}.c did not print `{says}`:\n{said}"
            );
        }
        let _ = std::fs::remove_dir_all(executable.parent().expect("the build directory"));
    }
}

/// Run `server.c` with the test authority's `[tls]` and `--wait`; connect a
/// driver over TLS to the address it prints, and read its greeting; then
/// stop it, and hold it to exiting 0.
fn serve_to_a_driver(executable: &Path, says: &str) {
    let build = executable.parent().expect("the build directory");
    let config = common::tls_config_file(build);
    // Its standard error goes to a file, not a pipe: the library's log lines
    // are written there, and a pipe nobody reads while this waits on the
    // address would fill and stop the program.
    let stderr_file = build.join("stderr.txt");
    let stderr = File::create(&stderr_file).expect("a file for its standard error");
    let mut child = native::with_library_path(Command::new(executable))
        .arg(&config)
        .arg("--wait")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .unwrap_or_else(|e| panic!("{} could not be run: {e}", executable.display()));
    let mut stdout = BufReader::new(child.stdout.take().expect("its standard output"));
    let stderr_of = || std::fs::read_to_string(&stderr_file).unwrap_or_default();

    // Its first line says where it serves. A program that fails before it
    // says so ends its output, and its standard error says why.
    let mut serving = String::new();
    stdout.read_line(&mut serving).expect("its first line");
    if !serving.contains(says) {
        drop(child.stdin.take());
        let _ = child.wait();
        panic!(
            "examples/c/server.c did not print `{says}`: it printed {serving:?}\n--- stderr ---\n{}",
            stderr_of()
        );
    }
    let address = serving
        .split("bolt+s://")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .expect("an address after bolt+s://")
        .to_string();

    // A driver reaches it over TLS, verifying the certificate it presents,
    // and reads what the program wrote before it served.
    let mut driver = engram_test_tls::connect(address.as_str()).expect("a driver connects to the address it printed");
    let rows = driver.query("MATCH (g:Greeting) RETURN g.text").expect("the driver reads");
    let read: Vec<&Value> = rows
        .iter()
        .map(|row| match row {
            Value::List(fields) => fields.first().expect("a field"),
            field => field,
        })
        .collect();
    assert_eq!(read, [&Value::Str("hello, driver".into())], "the driver reads the program's own write");
    drop(driver);

    // Enter stops it.
    child.stdin.take().expect("its standard input").write_all(b"\n").expect("a line to stop on");
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).expect("the rest of its output");
    let status = child.wait().expect("it ends");
    assert!(
        status.success(),
        "examples/c/server.c ran and failed:\nexit {:?}\n--- stdout ---\n{serving}{rest}\n--- stderr ---\n{}",
        status.code(),
        stderr_of()
    );
}
