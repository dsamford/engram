//! Every harness the benchmark machine's build makes runs on the allocator the
//! server runs on, and the build refuses one that does not (ledger L-1637).
//!
//! The pod's binaries are musl-static, and musl's own allocator is a single
//! arena: concurrent allocation serialises on its one lock, and multi-GB
//! churn collapses it (`engram-server/Cargo.toml`). The server installs
//! mimalloc for that reason, and so did the harnesses that run the engine in
//! their own process. The Bolt clients did not: `lsqb`, `harness`,
//! `snbload`, `snbparams`, `cq` and `stress` ran on musl's malloc, so a
//! client running many threads (`harness --thread-cap`, `stress`'s clients)
//! timed its own allocator's lock into every latency it recorded. Across the
//! arms of one run that is the same on both sides; in an absolute figure, a
//! baseline the pod re-records, it is not the server's.
//!
//! So every binary `measurements/pod/build-v12-pod.sh` builds declares
//! mimalloc as its global allocator on musl, as `engram-server` does, and
//! the script checks each one it copies for the pod, not only those that run
//! the engine in process. The declaration is compiled out on every other
//! target, so this reads the sources and the script rather than a binary.
//! The measurement test binaries it builds are held to the same rule here,
//! so that one listed without the declaration is found before a build on the
//! pod refuses it (P-v12-local-profiles: the key ring's and the federated
//! check's measurements declared none).

use std::path::{Path, PathBuf};

/// The workspace root.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The names in the build's harness loop: `for b in <names>; do`.
fn harnesses_built(script: &str) -> Vec<String> {
    let line = script
        .lines()
        .find(|l| l.trim_start().starts_with("for b in ") && l.contains("; do"))
        .expect("build-v12-pod.sh builds its harnesses in a `for b in ...; do` loop");
    let list = line.trim_start().trim_start_matches("for b in ").split("; do").next().unwrap_or("");
    list.split_whitespace().map(str::to_string).collect()
}

/// The loop's body, from its `for b in` line to its `done`.
fn loop_body(script: &str) -> Vec<&str> {
    script
        .lines()
        .skip_while(|l| !(l.trim_start().starts_with("for b in ") && l.contains("; do")))
        .skip(1)
        .take_while(|l| l.trim() != "done")
        .collect()
}

/// Whether `src` installs mimalloc as its global allocator on musl, as
/// `engram-server`'s main does.
fn declares_the_servers_allocator(src: &str) -> bool {
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    lines.windows(3).any(|w| {
        w[0] == "#[cfg(target_env = \"musl\")]"
            && w[1] == "#[global_allocator]"
            && w[2].starts_with("static ")
            && w[2].ends_with(": mimalloc::MiMalloc = mimalloc::MiMalloc;")
    })
}

#[test]
fn every_harness_the_pod_builds_runs_on_the_servers_allocator() {
    let script_path = root().join("measurements/pod/build-v12-pod.sh");
    let script = std::fs::read_to_string(&script_path).expect("build-v12-pod.sh");
    let built = harnesses_built(&script);
    assert!(built.len() >= 10, "the build's harness loop names too few to be the one read: {built:?}");

    // The control: the server's own main declares it, as this reads it.
    let server = std::fs::read_to_string(root().join("crates/engram-server/src/main.rs")).expect("the server's main");
    assert!(declares_the_servers_allocator(&server), "the server's declaration is not read as one");

    let mut without = Vec::new();
    for b in &built {
        let path = root().join(format!("crates/engram-bench/src/bin/{b}.rs"));
        let src = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if !declares_the_servers_allocator(&src) {
            without.push(b.as_str());
        }
    }
    assert!(
        without.is_empty(),
        "harnesses the pod's build makes that run on musl's malloc, not the server's allocator (mimalloc): \
         {without:?}. Each declares `#[cfg(target_env = \"musl\")] #[global_allocator] static GLOBAL: \
         mimalloc::MiMalloc = mimalloc::MiMalloc;`, as engram-server's main does"
    );

    // And the build checks every one it copies, whatever it is: a guard
    // that checked only those that run the engine in process let the
    // clients through.
    let body = loop_body(&script);
    assert!(
        body.iter().any(|l| l.trim() == "server_heap \"/out/bin/$b\""),
        "build-v12-pod.sh's harness loop does not check every binary it copies with server_heap: {body:#?}"
    );
    assert!(
        !body.iter().any(|l| l.contains("case ") && l.contains("server_heap")),
        "build-v12-pod.sh checks only some of the harnesses it copies: {body:#?}"
    );
}

/// The `(crate, test target)` of each entry of one of the build's lists of
/// test binaries, `NAME="` to its closing `"`, an entry a line: a
/// `crate:test` pair, or a `crate:test:feature` triple.
fn tests_built(script: &str, list: &str) -> Vec<(String, String)> {
    let open = format!("{list}=\"");
    script
        .lines()
        .skip_while(|l| l.trim() != open)
        .skip(1)
        .take_while(|l| l.trim() != "\"")
        .filter_map(|l| {
            let mut parts = l.trim().split(':');
            Some((parts.next()?.to_string(), parts.next()?.to_string()))
        })
        .collect()
}

#[test]
fn every_measurement_test_the_pod_builds_runs_on_the_servers_allocator() {
    let script_path = root().join("measurements/pod/build-v12-pod.sh");
    let script = std::fs::read_to_string(&script_path).expect("build-v12-pod.sh");
    let mut built = tests_built(&script, "TESTS");
    assert!(built.len() >= 20, "the build's TESTS list names too few to be the one read: {built:?}");
    built.extend(tests_built(&script, "FEATURE_TESTS"));

    let mut without = Vec::new();
    for (krate, test) in &built {
        let path = root().join(format!("crates/{krate}/tests/{test}.rs"));
        let src = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if !declares_the_servers_allocator(&src) {
            without.push(format!("{krate}:{test}"));
        }
    }
    assert!(
        without.is_empty(),
        "measurement tests the pod's build makes that run on musl's malloc, not the server's allocator (mimalloc): \
         {without:?}. Each declares `#[cfg(target_env = \"musl\")] #[global_allocator] static GLOBAL: \
         mimalloc::MiMalloc = mimalloc::MiMalloc;`, and its crate takes mimalloc as a musl-only dev-dependency"
    );

    // And the build checks each one it copies.
    for copied in ["server_heap \"/out/t/$test\"", "server_heap \"/out/t/$test-$feature\""] {
        assert!(
            script.lines().any(|l| l.trim() == copied),
            "build-v12-pod.sh does not check the test binaries it copies with `{copied}`"
        );
    }
}

/// The other way round: every measurement test that declares the server's
/// allocator is one the pod's build makes (ledger L-1751). The declaration
/// is compiled for musl alone, and the pod's build is the one musl build of
/// the tests, so a test that carries it is a measurement meant for the bench
/// pod. One missing from the build's `TESTS` list has no binary there: its
/// run would be built by hand, and nothing would check that what was built
/// runs on mimalloc. `a_read_only_transaction_at_its_snapshot_cost`
/// (engram-graph, L-1088's evidence) was missing so.
#[test]
fn every_measurement_test_on_the_servers_allocator_is_one_the_pod_builds() {
    let script_path = root().join("measurements/pod/build-v12-pod.sh");
    let script = std::fs::read_to_string(&script_path).expect("build-v12-pod.sh");
    let built: std::collections::BTreeSet<(String, String)> = tests_built(&script, "TESTS").into_iter().collect();

    let mut declaring = Vec::new();
    let crates = std::fs::read_dir(root().join("crates")).expect("the workspace's crates");
    for krate in crates {
        let krate = krate.expect("a crate's directory");
        let Ok(tests) = std::fs::read_dir(krate.path().join("tests")) else { continue };
        for test in tests {
            let path = test.expect("a test's file").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            if declares_the_servers_allocator(&src) {
                let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
                declaring.push((krate.file_name().to_string_lossy().into_owned(), name));
            }
        }
    }
    // The control: the tests the build lists are among those read as
    // declaring it, so the walk reads the sources the list names.
    assert!(
        built.iter().all(|t| declaring.contains(t)),
        "a test the build lists was not read as declaring the server's allocator: {built:?} against {declaring:?}"
    );
    let missing: Vec<String> =
        declaring.iter().filter(|t| !built.contains(*t)).map(|(k, t)| format!("{k}:{t}")).collect();
    assert!(
        missing.is_empty(),
        "measurement tests that declare the server's allocator for the benchmark machine, which \
         measurements/pod/build-v12-pod.sh does not build: {missing:?}. Each goes in its TESTS list, a \
         `crate:test` line, so that the pod has its binary and server_heap checks it"
    );
}
