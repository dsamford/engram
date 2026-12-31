//! The durable gates.
//!
//! ```text
//! cargo xtask d3           every subsystem registers all four things, every
//!                          `sometimes!` event is declared by one or owed in
//!                          `xtask/sometimes-owed.txt`, and every counter is
//!                          declared by one or owed in `xtask/counters-owed.txt`
//! cargo xtask c-deps      the one-`cc`-invocation purity rule
//! cargo xtask msrv         every member inherits the declared MSRV
//! cargo xtask determinism  the same seed twice, byte-identical traces
//! cargo xtask hygiene      the seals hold in both directions, the seeded key
//!                          generator is fenced, every file writer is classified,
//!                          and every test reaches a server over TLS
//! cargo xtask docs         the book has no orphans, no dead links, its CLI
//!                          reference agrees with the CLI, a release's
//!                          signature and attestation are verified against
//!                          one exact signing identity, and every capability
//!                          it names has a row in `xtask/surfaces.txt` with
//!                          its surface and its test
//! cargo xtask pinned-actions  every action a workflow runs is pinned to a
//!                          40-hex commit hash, its version in a comment;
//!                          every `cargo install` to one version, `--locked`;
//!                          no checkout keeps the job's token; a job that
//!                          signs attests every asset it signs; and every
//!                          workflow is YAML the runner loads
//! cargo xtask fuzz-matrix  every fuzz target is a `[[bin]]`, built on every
//!                          push and in the scheduled search's matrix
//! cargo xtask unsafe-fence `unsafe` is written only in the C ABI's directory and
//!                          the platform files it names, no type's
//!                          layout is an interface, and every exported
//!                          function is one guarded call
//! cargo xtask capi-abi     the C header, the ABI snapshot and the error
//!                          codes are what the source renders, and the ABI's
//!                          version moves when they do (`--bless` rewrites
//!                          them, if the version allows the change)
//! cargo xtask canary-registry  every executed canary in `xtask/canaries`
//!                          is well formed and names one site in its file
//! cargo xtask all          all of the above
//!
//! cargo xtask canaries [--check] [--keep] [--uncovered-ok] [--budget SECS]
//!                      [--scratch DIR] [--gate GATE]... [--file NAME]...
//!                      [--shard K/N] [NAME ...]
//!                          every canary's change, made in a copy of the
//!                          tree, makes its test fail (not in `all`: it
//!                          rebuilds per canary, and runs in the scheduled
//!                          CI lane)
//! ```
//!
//! # Why these are xtasks rather than lints or CI script lines
//!
//! R14: clippy config "can be bypassed", so enforcement needs "a disallowed-types
//! list **and** a durable xtask gate". A CI script line is worse still — it
//! lives in a file the repo does not compile, so it rots without anything
//! noticing, and a step that silently stopped running looks exactly like a step
//! that passes.
//!
//! # Every gate here reports what it SCANNED
//!
//! A gate that walked zero files prints "no findings" in the same words as one
//! that walked all of them. Each gate below therefore fails when its own reach
//! is implausible, rather than reporting a clean result it did not earn. That
//! failure mode is not hypothetical here: this repo has shipped an audit that
//! skipped the very site it appeared to clear, and a guard whose regex could
//! not match anything.

#![forbid(unsafe_code)]

mod canaries;
mod capi_abi;
mod databases_turn;
mod databases_whole;
mod docs;
mod foreign_names;
mod fuzz_matrix;
mod hygiene;
mod pinned_actions;
mod plaintext_tests;
mod public_tree;
mod scrub;
mod serial_tests;
mod tall_trees;
mod unsafe_fence;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let root = repo_root();

    let results: Vec<GateResult> = match task.as_str() {
        "d3" => vec![gate_d3(&root)],
        "c-deps" => vec![gate_c_deps(&root)],
        "msrv" => vec![gate_msrv(&root)],
        "determinism" => vec![gate_determinism(&root)],
        "hygiene" => vec![gate_hygiene(&root)],
        // The book's own gate: orphan pages, dead intra-book links, the CLI
        // reference agreeing with the CLI in BOTH directions, and every
        // capability the book names held to its surface and its test (G7).
        "docs" => vec![gate_docs(&root)],
        // Every `uses:` names one commit, not a tag its owner can move. See
        // `pinned_actions.rs` for why the release job makes this load-bearing.
        "pinned-actions" => vec![pinned_actions::gate(&root)],
        // A fuzz target's source, its `[[bin]]` and its matrix line agree,
        // and every target is built on every push. See `fuzz_matrix.rs`.
        "fuzz-matrix" => vec![fuzz_matrix::gate(&root)],
        // `unsafe` is fenced into the C ABI's `ffi` directory and six
        // platform files, the keystore's Windows file and five of the
        // server's, and held there from outside: see `unsafe_fence.rs` for
        // why a lint cannot.
        "unsafe-fence" => vec![unsafe_fence::gate(&root)],
        // The C header is a rendering of the Rust source, and a change to
        // the ABI needs the version that says so. `--bless` rewrites the
        // checked-in files; without it any difference fails.
        "capi-abi" => {
            // Every argument is read by the gate, which refuses one it does
            // not know: a mistyped `--bless` must not run as a comparison.
            let mode = capi_abi::Mode::from_args(std::env::args().skip(2));
            vec![capi_abi::gate(&root, &mode)]
        }
        // The tests that load every CPU, ignored in the parallel run, each
        // run alone after it. Not in `all`: it runs tests, which the build
        // and test job does. See `serial_tests.rs`.
        "serial-tests" => vec![serial_tests::gate(&root)],
        // The registry's static half: well-formed entries, one site each.
        "canary-registry" => vec![canaries::registry_gate(&root)],
        // Every gate's canary, executed: the change is made in a copy of the
        // tree and the test it names must fail. See `canaries.rs`.
        "canaries" => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            match canaries::Options::parse(&args) {
                Ok(opts) => vec![canaries::gate(&root, &opts)],
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            }
        }
        // The scrub gate takes an optional PATH: the public tree is assembled
        // into a fresh directory by copy-allowlist, and the thing that must be
        // clean is that staged tree, not the working one.
        "scrub" => {
            let target = std::env::args().nth(2).map(PathBuf::from).unwrap_or(root);
            vec![gate_scrub(&target)]
        }
        // Assemble the publishable tree by copy-allowlist into a FRESH
        // directory, then scrub the result. See `public_tree.rs` for why the
        // allow-list is the control and the scrub is the proof.
        "public-tree" => {
            let Some(dest) = std::env::args().nth(2).map(PathBuf::from) else {
                eprintln!("usage: cargo xtask public-tree <dest dir>");
                return ExitCode::from(2);
            };
            let r = public_tree::run(&root, &dest);
            vec![GateResult {
                name: "public-tree",
                passed: r.passed,
                scanned: r.scanned,
                findings: r.findings,
            }]
        }
        // `all` deliberately does NOT include scrub. Until the tree is scrubbed
        // it fails by design, and a gate that is always red gets ignored — which
        // is how the one control protecting the release stops being read. It is
        // wired into the release lane, not the developer loop.
        "all" => vec![
            gate_d3(&root),
            gate_c_deps(&root),
            gate_msrv(&root),
            gate_determinism(&root),
            gate_hygiene(&root),
            gate_docs(&root),
            pinned_actions::gate(&root),
            fuzz_matrix::gate(&root),
            unsafe_fence::gate(&root),
            capi_abi::gate(&root, &capi_abi::Mode::check()),
            canaries::registry_gate(&root),
        ],
        other => {
            eprintln!(
                "unknown task `{other}`; try: d3 | c-deps | msrv | determinism | hygiene | docs | \
                 pinned-actions | fuzz-matrix | unsafe-fence | capi-abi [--bless [--init] [--renamed old=new]] | \
                 canary-registry | canaries [--check] [--keep] [--uncovered-ok] [--budget SECS] [--scratch DIR] \
                 [--gate GATE]... [--file NAME]... [--shard K/N] [NAME ...] | serial-tests | scrub [path] | \
                 public-tree <dir> | all"
            );
            return ExitCode::from(2);
        }
    };

    let mut failed = false;
    for r in &results {
        println!("{}", r.render());
        if !r.passed {
            failed = true;
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

// ─── Result plumbing ────────────────────────────────────────────────────────

struct GateResult {
    name: &'static str,
    passed: bool,
    /// What the gate actually looked at. Printed on success as well as failure,
    /// because "0 findings over 0 files" is the reading this exists to prevent.
    scanned: String,
    findings: Vec<String>,
}

impl GateResult {
    fn render(&self) -> String {
        let mut s = String::new();
        let mark = if self.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(s, "[{mark}] {:<12} {}", self.name, self.scanned);
        for f in &self.findings {
            let _ = writeln!(s, "       - {f}");
        }
        s.trim_end().to_string()
    }
}

/// The documentation gate. See `docs.rs` for why the flag check runs in both
/// directions and why that is the one that finds real drift, and for the
/// surface register its canary is run against on every invocation.
fn gate_docs(root: &Path) -> GateResult {
    let r = docs::run(root);
    GateResult {
        name: "docs",
        passed: r.passed,
        scanned: r.scanned,
        findings: r.findings,
    }
}

/// The publishability gate. See `scrub.rs` for why it byte-scans and why it
/// carries a negative canary as well as a positive one.
fn gate_scrub(target: &Path) -> GateResult {
    let r = scrub::run(target);
    GateResult {
        name: "scrub",
        passed: r.passed,
        scanned: r.scanned,
        findings: r.findings,
    }
}

fn repo_root() -> PathBuf {
    // The xtask crate sits one level under the workspace root.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has a parent")
        .to_path_buf()
}

// ─── The toolchain of the builds a gate runs ────────────────────────────────

/// The cargo a gate runs its builds with: the one running this program when
/// it is run through cargo, else the one that built it.
fn gate_cargo() -> PathBuf {
    std::env::var_os("CARGO").map_or_else(|| PathBuf::from(env!("CARGO")), PathBuf::from)
}

/// What a build a gate runs with `cargo` is given, so that it compiles with
/// that cargo's own toolchain: `RUSTUP_TOOLCHAIN` (the one this program was
/// run under, else the toolchain directory `cargo` sits in), and `RUSTC`, the
/// rustc beside `cargo`, unless `var` (the environment) names one.
///
/// Through `cargo xtask`, rustup has set `RUSTUP_TOOLCHAIN` and every build
/// inherits it. Run directly, nothing has: the cargo that built this program
/// then calls the `rustc` on the PATH, rustup's proxy, from each registry
/// crate's own directory, where no `rust-toolchain.toml` is found, so rustup
/// resolves the machine's default toolchain and may start updating it. That
/// happened twice: a canary run began syncing `stable` and every baseline
/// came back unbuilt (ledger L-753), and a hygiene run's fixture builds left
/// `stable` without its cargo (L-1419). A cargo whose toolchain cannot be
/// told is refused by name rather than left to whatever the PATH finds.
fn toolchain_env(
    cargo: &Path,
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<Vec<(&'static str, std::ffi::OsString)>, String> {
    let mut env = Vec::new();
    let in_rustup = || {
        let bin = cargo.parent()?;
        let toolchain = bin.parent()?;
        let under = toolchain.parent()?;
        (bin.file_name()? == "bin" && under.file_name()? == "toolchains")
            .then(|| toolchain.file_name().map(std::ffi::OsString::from))
            .flatten()
    };
    if let Some(name) = var("RUSTUP_TOOLCHAIN").filter(|v| !v.is_empty()).or_else(in_rustup) {
        env.push(("RUSTUP_TOOLCHAIN", name));
    }
    let named_rustc = var("RUSTC").is_some_and(|v| !v.is_empty());
    let beside = cargo.with_file_name(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    if !named_rustc && beside.is_file() {
        env.push(("RUSTC", beside.into_os_string()));
    }
    if env.is_empty() && !named_rustc {
        return Err(format!(
            "the toolchain of {} cannot be told: it sits in no rustup toolchain directory, has no \
             rustc beside it, and neither RUSTUP_TOOLCHAIN nor RUSTC is set, so its builds would \
             compile with whatever `rustc` the PATH finds. Run the gate as `cargo xtask`",
            cargo.display()
        ));
    }
    Ok(env)
}

/// `cargo` as a command whose builds compile with its own toolchain
/// ([`toolchain_env`]), read from this process's environment.
fn pinned_cargo(cargo: &Path) -> Result<std::process::Command, String> {
    let mut cmd = std::process::Command::new(cargo);
    cmd.envs(toolchain_env(cargo, &|k| std::env::var_os(k))?);
    Ok(cmd)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "target" || name == ".git" {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn member_manifests(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in ["crates", "."] {
        let base = root.join(dir);
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for e in entries.flatten() {
            let m = e.path().join("Cargo.toml");
            if m.is_file() && !is_separate_workspace_root(&m) {
                out.push(m);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A manifest with its own `[workspace]` table is the root of a DIFFERENT
/// workspace, so it is not a member of this one and inherits nothing from it.
/// `fuzz/` is the case: it is kept out of this workspace on purpose, so that
/// libFuzzer's C++ build never enters this lockfile or the purity and licence
/// gates. The root manifest itself is recognised by path, not by this test.
fn is_separate_workspace_root(manifest: &Path) -> bool {
    fs::read_to_string(manifest).is_ok_and(|t| t.lines().any(|l| l.trim() == "[workspace]"))
}

// ─── D3 — every subsystem registers all four things ─────────────────────────

/// Scan for `impl Subsystem for X` and require its `register` body to declare
/// in all four categories.
///
/// The type system already makes a gate-without-a-canary unrepresentable, and
/// `engram_observe::register` panics at construction on an empty category. This
/// gate covers what neither can: a subsystem whose `register` is never *called*
/// still compiles and still runs. Source-level is the right level for that
/// question — the failure is code that exists and is never reached, which no
/// runtime check can observe precisely because it is not reached.
fn gate_d3(root: &Path) -> GateResult {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);

    // Fixtures under `tests/` are EXCLUDED. A deliberately-incomplete
    // `impl Subsystem` is how the coverage rules are tested, so counting one as
    // a defect would make the gate unable to coexist with its own test suite —
    // and the usual response to that is to delete the fixture, which is the
    // wrong half to lose. The exclusion is reported below rather than silent:
    // an unexplained gap between "impls found" and "impls checked" is how a
    // scope narrowing becomes invisible.
    let is_fixture = |p: &Path| {
        let s = slash_path(p);
        s.contains("/tests/") || s.contains("/benches/")
    };

    let mut impls = 0usize;
    let mut fixtures = 0usize;
    let mut findings = Vec::new();
    // What the event rule reads: every crate's `src`, fixtures excluded.
    let mut sources: Vec<(String, String)> = Vec::new();

    for f in &files {
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        let rel = f.strip_prefix(root).unwrap_or(f).display().to_string();
        let found = scan_d3(&text, &rel);
        let count = text.matches("impl Subsystem for ").count();
        if is_fixture(f) {
            fixtures += count;
            continue;
        }
        impls += count;
        findings.extend(found);
        if slash_path(f).contains("/src/") {
            sources.push((slash_path(Path::new(&rel)), text));
        }
    }

    // ── Every event declared, or owed ────────────────────────────────────
    let owed_text = fs::read_to_string(root.join(SOMETIMES_OWED));
    let owed_count = owed_text.as_deref().map_or(0, |t| parse_owed(t).0.len());
    match &owed_text {
        Ok(owed) => findings.extend(scan_sometimes(&sources, owed)),
        // Fail closed: without the list every owed event would be a finding
        // anyway, and a gate that read nothing must not look like one that
        // read an empty list.
        Err(e) => findings.push(format!("{SOMETIMES_OWED}: could not be read ({e})")),
    }
    let fired = sources
        .iter()
        .map(|(_, t)| macro_names(t, "sometimes!(").len())
        .sum::<usize>();
    // The rule's own canary, run every time as the four-category rule's is:
    // an event fired and declared nowhere must be reported, so must one
    // named by a helper outside a register body or by another crate's
    // Subsystem, and the same event its own crate's Subsystem registers must
    // not.
    const EVENT_CANARY_FIRED: &str = "fn f() {\n    sometimes!(\"canary.fired and declared nowhere\", true);\n}\n";
    const EVENT_CANARY_DECLARED: &str =
        "impl Subsystem for Canary {\n    fn register() -> Registration {\n        Registration::new()\n            \
         .sometimes(\"canary.fired and declared nowhere\")\n    }\n}\n";
    const EVENT_CANARY_HELPER: &str =
        "fn more(r: Registration) -> Registration {\n    r.sometimes(\"canary.fired and declared nowhere\")\n}\n";
    let canary = |rel: &str, text: &str| (rel.to_string(), text.to_string());
    let fired_canary = canary("crates/canary/src/fire.rs", EVENT_CANARY_FIRED);
    let undeclared_seen = scan_sometimes(std::slice::from_ref(&fired_canary), "").len() == 1;
    let helper_seen =
        scan_sometimes(&[fired_canary.clone(), canary("crates/canary/src/more.rs", EVENT_CANARY_HELPER)], "").len()
            == 1;
    let other_crate_seen =
        scan_sometimes(&[fired_canary.clone(), canary("crates/other/src/lib.rs", EVENT_CANARY_DECLARED)], "").len()
            == 1;
    let declared_passed =
        scan_sometimes(&[fired_canary.clone(), canary("crates/canary/src/lib.rs", EVENT_CANARY_DECLARED)], "")
            .is_empty();
    if !(undeclared_seen && helper_seen && other_crate_seen && declared_passed) {
        findings.push(format!(
            "SELF-TEST FAILED: the event rule reported an undeclared event: {undeclared_seen}, one a helper \
             names: {helper_seen}, one only another crate registers: {other_crate_seen}; and passed one its \
             crate registers: {declared_passed}. It cannot tell them apart, so its verdict on the workspace \
             means nothing"
        ));
    }
    if fired == 0 {
        findings.push(
            "SCANNED NOTHING: no `sometimes!(` found in crates/*/src, so the event rule matched \
             nothing — the walk or the needle is broken"
                .into(),
        );
    }

    // ── Every counter declared, or owed, and every declaration counted ───
    let counters_owed_text = fs::read_to_string(root.join(COUNTERS_OWED));
    let counters_owed = counters_owed_text.as_deref().map_or(0, |t| parse_owed(t).0.len());
    match &counters_owed_text {
        Ok(owed) => findings.extend(scan_counters(&sources, owed)),
        // Fail closed, as for the events' list.
        Err(e) => findings.push(format!("{COUNTERS_OWED}: could not be read ({e})")),
    }
    let counted = sources.iter().map(|(_, t)| counted_sites(t).len()).sum::<usize>();
    // The rule's own canary: a counter counted and declared nowhere, and one
    // declared and counted nowhere, must each be reported, and the counter
    // its crate both counts and declares must not.
    const COUNTER_CANARY_COUNTED: &str = "fn f() {\n    counted!(\"canary.counted and declared nowhere\");\n}\n";
    const COUNTER_CANARY_DECLARED: &str =
        "impl Subsystem for Canary {\n    fn register() -> Registration {\n        Registration::new()\n            \
         .counter(\"canary.counted and declared nowhere\")\n    }\n}\n";
    let counted_canary = canary("crates/canary/src/count.rs", COUNTER_CANARY_COUNTED);
    let declared_canary = canary("crates/canary/src/lib.rs", COUNTER_CANARY_DECLARED);
    let undeclared_counter_seen = scan_counters(std::slice::from_ref(&counted_canary), "").len() == 1;
    let uncounted_seen = scan_counters(std::slice::from_ref(&declared_canary), "").len() == 1;
    let declared_counter_passed = scan_counters(&[counted_canary, declared_canary], "").is_empty();
    if !(undeclared_counter_seen && uncounted_seen && declared_counter_passed) {
        findings.push(format!(
            "SELF-TEST FAILED: the counter rule reported an undeclared counter: {undeclared_counter_seen}, and a \
             declared one nothing counts: {uncounted_seen}; and passed one its crate counts and registers: \
             {declared_counter_passed}. It cannot tell them apart, so its verdict on the workspace means nothing"
        ));
    }
    if counted == 0 {
        findings.push(
            "SCANNED NOTHING: no `counted!(` found in crates/*/src, so the counter rule matched nothing — the \
             walk or the needle is broken"
                .into(),
        );
    }

    // ── Every crash point declared is placed, and every one placed declared ─
    findings.extend(scan_crash_points(&sources));
    let placed = sources.iter().map(|(_, t)| placed_points(t).len()).sum::<usize>();
    // The rule's own canary (ledger L-1773): a point declared and placed
    // nowhere, and one placed and declared nowhere, must each be reported, and
    // the point its crate both declares and places must not.
    const CRASH_CANARY_PLACED: &str = "fn f() {\n    crash_point(\"canary.placed and declared nowhere\");\n}\n";
    const CRASH_CANARY_DECLARED: &str =
        "impl Subsystem for Canary {\n    fn register() -> Registration {\n        Registration::new()\n            \
         .crash_point(\"canary.placed and declared nowhere\")\n    }\n}\n";
    let placed_canary = canary("crates/canary/src/crash.rs", CRASH_CANARY_PLACED);
    let declared_point_canary = canary("crates/canary/src/lib.rs", CRASH_CANARY_DECLARED);
    let unplaced_seen = scan_crash_points(std::slice::from_ref(&declared_point_canary)).len() == 1;
    let undeclared_point_seen = scan_crash_points(std::slice::from_ref(&placed_canary)).len() == 1;
    let point_passed = scan_crash_points(&[placed_canary, declared_point_canary]).is_empty();
    if !(unplaced_seen && undeclared_point_seen && point_passed) {
        findings.push(format!(
            "SELF-TEST FAILED: the crash-point rule reported a declared point nothing places: {unplaced_seen}, \
             and a placed one nothing declares: {undeclared_point_seen}; and passed one its crate declares and \
             places: {point_passed}. It cannot tell them apart, so its verdict on the workspace means nothing"
        ));
    }
    if placed == 0 {
        findings.push(
            "SCANNED NOTHING: no `crash_point(` placed in crates/*/src, so the crash-point rule matched nothing \
             — the walk or the needle is broken"
                .into(),
        );
    }

    // ── Every canary names an executed entry ─────────────────────────────
    let registry = RegistryNames::load(root);
    findings.extend(scan_canary_names(&sources, &registry));
    let canaries_named = sources
        .iter()
        .map(|(_, t)| macro_names(t, "Canary::new(").len())
        .sum::<usize>();
    // The rule's own canary: a sentence where a name goes, and an entry for
    // a subsystem's gate that no canary names, must each be reported, and a
    // canary naming its entry must not.
    const NAME_CANARY_SRC: &str = "impl Subsystem for Canary {\n    fn register() -> Registration {\n        \
         Registration::new().gate(Gate::new(\"a gate\", Canary::new(\"canary-a-written-entry\")))\n            \
         .gate(Gate::new(\"another\", Canary::new(\"skip the fsync and assert nothing\")))\n    }\n}\n";
    let name_canary = RegistryNames {
        entries: [
            ("canary-a-written-entry", "D3"),
            ("canary-an-entry-of-no-gate", "D3"),
        ]
        .into_iter()
        .map(|(n, g)| (n.to_string(), (g.to_string(), "<canary>".to_string())))
        .collect(),
        refused: BTreeMap::new(),
    };
    let name_findings = scan_canary_names(&[canary("crates/canary/src/lib.rs", NAME_CANARY_SRC)], &name_canary);
    let sentence_seen = name_findings.iter().any(|f| f.contains("skip the fsync"));
    let orphan_seen = name_findings.iter().any(|f| f.contains("canary-an-entry-of-no-gate"));
    if !(name_findings.len() == 2 && sentence_seen && orphan_seen) {
        findings.push(format!(
            "SELF-TEST FAILED: the canary rule reported a sentence in place of a name: {sentence_seen}, and an \
             entry no canary names: {orphan_seen}, in {} finding(s) where 2 are due. It cannot tell a canary \
             that is executed from one that is described, so its verdict on the workspace means nothing",
            name_findings.len()
        ));
    }
    if canaries_named == 0 || registry.entries.is_empty() {
        findings.push(format!(
            "SCANNED NOTHING: {canaries_named} `Canary::new(` in crates/*/src and {} registry entries in {}, so \
             the canary rule matched nothing: the walk, the needle or the registry's reader is broken",
            registry.entries.len(),
            canaries::REGISTRY_DIR
        ));
    }

    // ── The gate's own canary ────────────────────────────────────────────
    //
    // D3 requires every gate to ship a deliberate violation that MUST make it
    // fail. This gate is not exempt from its own rule. The fixture is embedded
    // rather than read from disk so the check cannot be defeated by a file
    // move, and it runs on EVERY invocation rather than in a separate lane
    // somebody can forget to wire up.
    //
    // Without it, a change to the needle strings — a rename from `.gate(` to
    // `.with_gate(`, say — would make this gate stop finding anything and
    // report a clean workspace in exactly the same words as a correct one.
    const CANARY_SRC: &str = "impl Subsystem for Canary {\n    fn register() -> Registration {\n        Registration::new().crash_point(\"x\")\n    }\n}\n";
    let canary_findings = scan_d3(CANARY_SRC, "<canary>");
    if canary_findings.len() != 3 {
        findings.push(format!(
            "SELF-TEST FAILED: the canary declares only a crash point, so this gate must \
             report 3 missing categories; it reported {}. The gate cannot detect a \
             violation, so its verdict on the workspace means nothing",
            canary_findings.len(),
        ));
    }

    // The integrity floor. A directory that moved produces "0 findings" from 0
    // impls, which is the shape of a pass.
    if impls == 0 {
        findings.push(
            "SCANNED NOTHING: no `impl Subsystem for` found in crates/*/src. Either no \
             subsystem exists yet, or this gate has stopped matching — and those two print \
             identically unless one of them is made an error."
                .into(),
        );
    }

    GateResult {
        name: "d3",
        passed: findings.is_empty(),
        scanned: format!(
            "{} file(s), {impls} Subsystem impl(s) checked, {fixtures} test fixture(s) \
             excluded, canary detected {} of 3; {fired} sometimes! site(s) held to a \
             declaration, {owed_count} owed; {counted} counted! site(s) held to a \
             declaration, {counters_owed} owed; {placed} crash_point site(s) held to a \
             declaration; {canaries_named} canar{} held to {} executed \
             entr{}",
            files.len(),
            canary_findings.len(),
            if canaries_named == 1 { "y" } else { "ies" },
            registry.entries.len(),
            if registry.entries.len() == 1 { "y" } else { "ies" },
        ),
        findings,
    }
}

fn slash_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

/// The D3 rule, over one file's text. Pure, so the gate can run it against its
/// own canary as well as against the workspace.
fn scan_d3(text: &str, rel: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for (_, name, body) in subsystem_impls(text) {
        let required = [
            (".crash_point(", "crash points"),
            (".sometimes(", "sometimes! events"),
            (".counter(", "operation counters"),
            (".gate(", "gates"),
        ];
        for (needle, label) in required {
            // A subsystem whose code reaches no boundary a crash could tear
            // says so in place of a crash point (ledger L-1773).
            let said_none = needle == ".crash_point(" && body.contains(".no_crash_points(");
            if !body.contains(needle) && !said_none {
                findings.push(format!(
                    "{rel}: `impl Subsystem for {name}` declares no {label} ({needle}…)"
                ));
            }
        }
    }
    findings
}

/// Each `impl Subsystem for` block of `text`: where it starts, its type's
/// name, and the block up to a line that closes an item at column 0.
fn subsystem_impls(text: &str) -> Vec<(usize, String, &str)> {
    text.match_indices("impl Subsystem for ")
        .map(|(idx, _)| {
            let after = &text[idx..];
            let name: String = after["impl Subsystem for ".len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let body_end = after[1..].find("\n}").map_or(after.len(), |i| i + 3);
            (idx, name, &after[..body_end])
        })
        .collect()
}

/// The events one file's Subsystems register: each `.sometimes("…")` inside an
/// `impl Subsystem for` block that is an item of its crate — at the start of a
/// line, with no `#[cfg(test)]` on it. A unit test's Registration, inside its
/// module or under its own attribute, and a helper that adds to one, register
/// nothing for the crate: the Subsystem's registration is what the simulation
/// and a reader take to say what the crate's code reaches.
fn registered_events(text: &str) -> Vec<String> {
    registered_args(text, ".sometimes(")
        .into_iter()
        .filter_map(|(_, rest)| rest.strip_prefix('"').and_then(string_literal))
        .collect()
}

/// Each `needle` (`.sometimes(`, `.counter(`) in the register of a Subsystem
/// that is an item of its crate, as [`registered_events`] reads one: where in
/// `text` it starts, and the text after it from its argument.
fn registered_args<'t>(text: &'t str, needle: &str) -> Vec<(usize, &'t str)> {
    subsystem_impls(text)
        .into_iter()
        .filter(|(at, _, _)| {
            let at_line_start = *at == 0 || text.as_bytes()[*at - 1] == b'\n';
            let under_test = text[..*at]
                .lines()
                .rev()
                .map(str::trim)
                .take_while(|l| l.starts_with("#[") || l.starts_with("//"))
                .any(|l| l == "#[cfg(test)]");
            at_line_start && !under_test
        })
        .flat_map(|(at, _, body)| macro_args(body, needle).into_iter().map(move |(i, rest)| (at + i, rest)))
        .collect()
}

/// The crate a `crates/<crate>/…` path is in.
fn crate_of(rel: &str) -> &str {
    rel.strip_prefix("crates/").and_then(|r| r.split('/').next()).unwrap_or(rel)
}

/// The file of `sometimes!` events no Registration declares yet, each with the
/// ledger unit that owes its declaration and why it is not declared now.
const SOMETIMES_OWED: &str = "xtask/sometimes-owed.txt";

/// Every `sometimes!` event the engine fires is declared by a Registration,
/// or owed in [`SOMETIMES_OWED`] with the ledger unit that owes it and why.
///
/// The four-category rule above asks only that an impl declare SOME event, so
/// an event fired in the source and declared nowhere passed it: the
/// simulation's coverage floor asks only after declared events, and the event
/// was outside it for good. R1's eight security events went unregistered that
/// way, and so did the BEGIN asOf gate's six and M24's SEARCH refusal, until a
/// scan found 83 undeclared at once. This closes the class from the source:
/// every literal `sometimes!("…")` in a crate's `src` must be named by a
/// `.sometimes("…")` that one of that crate's Subsystems registers
/// ([`registered_events`]), or be owed. A `.sometimes("…")` anywhere else — a
/// unit test's Registration, a helper, another crate's Subsystem — declares
/// nothing for it: for a crate the simulation does not sweep, this rule is the
/// only check there is.
///
/// An owed line is held too: one whose event is declared now, or fired nowhere,
/// is a finding, so the list shrinks as the debts are paid instead of keeping
/// them on paper. An event named by an expression, not a literal, is a finding
/// as well: no gate can match it to a declaration.
///
/// `sources` are `(path, text)` of the files under `crates/*/src`, fixtures
/// excluded as for the four-category rule. Pure, so the gate runs it against
/// its own canary and the tests against fixtures.
fn scan_sometimes(sources: &[(String, String)], owed: &str) -> Vec<String> {
    let mut findings = Vec::new();
    // Each event's sites, by the crate whose code fires it.
    let mut fired: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    // The events each crate's Subsystems register.
    let mut declared: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for (rel, text) in sources {
        let krate = crate_of(rel).to_string();
        for (at, name) in macro_names(text, "sometimes!(") {
            let line = text[..at].matches('\n').count() + 1;
            match name {
                Some(name) => fired
                    .entry(name)
                    .or_default()
                    .entry(krate.clone())
                    .or_default()
                    .push(format!("{rel}:{line}")),
                None => findings.push(format!(
                    "{rel}:{line}: a `sometimes!` names its event by an expression, not a string literal, \
                     so no gate can match it to a declaration; name it by a literal"
                )),
            }
        }
        declared.entry(krate).or_default().extend(registered_events(text));
    }
    let declared_in = |krate: &str, name: &str| declared.get(krate).is_some_and(|d| d.contains(name));

    let (owed, malformed) = parse_owed(owed);
    for m in malformed {
        findings.push(format!("{SOMETIMES_OWED}: {m}"));
    }
    for (name, by_crate) in &fired {
        if owed.contains_key(name) {
            continue;
        }
        for (krate, sites) in by_crate {
            if declared_in(krate, name) {
                continue;
            }
            let elsewhere: Vec<&str> = declared
                .iter()
                .filter(|(k, d)| *k != krate && d.contains(name))
                .map(|(k, _)| k.as_str())
                .collect();
            let only = if elsewhere.is_empty() {
                String::new()
            } else {
                format!(
                    " (only {} registers it, and a Registration declares what its own crate's code reaches)",
                    elsewhere.join(", ")
                )
            };
            findings.push(format!(
                "{}: sometimes!(\"{name}\") is declared by no Registration of {krate}{only}, so the simulation's \
                 coverage floor never asks that it fire. Declare it in the register of {krate}'s Subsystem \
                 (`.sometimes(\"{name}\")`) with a sweep scenario that fires it, or owe it in \
                 {SOMETIMES_OWED} with the ledger unit that owes it and why",
                sites.join(", ")
            ));
        }
    }
    for name in owed.keys() {
        match fired.get(name) {
            None => findings.push(format!(
                "{SOMETIMES_OWED}: \"{name}\" is fired nowhere in crates/*/src; remove its line"
            )),
            Some(by_crate) if by_crate.keys().all(|k| declared_in(k, name)) => findings.push(format!(
                "{SOMETIMES_OWED}: \"{name}\" is declared by a Registration of every crate that fires it now; \
                 the debt is paid, so remove its line"
            )),
            Some(_) => {}
        }
    }
    findings
}

/// The file of counters no Registration declares yet, each with the ledger
/// unit that owes its declaration and why it is not declared now.
const COUNTERS_OWED: &str = "xtask/counters-owed.txt";

/// Every counter the code counts is declared by a Registration of its own
/// crate, or owed in [`COUNTERS_OWED`] with the ledger unit that owes it and
/// why; and every counter a Registration declares is counted by its crate.
///
/// A reader, and the tests that read a registration, take a Subsystem's
/// registration as the list of what it counts. The four-category rule asks
/// only that it declare SOME counter, so a counter counted and declared
/// nowhere passed it, and over five hundred did (ledger L-1721); a
/// declaration whose site was renamed, or moved to another crate, stayed on
/// the list naming a counter nothing counted. So every `counted!` in a
/// crate's `src` must name a counter that a `.counter(…)` in the register of
/// one of that crate's Subsystems declares (as [`registered_events`] reads
/// one), or be owed, and every such declaration must name a counter a
/// `counted!` of the crate counts.
///
/// A `counted!` in code only a unit-test build compiles, under `#[cfg(test)]`
/// ([`test_only_spans`]), is no site: the shipped crate never counts it, so a
/// declaration it alone counts names a counter nothing counts, and it needs
/// no declaration of its own, as a unit test's Registration declares nothing
/// ([`registered_args`]).
///
/// A counter is named by a string literal; by a constant (`NAME` or
/// `path::NAME`), which is the literal the one `const NAME: &str = "…"` of the
/// crate gives it; or by `format!("…", …)`, a family of names made at run
/// time, which is held by its template, so the declaration is the template
/// exactly as written. Anything else is a finding, as is a constant the crate
/// defines nowhere or as more than one literal: no gate can match it to a
/// declaration. Owed lines are held as [`scan_sometimes`] holds its own.
///
/// `sources` are `(path, text)` of the files under `crates/*/src`, fixtures
/// excluded as for the four-category rule. Pure, so the gate runs it against
/// its own canary and the tests against fixtures.
fn scan_counters(sources: &[(String, String)], owed: &str) -> Vec<String> {
    let mut findings = Vec::new();
    // Each crate's string constants: the literals each name is given.
    let mut constants: BTreeMap<&str, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for (rel, text) in sources {
        let of_crate = constants.entry(crate_of(rel)).or_default();
        for (name, literal) in string_constants(text) {
            of_crate.entry(name).or_default().insert(literal);
        }
    }
    let resolve = |krate: &str, named: CounterName| match named {
        CounterName::Literal(name) | CounterName::Template(name) => Ok(name),
        CounterName::Constant(name) => {
            let literals = constants.get(krate).and_then(|c| c.get(&name));
            match literals.map(|l| l.iter().collect::<Vec<_>>()).as_deref() {
                Some([one]) => Ok((*one).clone()),
                Some(many) if !many.is_empty() => Err(format!(
                    "names its counter by the constant `{name}`, which {krate} defines as more than one literal \
                     ({}), so no gate can tell which it counts; name it by a constant defined once",
                    many.iter().map(|l| format!("\"{l}\"")).collect::<Vec<_>>().join(", ")
                )),
                _ => Err(format!(
                    "names its counter by the constant `{name}`, which no `const {name}: &str = \"…\"` in {krate}'s \
                     src defines, so no gate can read the name; name it by a literal or by a constant of its crate"
                )),
            }
        }
        CounterName::Expression => Err("names its counter by an expression, not a string literal, a constant of \
             its crate or a `format!` template, so no gate can match it to a declaration; name it by a literal"
            .to_string()),
    };

    // Each counter's sites, by the crate whose code counts it; and each
    // crate's declarations, with where each is made.
    let mut counted: BTreeMap<String, BTreeMap<&str, Vec<String>>> = BTreeMap::new();
    let mut declared: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
    for (rel, text) in sources {
        let krate = crate_of(rel);
        let site = |at: usize| format!("{rel}:{}", text[..at].matches('\n').count() + 1);
        for (at, rest) in counted_sites(text) {
            match resolve(krate, counter_name(rest)) {
                Ok(name) => counted.entry(name).or_default().entry(krate).or_default().push(site(at)),
                Err(why) => findings.push(format!("{}: a `counted!` {why}", site(at))),
            }
        }
        for (at, rest) in registered_args(text, ".counter(") {
            match resolve(krate, counter_name(rest)) {
                Ok(name) => {
                    declared.entry(krate).or_default().entry(name).or_insert_with(|| site(at));
                }
                Err(why) => findings.push(format!("{}: a `.counter(…)` {why}", site(at))),
            }
        }
    }
    let declared_in = |krate: &str, name: &str| declared.get(krate).is_some_and(|d| d.contains_key(name));

    let (owed, malformed) = parse_owed(owed);
    for m in malformed {
        findings.push(format!("{COUNTERS_OWED}: {m}"));
    }
    for (name, by_crate) in &counted {
        if owed.contains_key(name) {
            continue;
        }
        for (krate, sites) in by_crate {
            if declared_in(krate, name) {
                continue;
            }
            let elsewhere: Vec<&str> =
                declared.iter().filter(|(k, d)| *k != krate && d.contains_key(name)).map(|(k, _)| *k).collect();
            let only = if elsewhere.is_empty() {
                String::new()
            } else {
                format!(
                    " (only {} registers it, and a Registration declares what its own crate's code counts)",
                    elsewhere.join(", ")
                )
            };
            findings.push(format!(
                "{}: counted!(\"{name}\") is declared by no Registration of {krate}{only}, so the list a reader takes \
                 for what the subsystem counts leaves it out. Declare it in the register of \
                 {krate}'s Subsystem (`.counter(\"{name}\")`), or owe it in {COUNTERS_OWED} with the ledger unit \
                 that owes it and why",
                sites.join(", ")
            ));
        }
    }
    for (krate, names) in &declared {
        for (name, site) in names {
            let counted_by = counted.get(name);
            if counted_by.is_some_and(|c| c.contains_key(krate)) {
                continue;
            }
            let only = match counted_by {
                Some(c) => format!(" (only {} counts it)", c.keys().copied().collect::<Vec<_>>().join(", ")),
                None => String::new(),
            };
            findings.push(format!(
                "{site}: `.counter(\"{name}\")` declares a counter no `counted!` in {krate}'s src counts outside \
                 `#[cfg(test)]`{only}, so the registration names a counter nothing counts in the shipped crate. \
                 Remove it, or declare it in the crate that counts it"
            ));
        }
    }
    for name in owed.keys() {
        match counted.get(name) {
            None => findings.push(format!(
                "{COUNTERS_OWED}: \"{name}\" is counted nowhere in crates/*/src; remove its line"
            )),
            Some(by_crate) if by_crate.keys().all(|k| declared_in(k, name)) => findings.push(format!(
                "{COUNTERS_OWED}: \"{name}\" is declared by a Registration of every crate that counts it now; the \
                 debt is paid, so remove its line"
            )),
            Some(_) => {}
        }
    }
    findings
}

/// Every crash point a Subsystem's register declares is placed by a
/// `crash_point("…")` its crate's shipped code passes, and every point placed is
/// declared by a Subsystem of its crate (ledger L-1773), as [`scan_counters`]
/// holds counters. A point declared and placed nowhere can never be armed, so a
/// seed or a recovery test that names it injects nothing and passes; one placed
/// and declared nowhere is outside what a seed is told it may name. A point is
/// named by a string literal, as the harness names it. `sources` as for
/// [`scan_counters`].
fn scan_crash_points(sources: &[(String, String)]) -> Vec<String> {
    let mut findings = Vec::new();
    let mut placed: BTreeMap<String, BTreeMap<&str, Vec<String>>> = BTreeMap::new();
    let mut declared: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
    for (rel, text) in sources {
        let krate = crate_of(rel);
        let site = |at: usize| format!("{rel}:{}", text[..at].matches('\n').count() + 1);
        for (at, name) in placed_points(text) {
            match name {
                Some(name) => placed.entry(name).or_default().entry(krate).or_default().push(site(at)),
                None => findings.push(format!(
                    "{}: a `crash_point(…)` names its point by an expression, not a string literal, so no seed can \
                     name it and no gate can match it to a declaration; name it by a literal",
                    site(at)
                )),
            }
        }
        for (at, rest) in registered_args(text, ".crash_point(") {
            match rest.strip_prefix('"').and_then(string_literal) {
                Some(name) => {
                    declared.entry(krate).or_default().entry(name).or_insert_with(|| site(at));
                }
                None => findings.push(format!(
                    "{}: a `.crash_point(…)` declares its point by an expression, not a string literal; name it by \
                     a literal",
                    site(at)
                )),
            }
        }
    }
    for (name, by_crate) in &placed {
        for (krate, sites) in by_crate {
            if declared.get(krate).is_some_and(|d| d.contains_key(name)) {
                continue;
            }
            findings.push(format!(
                "{}: crash_point(\"{name}\") is declared by no Registration of {krate}, so no seed is told it may \
                 name it. Declare it in the register of {krate}'s Subsystem (`.crash_point(\"{name}\")`)",
                sites.join(", ")
            ));
        }
    }
    for (krate, names) in &declared {
        for (name, site) in names {
            if placed.get(name).is_some_and(|p| p.contains_key(krate)) {
                continue;
            }
            findings.push(format!(
                "{site}: `.crash_point(\"{name}\")` declares a crash point no `crash_point(\"{name}\")` in {krate}'s \
                 src passes outside `#[cfg(test)]`, so it can never be armed and a seed that names it injects \
                 nothing. Place it at its boundary, or remove the declaration, saying with \
                 `.no_crash_points(\"why\")` why a subsystem left with none has none"
            ));
        }
    }
    findings
}

/// Each call of `crash_point(` in `text`'s code that the shipped crate
/// compiles ([`code_only`], outside [`test_only_spans`]): not a declaration
/// (`.crash_point(`), not the function's own definition, not another name that
/// ends in it; with its point's name when it is a string literal.
fn placed_points(text: &str) -> Vec<(usize, Option<String>)> {
    const CALL: &str = "crash_point(";
    let code = code_only(text);
    let tests = test_only_spans(&code);
    code.match_indices(CALL)
        .filter(|(at, _)| {
            let prev = code[..*at].chars().next_back();
            let a_call = !prev.is_some_and(|c| c == '.' || c == '_' || c.is_ascii_alphanumeric());
            a_call && !code[..*at].trim_end().ends_with("fn")
        })
        .filter(|(at, _)| !tests.iter().any(|t| t.contains(at)))
        .map(|(at, _)| (at, text[at + CALL.len()..].trim_start().strip_prefix('"').and_then(string_literal)))
        .collect()
}

/// How a `counted!` or a `.counter(…)` names its counter.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CounterName {
    /// By a string literal: the name itself.
    Literal(String),
    /// By a constant, `NAME` or `path::NAME`, read as its last segment.
    Constant(String),
    /// By `format!("…", …)`: the template, as written.
    Template(String),
    /// By anything else.
    Expression,
}

/// What the argument starting `rest` names its counter by.
fn counter_name(rest: &str) -> CounterName {
    if let Some(literal) = rest.strip_prefix('"') {
        return string_literal(literal).map_or(CounterName::Expression, CounterName::Literal);
    }
    let unref = rest.strip_prefix('&').unwrap_or(rest).trim_start();
    if let Some(args) = unref.strip_prefix("format!(") {
        let template = args.trim_start().strip_prefix('"').and_then(string_literal);
        return template.map_or(CounterName::Expression, CounterName::Template);
    }
    let path_len = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':')).unwrap_or(rest.len());
    let (path, after) = rest.split_at(path_len);
    let last = path.rsplit("::").next().unwrap_or("");
    let is_constant = last.starts_with(|c: char| c.is_ascii_uppercase())
        && last.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let ends = after.trim_start().starts_with([',', ')']);
    if is_constant && ends {
        CounterName::Constant(last.to_string())
    } else {
        CounterName::Expression
    }
}

/// Each string constant of `text`'s code: `const NAME: &str = "…";`, or
/// `&'static str`, as its name and its literal.
fn string_constants(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (at, rest) in macro_args(text, "const ") {
        if at > 0 && (text.as_bytes()[at - 1].is_ascii_alphanumeric() || text.as_bytes()[at - 1] == b'_') {
            continue;
        }
        let name_len = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
        let (name, rest) = rest.split_at(name_len);
        let literal = rest
            .trim_start()
            .strip_prefix(':')
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix("&'static str").or_else(|| r.strip_prefix("&str")))
            .and_then(|r| r.trim_start().strip_prefix('='))
            .and_then(|r| r.trim_start().strip_prefix('"'))
            .and_then(string_literal);
        if let Some(literal) = literal.filter(|_| !name.is_empty()) {
            out.push((name.to_string(), literal));
        }
    }
    out
}

/// Each `needle` in `text`'s code, outside every comment and literal
/// ([`code_only`]), with the string literal its argument opens with:
/// `Some(name)`, or `None` when the argument is not a literal. The literal may
/// start on a later line, as a long event's does.
fn macro_names(text: &str, needle: &str) -> Vec<(usize, Option<String>)> {
    macro_args(text, needle)
        .into_iter()
        .map(|(at, rest)| (at, rest.strip_prefix('"').and_then(string_literal)))
        .collect()
}

/// Each `needle` in `text`'s code ([`code_only`]): where it starts, and the
/// text after it from its argument's first character.
fn macro_args<'t>(text: &'t str, needle: &str) -> Vec<(usize, &'t str)> {
    code_only(text)
        .match_indices(needle)
        .map(|(at, _)| (at, text[at + needle.len()..].trim_start()))
        .collect()
}

/// Each `counted!` in `text`'s code that the shipped crate compiles, as
/// [`macro_args`] gives it: one inside a [`test_only_spans`] span counts only
/// in a unit-test build.
fn counted_sites(text: &str) -> Vec<(usize, &str)> {
    let tests = test_only_spans(&code_only(text));
    macro_args(text, "counted!(")
        .into_iter()
        .filter(|(at, _)| !tests.iter().any(|t| t.contains(at)))
        .collect()
}

/// The spans of `code` ([`code_only`]) that only a unit-test build compiles:
/// each `#[cfg(test)]` and what it is on, which ends at the `;` or `,` that
/// ends it at its own depth, after the `{ … }` that is its body, or before
/// the bracket that closes what holds it, as a field's struct or a
/// statement's block does. A test module, a test fn, a field kept for a test
/// and a statement only a test runs each end where they end, so the code
/// beside them is read.
fn test_only_spans(code: &str) -> Vec<std::ops::Range<usize>> {
    const ATTR: &str = "#[cfg(test)]";
    let b = code.as_bytes();
    let close = |open: usize| {
        let mut depth = 0usize;
        for (i, &c) in b.iter().enumerate().skip(open) {
            match c {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
        }
        b.len()
    };
    code.match_indices(ATTR)
        .map(|(at, _)| {
            // Further attributes, a doc comment (blanked) and the item's
            // head, up to what ends it.
            let mut depth = 0usize;
            let mut end = b.len();
            for (i, &c) in b.iter().enumerate().skip(at + ATTR.len()) {
                match c {
                    b'(' | b'[' => depth += 1,
                    b'{' if depth == 0 => {
                        end = close(i);
                        break;
                    }
                    b'{' => depth += 1,
                    b')' | b']' | b'}' if depth == 0 => {
                        end = i;
                        break;
                    }
                    b')' | b']' | b'}' => depth -= 1,
                    b';' | b',' if depth == 0 => {
                        end = i + 1;
                        break;
                    }
                    _ => {}
                }
            }
            at..end
        })
        .collect()
}

/// `text` with every comment, and the inside of every string, raw string and
/// character literal, blanked to spaces byte for byte, its lines kept: what is
/// left is code, at the offsets it has in `text`. A scan that quotes a macro
/// in a string (`"counted!(\""`), or a doc comment that shows one, holds no
/// site, and a `//` inside a string, or a quote in a character literal, hides
/// none. A `'` that opens no character literal is a lifetime's or a label's.
fn code_only(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut blank = |from: usize, to: usize| {
        for c in &mut out[from..to.min(b.len())] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let ident = |i: usize| i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let (mut depth, mut j) = (1, i + 2);
                while j < b.len() && depth > 0 {
                    if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(i, j);
                i = j;
            }
            // A raw string, `r"…"`, `r#"…"#` (or `br`, `cr`): no escapes,
            // closed by a quote and as many `#` as opened it.
            b'b' | b'c' | b'r' if !ident(i) && (b[i] == b'r' || b.get(i + 1) == Some(&b'r')) => {
                let r = if b[i] == b'r' { i } else { i + 1 };
                let hashes = b[r + 1..].iter().take_while(|&&c| c == b'#').count();
                if b.get(r + 1 + hashes) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                let open = r + 2 + hashes;
                let close: Vec<u8> = std::iter::once(b'"').chain(std::iter::repeat_n(b'#', hashes)).collect();
                let end = b[open..].windows(close.len()).position(|w| *w == close[..]).map_or(b.len(), |n| open + n);
                blank(open, end);
                i = end + close.len();
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                blank(i + 1, j);
                i = j + 1;
            }
            b'\'' => {
                // `'\…'` is a character literal; so is `'x'`, one character
                // and its close. Anything else is a lifetime or a label.
                let one = text[i + 1..].chars().next().map_or(0, char::len_utf8);
                if b.get(i + 1) == Some(&b'\\') {
                    let end = b
                        .get(i + 3..)
                        .and_then(|r| r.iter().position(|&c| c == b'\''))
                        .map_or(b.len(), |n| i + 3 + n);
                    blank(i + 1, end);
                    i = end + 1;
                } else if one > 0 && b.get(i + 1 + one) == Some(&b'\'') {
                    blank(i + 1, i + 1 + one);
                    i += 2 + one;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    // Only whole characters were blanked, and every delimiter is ASCII.
    String::from_utf8(out).expect("blanking whole characters to spaces keeps UTF-8")
}

/// The body of a string literal whose opening quote has been taken, up to its
/// closing quote, with `\"` and `\\` read as the characters they escape.
fn string_literal(rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            c => out.push(c),
        }
    }
    None
}

/// Whether an owed line's owner names the remediation ledger's unit that pays
/// its debt, `L-<n>`, or the package that carries it, `P-<id>`, as a word of
/// its own. A session's name alone says whom to ask, not what work pays the
/// debt, and a debt no unit carries is one nobody is scheduled to pay.
fn names_a_ledger_unit(owner: &str) -> bool {
    owner.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|word| {
        if let Some(n) = word.strip_prefix("L-") {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
        } else if let Some(id) = word.strip_prefix("P-") {
            id.starts_with(|c: char| c.is_ascii_alphanumeric())
                && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        } else {
            false
        }
    })
}

/// An owed list, of events or of counters: `"<name>"  <owner>: <why>` per
/// line, `#` comments and blank lines skipped, the owner naming its ledger
/// unit ([`names_a_ledger_unit`]). Returns the entries by name, and why each
/// malformed line is.
fn parse_owed(text: &str) -> (BTreeMap<String, (String, String)>, Vec<String>) {
    let mut owed = BTreeMap::new();
    let mut malformed = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed = line.strip_prefix('"').and_then(|rest| {
            let close = rest.find('"')?;
            let (owner, why) = rest[close + 1..].split_once(':')?;
            let (owner, why) = (owner.trim(), why.trim());
            (!rest[..close].is_empty() && !owner.is_empty() && !why.is_empty())
                .then(|| (rest[..close].to_string(), owner.to_string(), why.to_string()))
        });
        match parsed {
            Some((_, owner, _)) if !names_a_ledger_unit(&owner) => malformed.push(format!(
                "line {}: the owner `{owner}` names no ledger unit (`L-<n>`) or package (`P-<id>`); name the \
                 unit that pays the debt, so the ledger carries it: {line}",
                i + 1
            )),
            Some((name, owner, why)) => {
                if owed.insert(name.clone(), (owner, why)).is_some() {
                    malformed.push(format!("line {}: \"{name}\" is owed twice", i + 1));
                }
            }
            None => malformed.push(format!(
                "line {}: not `\"<event>\"  <owner>: <why>`, each part non-empty: {line}",
                i + 1
            )),
        }
    }
    (owed, malformed)
}

/// What the canary rule reads of the registry: each entry's gate and where it
/// starts, by name, and why each entry the registry refuses was refused.
#[derive(Debug, Default)]
struct RegistryNames {
    entries: BTreeMap<String, (String, String)>,
    refused: BTreeMap<String, String>,
}

impl RegistryNames {
    /// The registry under `root`, as [`canaries::load`] reads it.
    fn load(root: &Path) -> RegistryNames {
        let (registry, refused) = canaries::load(root);
        RegistryNames {
            entries: registry.canaries.into_iter().map(|c| (c.name, (c.gate, c.at))).collect(),
            refused: refused
                .into_iter()
                .filter(|r| !r.canary.is_empty())
                .map(|r| (r.canary, format!("{} ({})", r.why, r.at)))
                .collect(),
        }
    }
}

/// Every `Canary::new("…")` in a crate's `src` names an entry of the executed
/// canary registry (`xtask/canaries`), and every entry for a subsystem's own
/// gate is named by one.
///
/// A `Canary::new` was a sentence: it described a change that would make its
/// gate's test fail, and nothing ever made the change, so nothing noticed when
/// the test stopped checking what the gate claims (the review's G10). It is
/// now the name of an entry the runner executes: the change made in a copy of
/// the tree, and the tests that must fail under it. This rule is what keeps
/// the name from becoming a sentence again: one that names no entry, or names
/// it by an expression no gate can read, is a finding, and so is one that
/// names an entry the registry refuses, since the runner will not run it.
///
/// Two canaries naming one entry would let one change and one test stand for
/// both, so a name is taken once. An entry whose `gate` is
/// [`canaries::SUBSYSTEM_GATE`] stands for a subsystem's own gate, and none of
/// the plan's: if no `Canary::new` names it, it is a canary of no gate, and a
/// finding too. An entry for one of the plan's gates may be named by none:
/// the runner's own entries and the hygiene rules' prove gates no Subsystem
/// registers.
///
/// `sources` are `(path, text)` of the files under `crates/*/src`, fixtures
/// excluded as for the four-category rule. Pure, so the gate runs it against
/// its own canary and the tests against fixtures.
fn scan_canary_names(sources: &[(String, String)], registry: &RegistryNames) -> Vec<String> {
    let mut findings = Vec::new();
    let mut named: BTreeMap<String, String> = BTreeMap::new();
    for (rel, text) in sources {
        for (at, name) in macro_names(text, "Canary::new(") {
            let site = format!("{rel}:{}", text[..at].matches('\n').count() + 1);
            let Some(name) = name else {
                findings.push(format!(
                    "{site}: a `Canary::new` names its entry by an expression, not a string literal, so no \
                     gate can match it to the registry; name it by a literal"
                ));
                continue;
            };
            if let Some(first) = named.get(&name) {
                findings.push(format!(
                    "{site}: `Canary::new(\"{name}\")` names the entry the canary at {first} names: one change and \
                     one test would stand for two canaries, so write an entry for each"
                ));
                continue;
            }
            named.insert(name.clone(), site.clone());
            if registry.entries.contains_key(&name) {
                continue;
            }
            match registry.refused.get(&name) {
                Some(why) => findings.push(format!(
                    "{site}: `Canary::new(\"{name}\")` names an entry {} refuses, so the runner never runs it: {why}",
                    canaries::REGISTRY_DIR
                )),
                None => findings.push(format!(
                    "{site}: `Canary::new(\"{name}\")` names no entry in {}: a canary is the name of an executed \
                     entry, a change the runner makes and the tests it requires to fail, so write the entry, or \
                     delete the canary and say why where its gate is declared",
                    canaries::REGISTRY_DIR
                )),
            }
        }
    }
    for (name, (gate, at)) in &registry.entries {
        if gate == canaries::SUBSYSTEM_GATE && !named.contains_key(name) {
            findings.push(format!(
                "{at}: the entry `{name}` is for a subsystem's own gate (gate = \"{gate}\"), and no `Canary::new` \
                 in crates/*/src names it, so it is the canary of no gate: name it from the gate it proves, or \
                 give it the plan's gate it breaks"
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{RegistryNames, macro_names, scan_canary_names, scan_counters, scan_crash_points, scan_sometimes};

    /// A crash point declared and placed nowhere, and one placed and declared
    /// nowhere, are each found; one its crate both declares and places is not,
    /// nor is one placed only in a unit test's code (ledger L-1773).
    #[test]
    fn a_crash_point_is_held_to_its_declaration_in_both_directions() {
        let declared = (
            "crates/fixture/src/lib.rs".to_string(),
            "impl Subsystem for F {\n    fn register() -> Registration {\n        Registration::new()\n            \
             .crash_point(\"fixture.declared only\")\n            .crash_point(\"fixture.both\")\n    }\n}\n"
                .to_string(),
        );
        let placed = (
            "crates/fixture/src/run.rs".to_string(),
            "fn f() {\n    engram_observe::crash_point(\"fixture.both\");\n    crash_point(\"fixture.placed only\");\n}\n\
             #[cfg(test)]\nmod tests {\n    fn t() {\n        crash_point(\"fixture.declared only\");\n    }\n}\n"
                .to_string(),
        );
        let findings = scan_crash_points(&[declared, placed]);
        assert_eq!(findings.len(), 2, "{findings:#?}");
        assert!(
            findings.iter().any(|f| f.contains("fixture.declared only") && f.contains("can never be armed")),
            "{findings:#?}"
        );
        assert!(
            findings.iter().any(|f| f.contains("fixture.placed only") && f.contains("declared by no Registration")),
            "{findings:#?}"
        );
    }

    fn src(rel: &str, text: &str) -> (String, String) {
        (rel.to_string(), text.to_string())
    }

    const REGISTRATION: &str = "impl Subsystem for Fixture {\n    fn register() -> Registration {\n        \
         Registration::new()\n            .sometimes(\"fixture.a declared event\")\n    }\n}\n";

    #[test]
    fn a_sometimes_event_no_registration_declares_fails_d3() {
        let fired = "fn f() {\n    sometimes!(\"fixture.an event nothing declares\", true);\n}\n";
        let findings = scan_sometimes(
            &[src("crates/fixture/src/lib.rs", REGISTRATION), src("crates/fixture/src/fire.rs", fired)],
            "",
        );
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(
            findings[0].contains("crates/fixture/src/fire.rs:2")
                && findings[0].contains("fixture.an event nothing declares"),
            "the finding names the site and the event: {}",
            findings[0]
        );
    }

    #[test]
    fn an_event_a_registration_declares_passes_d3() {
        // Fired on a line of its own, as a long name is: the literal is what
        // is matched, wherever the macro's argument starts.
        let fired = "fn f() {\n    sometimes!(\n        \"fixture.a declared event\",\n        true\n    );\n}\n";
        let findings = scan_sometimes(
            &[src("crates/fixture/src/lib.rs", REGISTRATION), src("crates/fixture/src/fire.rs", fired)],
            "",
        );
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn an_owed_event_passes_d3_until_its_debt_is_paid_or_its_event_is_gone() {
        let fired = "fn f() {\n    sometimes!(\"fixture.an owed event\", true);\n}\n";
        let sources = [src("crates/fixture/src/lib.rs", REGISTRATION), src("crates/fixture/src/fire.rs", fired)];
        let owed = "# a comment\n\n\"fixture.an owed event\"  L-1 (a session): why it is not declared yet\n";
        assert!(scan_sometimes(&sources, owed).is_empty());
        // A comment declares nothing, so the debt stands.
        let noted = format!("{REGISTRATION}// .sometimes(\"fixture.an owed event\") in a comment\n");
        let findings = scan_sometimes(&[src("crates/fixture/src/lib.rs", &noted), sources[1].clone()], owed);
        assert!(findings.is_empty(), "{findings:#?}");
        // Declared since: the line must go.
        let paid = REGISTRATION.replace(
            ".sometimes(\"fixture.a declared event\")",
            ".sometimes(\"fixture.a declared event\")\n            .sometimes(\"fixture.an owed event\")",
        );
        let findings = scan_sometimes(&[src("crates/fixture/src/lib.rs", &paid), sources[1].clone()], owed);
        assert!(findings.len() == 1 && findings[0].contains("debt is paid"), "{findings:#?}");
        // Fired nowhere: the line must go.
        let findings = scan_sometimes(&sources[..1], owed);
        assert!(findings.len() == 1 && findings[0].contains("fired nowhere"), "{findings:#?}");
    }

    #[test]
    fn an_owed_line_without_its_owner_or_reason_fails_d3() {
        let fired = "fn f() {\n    sometimes!(\"fixture.an owed event\", true);\n}\n";
        let sources = [src("crates/fixture/src/fire.rs", fired)];
        // Each owner names its ledger unit, so each line is refused for what
        // it lacks and not for that.
        for owed in [
            "\"fixture.an owed event\"",
            "\"fixture.an owed event\"  L-1:",
            "\"fixture.an owed event\"  : why",
            "fixture.an owed event  L-1: why",
            "\"fixture.an owed event\"  L-1: why\n\"fixture.an owed event\"  L-2: why",
        ] {
            let findings = scan_sometimes(&sources, owed);
            assert!(findings.iter().any(|f| f.contains("line ")), "`{owed}` was taken: {findings:#?}");
        }
    }

    #[test]
    fn an_owed_line_whose_owner_names_no_ledger_unit_fails_d3() {
        // A debt with no ledger unit is a debt nobody is scheduled to pay: a
        // session's name alone is who to ask, not the work that pays it.
        let fired = "fn f() {\n    sometimes!(\"fixture.an owed event\", true);\n}\n";
        let sources = [src("crates/fixture/src/fire.rs", fired)];
        for owner in ["a session", "the throughput session", "L-", "L-12a", "P-", "lane L1", "XL-12"] {
            let owed = format!("\"fixture.an owed event\"  {owner}: why it is not declared yet\n");
            // Refused, the line owes nothing, so its event is a finding too.
            let findings = scan_sometimes(&sources, &owed);
            assert!(
                findings.iter().any(|f| f.contains("line 1") && f.contains("names no ledger unit")),
                "an owner naming no ledger unit, `{owner}`, was taken: {findings:#?}"
            );
        }
        for owner in ["L-1524", "L-1524 (the throughput session)", "the throughput session, L-1524", "P-sometimes-declared"] {
            let owed = format!("\"fixture.an owed event\"  {owner}: why it is not declared yet\n");
            let findings = scan_sometimes(&sources, &owed);
            assert!(findings.is_empty(), "an owner naming its ledger unit, `{owner}`, was refused: {findings:#?}");
        }
    }

    #[test]
    fn a_sometimes_outside_a_register_body_declares_nothing() {
        let fired = "fn f() {\n    sometimes!(\"fixture.an event a helper names\", true);\n}\n";
        // A unit test's Registration, inside its module or under its own
        // attribute, and a helper that adds to one: none is what the crate's
        // Subsystem registers.
        for elsewhere in [
            "#[cfg(test)]\nmod tests {\n    impl Subsystem for Fake {\n        fn register() -> Registration {\n            \
             Registration::new().sometimes(\"fixture.an event a helper names\")\n        }\n    }\n}\n",
            "#[cfg(test)]\nimpl Subsystem for Fake {\n    fn register() -> Registration {\n        \
             Registration::new().sometimes(\"fixture.an event a helper names\")\n    }\n}\n",
            "fn extra(r: Registration) -> Registration {\n    r.sometimes(\"fixture.an event a helper names\")\n}\n",
        ] {
            let findings = scan_sometimes(
                &[
                    src("crates/fixture/src/lib.rs", REGISTRATION),
                    src("crates/fixture/src/fire.rs", fired),
                    src("crates/fixture/src/other.rs", elsewhere),
                ],
                "",
            );
            assert!(
                findings.len() == 1 && findings[0].contains("fixture.an event a helper names"),
                "a declaration outside a register body was taken: {elsewhere}\n{findings:#?}"
            );
        }
    }

    #[test]
    fn an_event_only_another_crates_registration_declares_fails_d3() {
        // Declared by crate `fixture`'s Subsystem and fired in crate `other`:
        // `other`'s registration does not say its code reaches the state.
        let fired = "fn f() {\n    sometimes!(\"fixture.a declared event\", true);\n}\n";
        let findings = scan_sometimes(
            &[src("crates/fixture/src/lib.rs", REGISTRATION), src("crates/other/src/fire.rs", fired)],
            "",
        );
        assert!(
            findings.len() == 1 && findings[0].contains("crates/other/src/fire.rs:2") && findings[0].contains("other"),
            "{findings:#?}"
        );
    }

    #[test]
    fn an_event_named_by_an_expression_fails_d3() {
        let fired = "fn f(name: &'static str) {\n    sometimes!(name, true);\n}\n";
        let findings = scan_sometimes(&[src("crates/fixture/src/fire.rs", fired)], "");
        assert!(findings.len() == 1 && findings[0].contains("by an expression"), "{findings:#?}");
    }

    #[test]
    fn a_macro_quoted_in_a_string_or_a_comment_is_no_site() {
        // A scan quotes the macro in its strings, a comment shows it, and a
        // quote in a character literal or a `//` inside a string comes before
        // a real site on its line: only the real sites are sites.
        let text = r##"fn f() {
    let needle = "counted!(\"";
    let raw = r#"counted!("fixture.in a raw string")"#;
    /* counted!("fixture.in a block comment") /* nested */ counted!(x) */
    /// counted!("fixture.in a doc comment")
    let q = '"'; counted!("fixture.a real site");
    let url = "http://example"; counted!("fixture.another real site");
    let e = '\''; let b = b'"'; let s = "\\"; let l: &'static str = s; counted!("fixture.a third real site");
    sometimes!("fixture.an event"); let t = "sometimes!(\"";
}
"##;
        let named: Vec<(usize, Option<String>)> = macro_names(text, "counted!(")
            .into_iter()
            .map(|(at, name)| (text[..at].matches('\n').count() + 1, name))
            .collect();
        let real = |line, name: &str| (line, Some(name.to_string()));
        assert_eq!(
            named,
            [
                real(6, "fixture.a real site"),
                real(7, "fixture.another real site"),
                real(8, "fixture.a third real site")
            ],
            "a site in a string or a comment was taken, or a real one missed"
        );
        let events = macro_names(text, "sometimes!(");
        assert!(
            events.len() == 1 && events[0].1.as_deref() == Some("fixture.an event"),
            "an event quoted in a string was taken: {events:?}"
        );
    }

    /// A Subsystem of crate `fixture` that declares one counter, and a file
    /// of the crate that counts it.
    const COUNTER_REGISTRATION: &str = "impl Subsystem for Fixture {\n    fn register() -> Registration {\n        \
         Registration::new()\n            .counter(\"fixture.a declared counter\")\n    }\n}\n";
    const COUNTED: &str = "fn f() {\n    counted!(\"fixture.a declared counter\");\n}\n";

    #[test]
    fn a_counter_no_registration_declares_fails_d3() {
        let counted = format!("{COUNTED}fn g() {{\n    counted!(\"fixture.a counter nothing declares\", 2);\n}}\n");
        let findings = scan_counters(
            &[src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION), src("crates/fixture/src/count.rs", &counted)],
            "",
        );
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(
            findings[0].contains("crates/fixture/src/count.rs:5")
                && findings[0].contains("fixture.a counter nothing declares"),
            "the finding names the site and the counter: {}",
            findings[0]
        );
    }

    #[test]
    fn a_counter_its_crates_registration_declares_passes_d3() {
        // A literal on a line of its own, a constant of the crate's, and a
        // family a `format!` names at run time, held by its template. A
        // declaration may name its counter by the constant too.
        let registration = "impl Subsystem for Fixture {\n    fn register() -> Registration {\n        \
             Registration::new()\n            .counter(\"fixture.a declared counter\")\n            \
             .counter(levers::BY_ITS_CONSTANT)\n            .counter(\"fixture.walks @hop{hi}\")\n    }\n}\n";
        let levers = "pub const BY_ITS_CONSTANT: &str = \"fixture.a counter named by its constant\";\n";
        let counted = "fn f(hi: usize, n: u64) {\n    counted!(\n        \"fixture.a declared counter\",\n        n\n    );\n    \
             counted!(crate::levers::BY_ITS_CONSTANT);\n    counted!(&format!(\"fixture.walks @hop{hi}\"), n);\n}\n";
        let findings = scan_counters(
            &[
                src("crates/fixture/src/lib.rs", registration),
                src("crates/fixture/src/levers.rs", levers),
                src("crates/fixture/src/count.rs", counted),
            ],
            "",
        );
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn a_counter_only_another_crates_registration_declares_fails_d3() {
        let findings = scan_counters(
            &[
                src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION),
                src("crates/fixture/src/count.rs", COUNTED),
                src("crates/other/src/count.rs", COUNTED),
            ],
            "",
        );
        assert!(
            findings.len() == 1
                && findings[0].contains("crates/other/src/count.rs:2")
                && findings[0].contains("only fixture registers it"),
            "{findings:#?}"
        );
    }

    #[test]
    fn a_counter_declared_and_counted_nowhere_in_its_crate_fails_d3() {
        // Counted nowhere, as a renamed site leaves its old name.
        let findings = scan_counters(&[src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION)], "");
        assert!(
            findings.len() == 1
                && findings[0].contains("crates/fixture/src/lib.rs:4")
                && findings[0].contains("nothing counts"),
            "{findings:#?}"
        );
        // Counted only by another crate, whose own registration must say so.
        let findings = scan_counters(
            &[src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION), src("crates/other/src/count.rs", COUNTED)],
            "",
        );
        assert_eq!(findings.len(), 2, "{findings:#?}");
        assert!(
            findings.iter().any(|f| f.contains("crates/fixture/src/lib.rs:4") && f.contains("only other counts it")),
            "{findings:#?}"
        );
    }

    #[test]
    fn a_declared_counter_only_a_unit_test_counts_fails_d3() {
        // Counted only by a `#[cfg(test)]` fn, under a doc comment and a
        // second attribute, and by a test module: the shipped crate counts
        // neither, so the production declaration names a counter nothing
        // counts, and the test module's counter needs none.
        let counted = "#[cfg(test)]\n/// Kept for a unit test.\n#[allow(dead_code)]\npub(crate) fn touch(&mut self) {\n    \
             counted!(\"fixture.a declared counter\");\n}\n\n#[cfg(test)]\nmod tests {\n    fn t() {\n        \
             counted!(\"fixture.a counter only a test counts\");\n    }\n}\n";
        let findings = scan_counters(
            &[src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION), src("crates/fixture/src/count.rs", counted)],
            "",
        );
        assert!(
            findings.len() == 1
                && findings[0].contains("crates/fixture/src/lib.rs:4")
                && findings[0].contains("nothing counts"),
            "{findings:#?}"
        );
        // A test's attribute holds only what it is on: a field, a statement
        // and a test fn beside the production count leave it a site.
        let beside = "fn f() {\n    let s = S {\n        #[cfg(test)]\n        hook: None,\n        n: 1,\n    };\n    \
             #[cfg(test)]\n    let _ = s.hook;\n    counted!(\"fixture.a declared counter\");\n}\n\n#[cfg(test)]\n\
             fn g(a: [u8; 2]) {\n    let _ = a;\n}\n";
        let findings = scan_counters(
            &[src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION), src("crates/fixture/src/count.rs", beside)],
            "",
        );
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn an_owed_counter_passes_d3_until_its_debt_is_paid_or_its_counter_is_gone() {
        let counted = format!("{COUNTED}fn g() {{\n    counted!(\"fixture.an owed counter\");\n}}\n");
        let sources =
            [src("crates/fixture/src/lib.rs", COUNTER_REGISTRATION), src("crates/fixture/src/count.rs", &counted)];
        let owed = "# a comment\n\n\"fixture.an owed counter\"  L-1 (a session): why it is not declared yet\n";
        let findings = scan_counters(&sources, owed);
        assert!(findings.is_empty(), "{findings:#?}");
        // Declared since: the line must go.
        let paid = COUNTER_REGISTRATION.replace(
            ".counter(\"fixture.a declared counter\")",
            ".counter(\"fixture.a declared counter\")\n            .counter(\"fixture.an owed counter\")",
        );
        let findings = scan_counters(&[src("crates/fixture/src/lib.rs", &paid), sources[1].clone()], owed);
        assert!(
            findings.len() == 1 && findings[0].starts_with("xtask/counters-owed.txt") && findings[0].contains("debt is paid"),
            "{findings:#?}"
        );
        // Counted nowhere: the line must go.
        let findings = scan_counters(&[sources[0].clone(), src("crates/fixture/src/count.rs", COUNTED)], owed);
        assert!(findings.len() == 1 && findings[0].contains("counted nowhere"), "{findings:#?}");
        // An owner that names no ledger unit owes nothing, by its line here.
        let findings = scan_counters(&sources, "\"fixture.an owed counter\"  the throughput session: why\n");
        assert!(
            findings.iter().any(|f| f.starts_with("xtask/counters-owed.txt: line 1") && f.contains("names no ledger unit")),
            "{findings:#?}"
        );
    }

    #[test]
    fn a_counter_named_by_an_expression_or_an_unresolved_constant_fails_d3() {
        let constants = "const TWICE: &str = \"fixture.one\";\nmod a {\n    const TWICE: &'static str = \"fixture.two\";\n}\n";
        for (site, why) in [
            ("counted!(name);", "by an expression"),
            ("counted!(self.name, 2);", "by an expression"),
            ("counted!(levers::MISSING);", "`MISSING`, which no"),
            ("counted!(TWICE);", "`TWICE`, which fixture defines as more than one literal"),
        ] {
            let counted = format!("fn f(name: &'static str) {{\n    {site}\n}}\n");
            let findings = scan_counters(
                &[src("crates/fixture/src/consts.rs", constants), src("crates/fixture/src/count.rs", &counted)],
                "",
            );
            assert!(
                findings.len() == 1 && findings[0].contains("crates/fixture/src/count.rs:2") && findings[0].contains(why),
                "`{site}`: {findings:#?}"
            );
        }
    }

    /// A Subsystem whose one gate's canary is `canary`, written as the
    /// registrations write it.
    fn gated(canary: &str) -> String {
        format!(
            "impl Subsystem for Fixture {{\n    fn register() -> Registration {{\n        Registration::new()\n            \
             .gate(Gate::new(\n                \"a gate\",\n                Canary::new({canary}),\n            ))\n    }}\n}}\n"
        )
    }

    /// A registry holding these entries, by name and gate.
    fn registry(entries: &[(&str, &str)]) -> RegistryNames {
        RegistryNames {
            entries: entries
                .iter()
                .enumerate()
                .map(|(i, (name, gate))| {
                    (name.to_string(), (gate.to_string(), format!("xtask/canaries/fixture.toml:{}", 1 + 10 * i)))
                })
                .collect(),
            refused: BTreeMap::new(),
        }
    }

    #[test]
    fn a_canary_that_names_no_registry_entry_fails_d3() {
        let registry = registry(&[("fixture-an-entry-that-is-written", "G1")]);
        // A name nobody wrote an entry for, and a sentence that describes a
        // change nothing makes: neither is a canary the runner can execute.
        for canary in [
            "\"fixture-an-entry-nobody-wrote\"",
            "\"skip the fsync and assert a crash loses a commit\"",
        ] {
            let findings = scan_canary_names(&[src("crates/fixture/src/lib.rs", &gated(canary))], &registry);
            assert_eq!(findings.len(), 1, "{canary}: {findings:#?}");
            assert!(
                findings[0].contains("crates/fixture/src/lib.rs:6")
                    && findings[0].contains(canary.trim_matches('"'))
                    && findings[0].contains("no entry"),
                "the finding names the site and the canary: {}",
                findings[0]
            );
        }
    }

    #[test]
    fn a_canary_that_names_its_registry_entry_passes_d3() {
        let registry = registry(&[("fixture-an-entry-that-is-written", "D3")]);
        for canary in ["\"fixture-an-entry-that-is-written\"", "\n    \"fixture-an-entry-that-is-written\",\n"] {
            let findings = scan_canary_names(&[src("crates/fixture/src/lib.rs", &gated(canary))], &registry);
            assert!(findings.is_empty(), "{canary}: {findings:#?}");
        }
        // A comment names nothing, and is not held to the registry.
        let noted = format!("{}// Canary::new(\"a sentence in a comment\")\n", gated("\"fixture-an-entry-that-is-written\""));
        assert!(scan_canary_names(&[src("crates/fixture/src/lib.rs", &noted)], &registry).is_empty());
    }

    #[test]
    fn a_subsystem_gates_entry_that_no_canary_names_fails_d3() {
        // An entry for a subsystem's own gate stands for a Canary::new, so
        // one that none names is a canary of no gate. An entry for one of the
        // plan's gates may be named by none: G10's runner, G12's hygiene rule.
        let registry = registry(&[
            ("fixture-an-entry-that-is-written", "D3"),
            ("fixture-a-subsystem-entry-nothing-names", "D3"),
            ("fixture-a-plan-gates-entry", "G12"),
        ]);
        let findings = scan_canary_names(
            &[src("crates/fixture/src/lib.rs", &gated("\"fixture-an-entry-that-is-written\""))],
            &registry,
        );
        assert!(
            findings.len() == 1
                && findings[0].contains("fixture-a-subsystem-entry-nothing-names")
                && findings[0].contains("xtask/canaries/fixture.toml:11"),
            "{findings:#?}"
        );
    }

    #[test]
    fn a_canary_named_twice_or_by_an_expression_or_refused_fails_d3() {
        let mut registry = registry(&[("fixture-an-entry-that-is-written", "D3")]);
        let twice = format!(
            "{}{}",
            gated("\"fixture-an-entry-that-is-written\""),
            gated("\"fixture-an-entry-that-is-written\"").replace("Fixture", "Other")
        );
        let findings = scan_canary_names(&[src("crates/fixture/src/lib.rs", &twice)], &registry);
        assert!(
            findings.len() == 1 && findings[0].contains("crates/fixture/src/lib.rs:15") && findings[0].contains(":6"),
            "one change stood for two canaries: {findings:#?}"
        );
        let findings = scan_canary_names(&[src("crates/fixture/src/lib.rs", &gated("NAME"))], &registry);
        assert!(
            findings.iter().any(|f| f.contains("crates/fixture/src/lib.rs:6") && f.contains("by an expression")),
            "{findings:#?}"
        );
        registry.refused.insert("fixture-a-refused-entry".into(), "it names no test".into());
        let findings =
            scan_canary_names(&[src("crates/fixture/src/lib.rs", &gated("\"fixture-a-refused-entry\""))], &registry);
        assert!(
            findings.iter().any(|f| f.contains("fixture-a-refused-entry") && f.contains("it names no test")),
            "{findings:#?}"
        );
    }
}

// ─── C-dependency purity ────────────────────────────────────────────────────

/// The one-`cc`-invocation rule, keyed on `links` / build-script presence.
///
/// NOT on a `-sys` or `cc` NAME match. The plan records why: `ring` and
/// `crc-fast` match neither pattern, so a name-based gate clears both while
/// appearing to have checked them — a gate that reports on a property it never
/// examined. The first version of this gate was exactly that, and its positive
/// control caught it: a planted `aws-lc-rs` was NOT detected, because cargo
/// rewrites `Cargo.lock` when the gate runs and the name list was all the gate
/// had.
///
/// What it keys on instead, per package:
///
///  - `links = "..."` in its manifest — a binding to a native library;
///  - a `build.rs` that drives a NATIVE TOOLCHAIN (a `cc` / `cmake` /
///    `bindgen` / `pkg-config` build-dependency, or those APIs in its source).
///
/// The second condition was narrower than "has a build script" only after the
/// first run: keying on build-script PRESENCE flagged `bytes`, `quote`, `syn`,
/// `tokio` and four more, all of which ship a pure-Rust `build.rs` that emits
/// cfg flags and touches no C at all. The rule is *one `cc` invocation, no
/// external library, no build-time process* — a Rust build script violates none
/// of it. Eight findings that are all correct-by-the-letter and wrong-by-the-
/// rule is how a gate gets muted, and a muted gate is worse than none.
///
/// Pure-Rust build scripts are COUNTED in the summary rather than ignored, so
/// the narrowing is visible to whoever reads the pass.
///
/// Everything is read from the EXTRACTED SOURCE in the cargo registry cache,
/// which is the same source cargo compiles. A package whose source cannot be
/// found is reported as UNRESOLVED rather than passed: a gate that could not
/// look is not a gate that found nothing.
fn gate_c_deps(root: &Path) -> GateResult {
    // Recorded exceptions, each with the reason it is acceptable. A bare name
    // list decays into "things someone once added"; the reason is what lets a
    // future reader re-decide instead of re-deriving.
    let allowed: BTreeMap<&str, &str> = BTreeMap::from([
        (
            "ring",
            "pre-generated assembly, one `cc`, no cmake/bindgen — the accepted level",
        ),
        ("blake3", "one `cc` for SIMD, no external library"),
        (
            "iana-time-zone-haiku",
            "TARGET-GATED: a dependency of `iana-time-zone` only under \
             `cfg(target_os = \"haiku\")`, so it is compiled for no target Engram \
             builds. It arrives through `chrono`'s `clock` feature, which \
             `arrow-array` enables and the dataset export and import need. On \
             Haiku it would be one `cc` of a C++ shim against the system library.",
        ),
        (
            "wasm-bindgen-shared",
            "TARGET-GATED: reached only through `js-sys`/`wasm-bindgen`, and only for \
             `wasm32-unknown-unknown` — where `iana-time-zone` depends on them (the \
             same `chrono` path as above) and `jsonwebtoken` turns on `ring`'s JS \
             entropy feature — so it is compiled for no target Engram builds. Its \
             `links = \"wasm_bindgen\"` names no native library: it is the crate's \
             guard against two versions in one binary, and no build script compiles \
             or links native code.",
        ),
        (
            "signal-hook",
            "its build script names `cc` only under `extended-siginfo-raw`, one C file \
             for one `cc` invocation — and that feature is not taken: engram-server turns \
             default features off and uses only the flag, so as built here the script \
             compiles nothing. Catching SIGTERM/SIGINT so a stop beacons the audit chain \
             needs a signal handler, which needs `unsafe` the workspace denies.",
        ),
        (
            "libmimalloc-sys",
            "the mimalloc C allocator — a whole external C library, deliberately \
             beyond the one-`cc` rule. The owner-level exception (see \
             engram-server/Cargo.toml): musl's allocator is a single arena, whose \
             lock serialises concurrent allocation-heavy statements; a thread-caching \
             allocator removes that ceiling, and there is no maintained pure-Rust \
             one on a stable toolchain. Linked only into builds for musl: the server \
             binaries (engram-server, portserve), and the benchmark and test binaries \
             that measure the engine in their own process, so the bench pod times the \
             server's allocator (measurements/pod/build-v12-pod.sh refuses one without \
             it); such a build needs a C compiler.",
        ),
    ]);

    let Ok(lock) = fs::read_to_string(root.join("Cargo.lock")) else {
        return GateResult {
            name: "c-deps",
            passed: true,
            scanned: "Cargo.lock absent — nothing resolved yet".into(),
            findings: vec![],
        };
    };

    // (name, version) for every non-workspace package.
    let mut third_party: Vec<(String, String)> = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |key: &str| -> Option<String> {
            block
                .lines()
                .find(|l| l.trim_start().starts_with(&format!("{key} = ")))
                .map(|l| {
                    l.trim()
                        .trim_start_matches(&format!("{key} = "))
                        .trim_matches('"')
                        .to_string()
                })
        };
        let (Some(name), Some(version)) = (field("name"), field("version")) else {
            continue;
        };
        // Workspace members have no `source`; they are ours to police elsewhere.
        if block
            .lines()
            .any(|l| l.trim_start().starts_with("source = "))
        {
            third_party.push((name, version));
        }
    }

    let sources = registry_src_dirs();
    let mut findings = Vec::new();
    let mut unresolved = Vec::new();
    let mut inspected = 0usize;
    let mut pure_rust_build_scripts = 0usize;

    for (name, version) in &third_party {
        let Some(dir) = sources
            .iter()
            .map(|d| d.join(format!("{name}-{version}")))
            .find(|d| d.is_dir())
        else {
            unresolved.push(format!("{name}-{version}"));
            continue;
        };
        inspected += 1;

        let manifest = fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
        let build_rs_path = dir.join("build.rs");
        let has_build_rs = build_rs_path.is_file()
            || manifest
                .lines()
                .any(|l| l.trim_start().starts_with("build = "));
        let build_src = fs::read_to_string(&build_rs_path).ok();

        match classify(&manifest, has_build_rs, build_src.as_deref()) {
            Purity::Clean => continue,
            Purity::PureRustBuildScript => {
                pure_rust_build_scripts += 1;
                continue;
            }
            Purity::Native(why) => {
                if allowed.contains_key(name.as_str()) {
                    continue;
                }
                findings.push(format!(
                    "`{name} {version}` has {why} — the one-`cc` rule allows one `cc` \
                     invocation and no external library, cmake, bindgen or build-time \
                     process. Add it to the allow-list WITH A REASON if it genuinely qualifies"
                ));
            }
        }
    }

    // ── The gate's own canary ───────────────────────────────────────────
    //
    // The first version of this gate keyed on a NAME LIST, and its positive
    // control could not detect a planted violation at all — cargo rewrites
    // Cargo.lock when the gate runs, so the plant never survived to be read.
    // A gate whose failure mode is unreachable by its own test is a gate
    // nobody has watched fail.
    //
    // Embedded fixtures instead: they need no network, no violating
    // dependency in the real graph, and cannot be rewritten out from under
    // the check. Every run proves the classifier still separates the three
    // cases before its verdict on the workspace is believed.
    for (label, expected, manifest, build_rs, src) in [
        (
            "links binding",
            "native",
            "[package]\nname = \"x\"\nlinks = \"z\"\n",
            false,
            None,
        ),
        (
            "cc build-dependency",
            "native",
            "[package]\nname = \"x\"\n[build-dependencies]\ncc = \"1\"\n",
            true,
            None,
        ),
        (
            "cc::Build in the source",
            "native",
            "[package]\nname = \"x\"\n",
            true,
            Some("fn main() { cc::Build::new().file(\"a.c\").compile(\"a\"); }"),
        ),
        (
            "pure-Rust build script",
            "pure",
            "[package]\nname = \"x\"\n",
            true,
            Some("fn main() { println!(\"cargo::rustc-check-cfg=cfg(loom)\"); }"),
        ),
        (
            "no build script at all",
            "clean",
            "[package]\nname = \"x\"\n",
            false,
            None,
        ),
    ] {
        let got = match classify(manifest, build_rs, src) {
            Purity::Native(_) => "native",
            Purity::PureRustBuildScript => "pure",
            Purity::Clean => "clean",
        };
        if got != expected {
            findings.push(format!(
                "SELF-TEST FAILED on `{label}`: expected {expected}, got {got}. The \
                 classifier no longer separates a native dependency from a pure-Rust \
                 build script, so its verdict on the workspace means nothing"
            ));
        }
    }

    // The integrity floor. Unresolved packages are the gate admitting it could
    // not look, which is the one thing it must never render as a pass.
    if !unresolved.is_empty() {
        findings.push(format!(
            "UNRESOLVED: {} package(s) whose extracted source was not found, so their \
             `links`/build-script status is UNKNOWN, not clean: {}",
            unresolved.len(),
            unresolved.join(", "),
        ));
    }

    GateResult {
        name: "c-deps",
        passed: findings.is_empty(),
        scanned: format!(
            "{} third-party package(s), {inspected} inspected for links + native-toolchain \
             build scripts, {pure_rust_build_scripts} pure-Rust build script(s) accepted, \
             {} allow-listed",
            third_party.len(),
            allowed.len(),
        ),
        findings,
    }
}

/// What one package's build surface amounts to.
#[derive(Debug, PartialEq, Eq)]
enum Purity {
    /// No build script, no `links`.
    Clean,
    /// A build script that touches no native toolchain. Accepted, and counted.
    PureRustBuildScript,
    /// A native library binding or a native-toolchain build script.
    Native(String),
}

/// The one-`cc` rule, over one package's manifest and build script.
///
/// Pure, so the gate can run it against embedded fixtures as well as against
/// the registry — the same shape as `scan_d3`. A gate that cannot be pointed at
/// a known violation is a gate nobody has watched fail.
fn classify(manifest: &str, has_build_rs: bool, build_src: Option<&str>) -> Purity {
    let links = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("links = "))
        .map(|l| {
            l.trim()
                .trim_start_matches("links = ")
                .trim_matches('"')
                .to_string()
        });

    // Two independent signals, because either alone can be absent: a crate may
    // declare `cc` and drive it through a helper, or vendor the invocation
    // inline with no build-dependency at all.
    const TOOLCHAIN: [&str; 4] = ["cc", "cmake", "bindgen", "pkg-config"];
    let declares = manifest
        .split("[build-dependencies]")
        .nth(1)
        .map(|section| {
            section
                .lines()
                .take_while(|l| !l.trim_start().starts_with('['))
                .any(|l| {
                    let key = l.split(['=', '.']).next().unwrap_or("").trim();
                    TOOLCHAIN.contains(&key)
                })
        })
        .unwrap_or(false);
    let uses = build_src
        .map(|src| {
            src.contains("cc::Build") || src.contains("cmake::") || src.contains("bindgen::")
        })
        .unwrap_or(false);
    let native_toolchain = has_build_rs && (declares || uses);

    match (links, native_toolchain, has_build_rs) {
        (Some(l), true, _) => Purity::Native(format!(
            "links = \"{l}\" AND a native-toolchain build script"
        )),
        (Some(l), false, _) => Purity::Native(format!("links = \"{l}\"")),
        (None, true, _) => Purity::Native("a build script that drives a native toolchain".into()),
        (None, false, true) => Purity::PureRustBuildScript,
        (None, false, false) => Purity::Clean,
    }
}

/// Every directory holding extracted package sources for this gate to read.
///
/// # Why this takes an override
///
/// The registry cache is populated as a SIDE EFFECT of building: cargo extracts
/// a crate when something compiles against it. That makes the gate's reach a
/// property of the host rather than of the lock file — on Linux, every
/// `windows-*` and `wasi` package in `Cargo.lock` is never built, so it is
/// never extracted, and the gate correctly reports it UNRESOLVED rather than
/// clean. Twenty-one of thirty-nine packages, on a runner that had just built
/// the whole workspace.
///
/// `ENGRAM_CDEPS_SRC_DIRS` (a path-separated list) is how a caller supplies
/// every package deterministically — `cargo vendor --versioned-dirs` produces
/// exactly this layout for the FULL lock file, every target, no build required.
/// The override is additive: it never hides what the local cache holds.
fn registry_src_dirs() -> Vec<PathBuf> {
    let mut extra: Vec<PathBuf> = std::env::var_os("ENGRAM_CDEPS_SRC_DIRS")
        .map(|v| std::env::split_paths(&v).filter(|p| p.is_dir()).collect())
        .unwrap_or_default();
    extra.extend(registry_cache_dirs());
    extra
}

/// Every `registry/src/<index>/` directory cargo may have extracted into.
fn registry_cache_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join(".cargo")))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    let Some(home) = home else { return Vec::new() };
    let src = home.join("registry").join("src");
    let Ok(entries) = fs::read_dir(&src) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect()
}

// ─── MSRV ───────────────────────────────────────────────────────────────────

/// Every member must inherit the workspace MSRV, and it must be declared.
///
/// Risk C11: `rust-version` is advisory in most build paths, so a member that
/// quietly declares its own — or none — breaks for whoever pinned the minimum,
/// and breaks late. Inheriting keeps one value in one place; this gate is what
/// makes "inherits" true rather than customary.
fn gate_msrv(root: &Path) -> GateResult {
    let ws = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    let declared = ws
        .lines()
        .find(|l| l.trim_start().starts_with("rust-version"))
        .and_then(|l| l.split('=').nth(1))
        .map(|v| v.trim().trim_matches('"').to_string());

    let mut findings = Vec::new();
    let Some(declared) = declared else {
        return GateResult {
            name: "msrv",
            passed: false,
            scanned: "workspace Cargo.toml".into(),
            findings: vec!["the workspace declares no `rust-version`".into()],
        };
    };

    let manifests = member_manifests(root);
    for m in &manifests {
        if m == &root.join("Cargo.toml") {
            continue;
        }
        let Ok(text) = fs::read_to_string(m) else {
            continue;
        };
        let rel = m.strip_prefix(root).unwrap_or(m).display().to_string();
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("rust-version"));
        match line {
            None => findings.push(format!("{rel}: declares no `rust-version`")),
            Some(l) if !l.contains("workspace") => findings.push(format!(
                "{rel}: declares its own `rust-version` instead of inheriting \
                 (`rust-version.workspace = true`) — two values drift, and the drift \
                 surfaces only on the toolchain nobody develops on"
            )),
            Some(_) => {}
        }
    }

    if manifests.len() < 2 {
        findings.push(format!(
            "SCANNED {} manifest(s) — too few to be a workspace check; the walk is broken",
            manifests.len()
        ));
    }

    GateResult {
        name: "msrv",
        passed: findings.is_empty(),
        scanned: format!(
            "declared {declared}, {} member manifest(s)",
            manifests.len()
        ),
        findings,
    }
}

// ─── Determinism ────────────────────────────────────────────────────────────

/// Run the determinism test binary twice and require identical output.
///
/// The check itself lives in `crates/engram-runtime/tests/determinism.rs`,
/// which prints the trace digest for a fixed seed. This gate runs it in two
/// separate PROCESSES: a same-process repeat would not catch anything seeded
/// per process, which is exactly how `RandomState` breaks reproducibility.
fn gate_determinism(root: &Path) -> GateResult {
    if let Err(why) = pinned_cargo(&gate_cargo()) {
        return GateResult {
            name: "determinism",
            passed: false,
            scanned: "seed 424242, not run".into(),
            findings: vec![why],
        };
    }
    let run = |ord: &str| -> Option<String> {
        let out = pinned_cargo(&gate_cargo())
            .ok()?
            .args([
                "test",
                "-p",
                "engram-runtime",
                "--test",
                "determinism",
                "--",
                "--nocapture",
            ])
            .env("ENGRAM_SEED", "424242")
            .env("ENGRAM_RUN", ord)
            .current_dir(root)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        text.lines()
            .find(|l| l.starts_with("DIGEST "))
            .map(|l| l.trim_start_matches("DIGEST ").trim().to_string())
    };

    let a = run("a");
    let b = run("b");

    match (a, b) {
        (Some(a), Some(b)) if a == b => GateResult {
            name: "determinism",
            passed: true,
            scanned: format!("seed 424242, two processes, digest {a}"),
            findings: vec![],
        },
        (Some(a), Some(b)) => GateResult {
            name: "determinism",
            passed: false,
            scanned: "seed 424242, two processes".into(),
            findings: vec![format!(
                "DIVERGED: {a} != {b}. One seed produced two runs — look for HashMap \
                 iteration, a direct clock read, float reduction order, or a dependency \
                 that spawns its own threads"
            )],
        },
        _ => GateResult {
            name: "determinism",
            passed: false,
            scanned: "seed 424242".into(),
            findings: vec![
                "the determinism test printed no DIGEST line. A gate that could not read \
                 its own measurement must FAIL: reporting a pass here would be certifying \
                 determinism it never observed"
                    .into(),
            ],
        },
    }
}

// ─── Hygiene ────────────────────────────────────────────────────────────────

/// See `hygiene.rs`: the seals compiled in both directions, the seeded key
/// generator's fence, and the file-writer register.
fn gate_hygiene(root: &Path) -> GateResult {
    hygiene::gate(root)
}
