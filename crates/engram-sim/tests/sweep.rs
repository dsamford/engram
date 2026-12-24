#![allow(non_snake_case)]
//! The sweep, run in CI at a small seed count. The NIGHTLY lane runs the same
//! function at a large one — same code, one env var, so the nightly cannot
//! drift from what CI verifies.

use engram_sim::{SweepFailure, run_seed, sweep};

fn seed_count() -> u64 {
    std::env::var("ENGRAM_SWEEP_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(48)
}

#[test]
fn the_sweep_passes_and_the_coverage_floor_holds() {
    match sweep(1, seed_count()) {
        Ok(report) => {
            assert!(report.seeds >= 1);
            // The floor held; say what it covered so the pass is inspectable.
            println!(
                "SWEEP ok: {} seeds, {} events covered",
                report.seeds,
                report.hit.len()
            );
            for u in &report.undeclared {
                println!("  undeclared (outside the floor): {u}");
            }
        }
        Err(SweepFailure::SeedViolations(v)) => {
            for (seed, cfg, violations) in &v {
                eprintln!("SEED={seed} config={cfg:?}");
                for x in violations {
                    eprintln!("  {x}");
                }
            }
            panic!(
                "{} seed(s) violated invariants — each line above is a repro",
                v.len()
            );
        }
        Err(SweepFailure::CoverageFloor { never_fired }) => {
            panic!(
                "COVERAGE FLOOR: {} declared event(s) never fired across the sweep: {:?}. \
                 A state never reached is a claim never tested.",
                never_fired.len(),
                never_fired
            );
        }
    }
}

// ─── Every event a swept crate fires is held to the floor, or owed ─────────
//
// The floor asks only after DECLARED events. An event fired in the source and
// declared by no Registration the sweep reads was outside it for good: R1's
// eight security events, the BEGIN asOf gate's and M24's went unregistered so,
// and the sweep said nothing, because nothing told it they existed. This reads
// the source: every literal `sometimes!("…")` in a swept crate's `src` is in
// `declared_events()`, or owed in xtask/sometimes-owed.txt, which `cargo xtask
// d3` also reads, and which owes exactly the events `OWED` pins, so it only
// shrinks.

/// The crates whose Subsystems `declared_events()` reads.
const SWEPT: &[&str] = &[
    "engram-audit",
    "engram-authz",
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
    "engram-runtime",
    "engram-store",
];

/// The crates with a Subsystem nothing sweeps: why, the test of the crate's
/// own that stands for the sweep's floor, and the declared events that test
/// cannot fire, each with the file, from the crate's root, of the unit test
/// that fires it instead. `cargo xtask d3` holds their events to a
/// declaration in their own crate's Subsystem; firing is another matter,
/// which the sweep cannot ask of a crate it does not link. So each names the
/// test, in its own `tests`, that drives its Subsystem's events under a trace
/// and fails on a declared event that never fired. That test's run, in its
/// crate's suite, is what holds the events to firing.
///
/// [`every_crate_outside_the_sweep_names_the_test_its_events_fire_in`] reads
/// the test's text; it does not run it. It holds that the file is there and
/// defines the test, reads the Subsystem's declared events, fires under a
/// trace and asserts that a coverage's `never_fired` is empty, and that each
/// event the test leaves to another file is named in the test and is fired
/// under a trace in that file. That is the test's shape, not the reach of its
/// assertions: a coverage taken over fewer events than the Subsystem
/// declares has the same shape, and only a reading of the test finds it.
///
/// A crate with a Subsystem of its own for each of two parts is listed once
/// for each, with that Subsystem's floor test: engram-server's administration
/// and its own paths (ledger L-1774).
const UNSWEPT: &[Unswept] = &[
    (
        "engram-bao",
        "an OpenBao client: its states are a live service's, driven by its mock and end-to-end tests",
        "every_openbao_event_is_declared_and_fires",
        &[],
    ),
    (
        "engram-capi",
        "the C ABI over the library: a foreign caller's states, driven by its own tests",
        "the_c_abi_registers_all_four_things",
        // No export of a shipped build panics. The one that does is built
        // only for the crate's own unit tests, so only they can fire this.
        &[(
            "capi.a panic was caught at the boundary",
            "src/ffi/a_panic_inside_a_call_returns_a_code_and_breaks_only_its_object.rs",
        )],
    ),
    (
        "engram-oidc",
        "an identity provider's client: its states are a live provider's, driven by its mock tests",
        "every_oidc_event_is_declared_and_fires",
        &[],
    ),
    (
        "engram-server",
        "the server adapter: threads, sockets and clocks the deterministic sweep does not run",
        "every_administrative_event_is_declared_and_fires",
        &[],
    ),
    (
        "engram-server",
        "the server's own paths: its connections, TLS, at-rest checks and backups, on the threads it starts",
        "every_server_event_is_declared_and_fires",
        &[],
    ),
];

/// A crate outside the sweep, as [`UNSWEPT`] lists it: its name, why, its
/// floor test, and each event that test leaves to another file, with the
/// file.
type Unswept = (&'static str, &'static str, &'static str, &'static [(&'static str, &'static str)]);

/// The events xtask/sometimes-owed.txt owes, pinned by name. A debt paid comes
/// off this list as its line comes off the file, so its slack is never spent
/// on another; a new event is declared in its Subsystem with a scenario that
/// fires it, and is not added here.
const OWED: &[&str] = &[
    "graph.membership folded by a reader past the cap",
    "store.a seal landed inside a span copy-out",
    "store.compaction carried over a segment sealed meanwhile",
];

/// The ratchet over the owed list: it owes exactly what [`OWED`] pins. A count
/// would not do — a debt paid with the bound left where it was is room for a
/// new one, and a new debt in a paid one's place keeps the count.
fn owed_ratchet(owed: &std::collections::BTreeSet<String>) -> Result<(), String> {
    let pinned = pinned();
    let new: Vec<&String> = owed.difference(&pinned).collect();
    if !new.is_empty() {
        return Err(format!(
            "xtask/sometimes-owed.txt owes {new:?}, which OWED does not pin: a new event is declared in its \
             Subsystem with a scenario that fires it, not owed"
        ));
    }
    let paid: Vec<&String> = pinned.difference(owed).collect();
    if !paid.is_empty() {
        return Err(format!(
            "{paid:?} is owed no longer: take it off OWED too, so the list only shrinks and nothing takes its place"
        ));
    }
    Ok(())
}

fn pinned() -> std::collections::BTreeSet<String> {
    OWED.iter().map(|e| e.to_string()).collect()
}

fn workspace() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `.rs` file under `dir`, as (its path from `root`, its text).
fn rust_sources(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_sources(root, &p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let text = std::fs::read_to_string(&p).expect("a source file reads");
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string().replace('\\', "/");
            out.push((rel, text));
        }
    }
}

/// Each literal `sometimes!("…")` outside a `//` comment, with its line.
fn fired_events(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("sometimes!(") {
        let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
        if text[line_start..at].contains("//") {
            continue;
        }
        let rest = text[at + "sometimes!(".len()..].trim_start();
        let Some(body) = rest.strip_prefix('"') else { continue };
        let mut name = String::new();
        let mut chars = body.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => name.extend(chars.next()),
                c => name.push(c),
            }
        }
        out.push((text[..at].matches('\n').count() + 1, name));
    }
    out
}

/// The owed events, by name.
fn owed_events(root: &std::path::Path) -> std::collections::BTreeSet<String> {
    let text = std::fs::read_to_string(root.join("xtask/sometimes-owed.txt")).expect("the owed list reads");
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let rest = l.strip_prefix('"').unwrap_or_else(|| panic!("an owed line opens with its event: {l}"));
            let close = rest.find('"').unwrap_or_else(|| panic!("an owed line closes its event: {l}"));
            rest[..close].to_string()
        })
        .collect()
}

#[test]
fn every_sometimes_event_a_swept_crate_fires_is_declared_or_owed() {
    use std::collections::BTreeSet;

    let root = workspace();
    // Every crate with a Subsystem is swept or listed unswept with why, so a
    // new crate's events cannot fall between the two lists.
    let mut with_subsystem = BTreeSet::new();
    for e in std::fs::read_dir(root.join("crates")).expect("crates/").flatten() {
        let mut files = Vec::new();
        rust_sources(&root, &e.path().join("src"), &mut files);
        // Split, so `cargo xtask d3` does not count this file a fixture.
        if files.iter().any(|(_, t)| t.contains(concat!("impl Subsystem", " for "))) {
            with_subsystem.insert(e.file_name().to_string_lossy().to_string());
        }
    }
    let listed: BTreeSet<String> =
        SWEPT.iter().map(|c| c.to_string()).chain(UNSWEPT.iter().map(|(c, _, _, _)| c.to_string())).collect();
    assert_eq!(
        with_subsystem, listed,
        "a crate with a Subsystem is in neither SWEPT nor UNSWEPT, or a listed crate has none"
    );

    let declared: BTreeSet<String> = engram_sim::declared_events().iter().map(|e| e.0.to_string()).collect();
    let owed = owed_events(&root);
    let mut fired = BTreeSet::new();
    let mut missing = Vec::new();
    for krate in SWEPT {
        let mut files = Vec::new();
        rust_sources(&root, &root.join("crates").join(krate).join("src"), &mut files);
        assert!(!files.is_empty(), "{krate}: no source read — the walk is broken");
        for (path, text) in &files {
            for (line, name) in fired_events(text) {
                if !declared.contains(&name) && !owed.contains(&name) {
                    missing.push(format!("{path}:{line}: \"{name}\""));
                }
                fired.insert(name);
            }
        }
    }
    assert!(fired.len() > 100, "only {} events read from the swept crates — the scan is broken", fired.len());
    assert!(
        missing.is_empty(),
        "{} sometimes! event(s) a swept crate fires are declared by no Registration the sweep reads, \
         and owed nowhere — declare each in its Subsystem with a scenario that fires it:\n{}",
        missing.len(),
        missing.join("\n")
    );
    for name in &owed {
        assert!(
            !declared.contains(name),
            "\"{name}\" is declared now: remove it from xtask/sometimes-owed.txt, and from OWED"
        );
    }
    if let Err(e) = owed_ratchet(&owed) {
        panic!("{e}");
    }
}

/// Why `text`, the file `crates/<krate>/tests/<test>.rs` — `None` when there
/// is no such file — does not stand for the sweep's floor for `krate`: it
/// does not define the test, read the declared events, trace anything, or
/// assert a coverage that fails on a declared event that never fired; or an
/// event it leaves to another file, given in `elsewhere` as (the event, that
/// file's path from the crate's root, its text or `None`), is not named in
/// it, or is not fired under a trace there. `None` when there is no such
/// lack. Only the text's shape is read, not how far its assertions reach:
/// see [`UNSWEPT`].
fn not_a_floor(
    krate: &str,
    test: &str,
    text: Option<&str>,
    elsewhere: &[(&str, &str, Option<&str>)],
) -> Option<String> {
    let path = format!("crates/{krate}/tests/{test}.rs");
    let Some(text) = text else {
        return Some(format!("{path}, the test {krate} names for its events' firing, does not exist"));
    };
    let mut lacks: Vec<String> = [
        (format!("fn {test}()"), format!("defines no `fn {test}()`")),
        ("sometimes_events()".to_string(), "reads no Subsystem's declared events (`sometimes_events()`)".to_string()),
        ("with_trace(".to_string(), "fires nothing under a trace (`with_trace(`)".to_string()),
        (
            "never_fired.is_empty()".to_string(),
            "asserts no coverage that fails on a declared event that never fired (`never_fired.is_empty()`)"
                .to_string(),
        ),
    ]
    .into_iter()
    .filter(|(needle, _)| !text.contains(needle.as_str()))
    .map(|(_, why)| why)
    .collect();
    // An event the test leaves out of its coverage is one it says it leaves
    // out, by name, and the file it is left to fires it under a trace and
    // reads what fired.
    for (event, file, held) in elsewhere {
        let literal = format!("\"{event}\"");
        if !text.contains(&literal) {
            lacks.push(format!("does not name `{event}`, which it leaves to crates/{krate}/{file}"));
        }
        match held {
            None => lacks.push(format!("leaves `{event}` to crates/{krate}/{file}, which does not exist")),
            Some(held) if [literal.as_str(), "with_trace(", "sometimes_hit()"].iter().any(|n| !held.contains(n)) => {
                lacks.push(format!(
                    "leaves `{event}` to crates/{krate}/{file}, which does not fire it under a trace and read what \
                     fired (`with_trace(`, `sometimes_hit()` and the event's name)"
                ));
            }
            Some(_) => {}
        }
    }
    (!lacks.is_empty()).then(|| format!("{path}, the test {krate} names for its events' firing, {}", lacks.join(", ")))
}

#[test]
fn every_crate_outside_the_sweep_names_the_test_its_events_fire_in() {
    let root = workspace();
    let findings: Vec<String> = UNSWEPT
        .iter()
        .filter_map(|(krate, _, test, elsewhere)| {
            let dir = root.join("crates").join(krate);
            let read = |path: std::path::PathBuf| std::fs::read_to_string(path).ok();
            let held: Vec<(&str, &str, Option<String>)> =
                elsewhere.iter().map(|(event, file)| (*event, *file, read(dir.join(file)))).collect();
            let held: Vec<(&str, &str, Option<&str>)> = held.iter().map(|(e, f, t)| (*e, *f, t.as_deref())).collect();
            not_a_floor(krate, test, read(dir.join("tests").join(format!("{test}.rs"))).as_deref(), &held)
        })
        .collect();
    assert!(
        findings.is_empty(),
        "a crate outside the sweep has no test that holds its events to firing, so nothing ever asks that they \
         fire:\n{}",
        findings.join("\n")
    );
}

#[test]
fn a_floor_test_that_is_gone_or_traces_nothing_fails_the_ratchet() {
    let floor = "#[test]\nfn the_floor() {\n    let registration = register::<Fixture>();\n    \
                 let ((), trace) = with_trace(|| fire());\n    \
                 let coverage = coverage(registration.sometimes_events(), [&trace]);\n    \
                 assert!(coverage.never_fired.is_empty(), \"{:?}\", coverage.never_fired);\n}\n";
    assert_eq!(
        not_a_floor("engram-fixture", "the_floor", Some(floor), &[]),
        None,
        "the control: a floor test is taken"
    );
    let gone = not_a_floor("engram-fixture", "the_floor", None, &[]);
    assert!(
        gone.as_ref().is_some_and(|f| f.contains("does not exist")),
        "a floor test that is gone was taken: {gone:?}"
    );
    for (cut, named) in [
        ("fn the_floor()", "defines no `fn the_floor()`"),
        ("sometimes_events()", "reads no Subsystem's declared events"),
        ("with_trace(", "fires nothing under a trace"),
        // The one regression the check is for: the test still traces, and
        // no longer fails on a declared event that never fired.
        ("never_fired.is_empty()", "asserts no coverage that fails on a declared event that never fired"),
    ] {
        let without = floor.replace(cut, "elsewhere");
        let refused = not_a_floor("engram-fixture", "the_floor", Some(&without), &[]);
        assert!(
            refused.as_ref().is_some_and(|f| f.contains(named)),
            "a floor test without `{cut}` was taken, or refused for another reason: {refused:?}"
        );
    }
}

#[test]
fn an_event_a_floor_test_leaves_to_another_file_is_named_there_and_fires_there() {
    const EVENT: &str = "fixture.a state only a unit test reaches";
    const FILE: &str = "src/the_unit_test.rs";
    let floor = "#[test]\nfn the_floor() {\n    let registration = register::<Fixture>();\n    \
                 let ((), trace) = with_trace(|| fire());\n    \
                 let here = registration.sometimes_events().iter().filter(|e| e.0 != \
                 \"fixture.a state only a unit test reaches\");\n    \
                 assert!(coverage(here, [&trace]).never_fired.is_empty());\n}\n";
    let held = "#[test]\nfn the_unit_test() {\n    let ((), trace) = with_trace(|| reach());\n    \
                assert!(trace.sometimes_hit().contains(\"fixture.a state only a unit test reaches\"));\n}\n";
    let literal = format!("\"{EVENT}\"");
    assert_eq!(
        not_a_floor("engram-fixture", "the_floor", Some(floor), &[(EVENT, FILE, Some(held))]),
        None,
        "the control: a floor test that names the event it leaves, to a file that fires it, is taken"
    );

    // The floor test no longer says it leaves the event out: what it filters
    // out is something else, or nothing.
    let unnamed = floor.replace(&literal, "\"fixture.another\"");
    let refused = not_a_floor("engram-fixture", "the_floor", Some(&unnamed), &[(EVENT, FILE, Some(held))]);
    assert!(
        refused.as_ref().is_some_and(|f| f.contains("does not name") && f.contains(EVENT)),
        "a floor test that does not name the event it leaves was taken: {refused:?}"
    );
    // The file it is left to is gone, or does not fire it under a trace.
    let gone = not_a_floor("engram-fixture", "the_floor", Some(floor), &[(EVENT, FILE, None)]);
    assert!(
        gone.as_ref().is_some_and(|f| f.contains(FILE) && f.contains("does not exist")),
        "an event left to a file that is gone was taken: {gone:?}"
    );
    for cut in [literal.as_str(), "with_trace(", "sometimes_hit()"] {
        let without = held.replace(cut, "elsewhere");
        let refused = not_a_floor("engram-fixture", "the_floor", Some(floor), &[(EVENT, FILE, Some(&without))]);
        assert!(
            refused.as_ref().is_some_and(|f| f.contains(FILE) && f.contains("does not fire it under a trace")),
            "an event left to a file without `{cut}` was taken, or refused for another reason: {refused:?}"
        );
    }
}

#[test]
fn a_debt_paid_and_left_pinned_fails_the_ratchet() {
    let mut owed = pinned();
    let paid = owed.pop_first().expect("something is owed");
    let e = owed_ratchet(&owed).expect_err("a debt paid and still pinned left room for a new one");
    assert!(e.contains(&paid), "the refusal names the debt paid: {e}");
}

#[test]
fn a_new_debt_in_a_paid_ones_place_fails_the_ratchet() {
    let mut owed = pinned();
    owed.pop_first();
    owed.insert("fixture.an event owed instead of declared".into());
    let e = owed_ratchet(&owed).expect_err("a new debt took a paid one's place");
    assert!(e.contains("fixture.an event owed instead of declared"), "the refusal names the new debt: {e}");
}

#[test]
fn one_seed_is_reproducible() {
    // The property that turns a failure into a repro: the same seed yields the
    // same trace digest, twice, including the workload's own randomness.
    let a = run_seed(424_242);
    let b = run_seed(424_242);
    assert!(
        a.violations.is_empty(),
        "seed 424242 must be clean: {:?}",
        a.violations
    );
    assert_eq!(
        a.trace.digest(),
        b.trace.digest(),
        "one seed produced two different runs"
    );
}

#[test]
fn a_violating_store_is_CAUGHT_by_the_invariants() {
    // The harness's own positive control, run every time: a tampered log must
    // fail verification through the same code path the sweep uses. A harness
    // whose invariants cannot fail is a sweep that measures nothing.
    let report = run_seed(7);
    assert!(report.violations.is_empty(), "seed 7 itself must be clean: {:?}", report.violations);
    // Tamper directly through the public surface the sweep checks.
    let store = engram_store::Store::new();
    let p = engram_key::KeyPrefix {
        realm: engram_key::Realm(1),
        namespace: engram_key::Namespace(1),
        kind: engram_key::Kind::NODE,
        partition: engram_key::Partition(1),
    };
    store
        .put(&p, b"k", engram_store::StoredValue::Plain(vec![1]))
        .expect("w");
    let mut entries = store.log_tail(0);
    entries[0].payload[0] ^= 1;
    assert!(
        !matches!(
            engram_log::CommitLog::verify_entries(&entries),
            engram_log::ChainVerify::Intact { .. }
        ),
        "the invariant the sweep relies on cannot detect a tampered log",
    );
}

// ─── The sweep's own failure branches, fed unhealthy input on purpose ──────
//
// On a healthy corpus none of these branches execute, so canaries that
// disabled them came back NOT DETECTED. `sweep_runs` exists so these tests can
// hand the decision logic fabricated failures — the unhealthy input its
// enforcement is FOR.

use engram_observe::{SometimesEvent, with_trace};
use engram_sim::{Config, RunReport, sweep_runs};

fn clean_report(seed: u64) -> RunReport {
    let ((), trace) = with_trace(|| {
        engram_observe::sometimes!("fixture.event", true);
    });
    RunReport {
        seed,
        config: Config::derive(seed),
        trace,
        violations: vec![],
    }
}

#[test]
fn a_seed_violation_FAILS_the_sweep() {
    let out = sweep_runs(
        0,
        2,
        |seed| {
            let mut r = clean_report(seed);
            if seed == 1 {
                r.violations.push("fabricated invariant break".into());
            }
            r
        },
        &[SometimesEvent("fixture.event")],
    );
    match out {
        Err(SweepFailure::SeedViolations(v)) => {
            assert_eq!(v.len(), 1);
            assert_eq!(v[0].0, 1, "the failing seed must be named");
        }
        other => panic!("a violating seed must fail the sweep, got {other:?}"),
    }
}

#[test]
fn a_TRACE_violation_fails_the_sweep_like_any_other() {
    // An `unreachable!` reached inside a run is a seed failure even when the
    // runner's own violation list is empty — the merge lives in the sweep so
    // this is testable, and so a runner cannot forget it.
    let out = sweep_runs(
        0,
        1,
        |seed| {
            let ((), trace) = with_trace(|| {
                engram_observe::sometimes!("fixture.event", true);
                engram_observe::unreachable_hit!("fixture.impossible state");
            });
            RunReport {
                seed,
                config: Config::derive(seed),
                trace,
                violations: vec![],
            }
        },
        &[SometimesEvent("fixture.event")],
    );
    match out {
        Err(SweepFailure::SeedViolations(v)) => {
            assert!(
                v[0].2[0].contains("fixture.impossible state"),
                "the violation must be named: {:?}",
                v[0].2
            );
        }
        other => panic!("a trace violation must fail the sweep, got {other:?}"),
    }
}

#[test]
fn a_declared_event_that_never_fires_FAILS_the_sweep() {
    let out = sweep_runs(
        0,
        3,
        clean_report,
        &[
            SometimesEvent("fixture.event"),
            SometimesEvent("fixture.never-fired"),
        ],
    );
    match out {
        Err(SweepFailure::CoverageFloor { never_fired }) => {
            assert_eq!(never_fired, vec!["fixture.never-fired".to_string()]);
        }
        other => panic!("the floor must fail on a gap, got {other:?}"),
    }
}
