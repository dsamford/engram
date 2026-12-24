//! Measures what engram SENDS for each vendored openCypher TCK scenario that
//! expects an error, against the error type the TCK expects, strictly; and
//! asserts nothing of it but that something was measured. Run with
//! `cargo test -p engram-tck --test strict_errors -- --nocapture`.
//!
//! The baseline (`tests/baseline.rs`) passes an error scenario on any error
//! at all. Here each is read for the status code a Bolt client is sent:
//! `Neo.ClientError.Statement.SyntaxError` for a statement that does not
//! parse, as the server answers one, and otherwise the code
//! `engram_bolt::statement_failure_code` answers the engine's error with,
//! the one place the server decides it. That code is compared with the
//! TCK type's Neo4j code ([`MAPPING`]); a type the table does not hold is a
//! group of its own, which no code matches. What the server's handler
//! refuses before the engine runs (a parameter a statement names and was
//! not sent, what authorization or the limits refuse) is not modelled: the
//! statement is run, and what the engine answers is what is read.
//!
//! Printed, as counts: the error scenarios, those evaluated and those
//! skipped, with why; how many pass strictly, overall and by the TCK's type;
//! the split by the phase the TCK expects the error at, and whether engram
//! refused at the parse or as the statement ran; the mismatches grouped by
//! the code expected and the code sent, each with up to three scenarios;
//! and the scenarios whose query succeeded, by the type expected. Then one
//! probe: whether `MATCH (n:L $m) RETURN n` with `m = {k: 1}` is accepted,
//! or refused and with which code.
//!
//! The scenarios run as the baseline's do: each on the harness's own
//! `fresh_graph`, its setup and parameters read as `run_scenario` reads
//! them, on a thread of its own, a hang past five seconds a skip.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_expression};
use engram_graph::run_stmt;
use engram_tck::{Scenario, fresh_graph, is_error_assertion, parse_feature};

/// What a statement that does not parse is answered with.
const SYNTAX_ERROR: &str = "Neo.ClientError.Statement.SyntaxError";

/// The TCK's error types and the Neo4j status code each is sent as.
const MAPPING: [(&str, &str); 6] = [
    ("SyntaxError", "Neo.ClientError.Statement.SyntaxError"),
    ("SemanticError", "Neo.ClientError.Statement.SemanticError"),
    ("TypeError", "Neo.ClientError.Statement.TypeError"),
    ("ArgumentError", "Neo.ClientError.Statement.ArgumentError"),
    ("EntityNotFound", "Neo.ClientError.Statement.EntityNotFound"),
    ("ConstraintValidationFailed", "Neo.ClientError.Schema.ConstraintValidationFailed"),
];

/// The code a TCK error type is sent as, if the table holds one.
fn mapped(kind: &str) -> Option<&'static str> {
    MAPPING.iter().find(|(k, _)| *k == kind).map(|(_, code)| *code)
}

/// The error a scenario expects: the TCK's type, and the phase it is raised
/// at (`compile time`, `runtime` or `any time`).
struct Expectation {
    kind: String,
    phase: String,
}

/// `t`, an error assertion's text (`a SyntaxError should be raised at
/// compile time: VariableAlreadyBound`), read.
fn expectation(t: &str) -> Expectation {
    let rest = t.strip_prefix("an ").or_else(|| t.strip_prefix("a ")).unwrap_or(t);
    let kind = rest.split_whitespace().next().unwrap_or("?").to_string();
    let phase = rest
        .split_once("should be raised at ")
        .map(|(_, at)| at.split(':').next().unwrap_or(at).trim().to_string())
        .unwrap_or_else(|| "unstated".into());
    Expectation { kind, phase }
}

/// What engram did with an error scenario's query it evaluated.
enum Answer {
    /// Refused, with the code a client is sent, at the parse or as it ran.
    Refused { code: &'static str, at_parse: bool },
    /// Succeeded where an error was expected.
    Succeeded,
}

/// The scenario's steps walked as the harness's `run_scenario` walks them,
/// up to its error assertion, and its query answered as the server answers
/// it; or why it was not evaluated.
fn evaluate(sc: &Scenario) -> Result<Answer, String> {
    if sc.outline {
        return Err("scenario outline (Examples not expanded yet)".into());
    }
    let graph = fresh_graph();
    let mut text: Option<String> = None;
    let mut params: BTreeMap<String, Value> = BTreeMap::new();
    for step in &sc.steps {
        let t = &step.text;
        if t == "an empty graph" || t == "any graph" {
            // The fresh graph is empty, and "any graph" is one the query's
            // answer does not depend on.
        } else if t.starts_with("having executed") {
            let Some(setup) = &step.doc else {
                return Err("having-executed step had no query".into());
            };
            let Ok(stmt) = parse_any(setup) else {
                return Err("setup parse failed".into());
            };
            if run_stmt(&graph, &stmt, params.clone()).is_err() {
                return Err("setup failed".into());
            }
        } else if t.starts_with("parameters are") {
            let Some(rows) = &step.table else {
                return Err("parameters step without a table".into());
            };
            for row in rows {
                if row.len() != 2 {
                    return Err("unexpected parameters table shape".into());
                }
                let Ok(expr) = parse_expression(&row[1]) else {
                    return Err("param value".into());
                };
                let Ok(v) = engram_cypher::eval(&expr, &engram_cypher::Scope::default()) else {
                    return Err("param eval".into());
                };
                params.insert(row[0].clone(), v);
            }
        } else if t.starts_with("executing query") || t.starts_with("executing control query") {
            text = step.doc.clone();
        } else if is_error_assertion(t) {
            let Some(src) = &text else {
                return Err("error assertion with no query".into());
            };
            let Ok(stmt) = parse_any(src) else {
                return Ok(Answer::Refused { code: SYNTAX_ERROR, at_parse: true });
            };
            return Ok(match run_stmt(&graph, &stmt, params) {
                Ok(_) => Answer::Succeeded,
                Err(e) => Answer::Refused { code: engram_bolt::statement_failure_code(&e, &stmt), at_parse: false },
            });
        } else if t.starts_with("the result should be") {
            return Err("a result assertion before the error's".into());
        } else if t == "no side effects" || t.starts_with("the side effects should be") {
            return Err("a side-effect assertion before the error's".into());
        } else if t.starts_with("the") && t.contains("graph") {
            return Err("named fixture graph".into());
        } else {
            let words: Vec<&str> = t.split_whitespace().take(4).collect();
            return Err(format!("unhandled step: {}", words.join(" ")));
        }
    }
    Err("no error assertion reached".into())
}

/// [`evaluate`] on a thread of its own, as the baseline runs a scenario: a
/// panic and a hang past five seconds are skips, and a thread that hangs is
/// left to the process's end. The workspace bans `std::thread::spawn` to
/// keep the engine's execution deterministic; this is a test spawning a
/// throwaway worker, which touches neither.
#[allow(clippy::disallowed_methods)]
fn guarded(sc: Scenario) -> Result<Answer, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| evaluate(&sc)))
            .unwrap_or_else(|_| Err("engine panicked".into()));
        let _ = tx.send(out);
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| Err("harness timeout (>5s)".into()))
}

fn feature_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            feature_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "feature") {
            out.push(p);
        }
    }
}

/// A count, and up to three of the scenarios it counts.
#[derive(Default)]
struct Group {
    n: usize,
    names: Vec<String>,
}

impl Group {
    fn add(&mut self, name: &str) {
        self.n += 1;
        if self.names.len() < 3 {
            self.names.push(name.to_string());
        }
    }
}

/// `groups` printed largest first, each with its scenarios.
fn print_groups(groups: &BTreeMap<String, Group>) {
    let mut order: Vec<_> = groups.iter().collect();
    order.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(a.0.cmp(b.0)));
    for (key, g) in order {
        println!("   {:>4}  {key}", g.n);
        for name in &g.names {
            println!("            {name}");
        }
    }
}

/// One expected phase's counts.
#[derive(Default)]
struct PhaseCounts {
    scenarios: usize,
    evaluated: usize,
    strict: usize,
    by_parse: usize,
    by_run: usize,
    succeeded: usize,
}

/// What `MATCH (n:L $m) RETURN n` with `m = {k: 1}` comes to, over two
/// nodes of `L`, one of them `{k: 1}`.
fn probe() -> String {
    let graph = fresh_graph();
    let setup = parse_any("CREATE (:L {k: 1}), (:L {k: 2})").expect("the probe's setup parses");
    run_stmt(&graph, &setup, BTreeMap::new()).expect("the probe's setup runs");
    let m: BTreeMap<String, Value> = [("k".to_string(), Value::Int(1))].into_iter().collect();
    let params: BTreeMap<String, Value> = [("m".to_string(), Value::Map(m))].into_iter().collect();
    let Ok(stmt) = parse_any("MATCH (n:L $m) RETURN n") else {
        return format!("refused at its parse: {SYNTAX_ERROR}");
    };
    match run_stmt(&graph, &stmt, params) {
        Ok(r) => format!("accepted: {} row(s) of 2 nodes of L, one of them {{k: 1}}", r.rows.len()),
        Err(e) => format!("refused as it ran: {}", engram_bolt::statement_failure_code(&e, &stmt)),
    }
}

#[test]
fn tck_error_scenarios_measured_strictly() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("features");
    let mut files = Vec::new();
    feature_files(&root, &mut files);
    files.sort();
    // A panic is counted as a skip; its message is kept out of the output.
    std::panic::set_hook(Box::new(|_| {}));
    let (mut scenarios, mut evaluated, mut strict) = (0usize, 0usize, 0usize);
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    let mut mismatches: BTreeMap<String, Group> = BTreeMap::new();
    let mut succeeded: BTreeMap<String, Group> = BTreeMap::new();
    let mut phases: BTreeMap<String, PhaseCounts> = BTreeMap::new();
    let mut kinds: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for f in &files {
        let file = f.strip_prefix(&root).unwrap_or(f).to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(f).unwrap_or_default();
        for sc in parse_feature(&text) {
            let Some(assertion) = sc.steps.iter().find(|s| is_error_assertion(&s.text)) else {
                continue;
            };
            let expected = expectation(&assertion.text);
            let name = format!("{file}: {}", sc.name);
            scenarios += 1;
            let phase = phases.entry(expected.phase.clone()).or_default();
            phase.scenarios += 1;
            let answer = match guarded(sc) {
                Ok(a) => a,
                Err(why) => {
                    *skipped.entry(why).or_insert(0) += 1;
                    continue;
                }
            };
            evaluated += 1;
            phase.evaluated += 1;
            let kind = kinds.entry(expected.kind.clone()).or_default();
            kind.0 += 1;
            let want = mapped(&expected.kind);
            match answer {
                Answer::Succeeded => {
                    phase.succeeded += 1;
                    let key = want.map_or_else(|| format!("{} (no mapping)", expected.kind), str::to_string);
                    succeeded.entry(key).or_default().add(&name);
                }
                Answer::Refused { code, at_parse } => {
                    if at_parse {
                        phase.by_parse += 1;
                    } else {
                        phase.by_run += 1;
                    }
                    if want == Some(code) {
                        strict += 1;
                        phase.strict += 1;
                        kind.1 += 1;
                    } else {
                        let want = want.map_or_else(|| format!("{} (no mapping)", expected.kind), str::to_string);
                        mismatches.entry(format!("{want} -> {code}")).or_default().add(&name);
                    }
                }
            }
        }
    }
    // The default hook again, so a failure from here on says what failed.
    let _ = std::panic::take_hook();
    let probed = probe();

    println!("\n==== openCypher TCK error scenarios, measured strictly ====");
    println!("feature files: {}", files.len());
    println!(
        "error scenarios: {scenarios}   evaluated: {evaluated}   skipped: {}",
        skipped.values().sum::<usize>()
    );
    println!("\n-- skipped, by why --");
    let mut skips: Vec<_> = skipped.iter().collect();
    skips.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    for (why, n) in skips {
        println!("   {n:>4}  {why}");
    }
    let rate = if evaluated == 0 { 0.0 } else { strict as f64 * 100.0 / evaluated as f64 };
    println!("\nstrict pass: {strict} of {evaluated} evaluated ({rate:.1}%)");
    println!("\n-- by the TCK's type: evaluated, strict pass, the code it is sent as --");
    for (kind, (n, ok)) in &kinds {
        println!("   {kind:<28} {n:>4} {ok:>4}   {}", mapped(kind).unwrap_or("(no mapping)"));
    }
    println!("\n-- by the phase the TCK expects, and where engram refused --");
    let head = ["phase", "scenarios", "evaluated", "strict", "by parse_any", "by run_stmt", "succeeded"];
    println!(
        "   {:<13} {:>9} {:>9} {:>6} {:>14} {:>13} {:>9}",
        head[0], head[1], head[2], head[3], head[4], head[5], head[6]
    );
    for (at, p) in &phases {
        println!(
            "   {:<13} {:>9} {:>9} {:>6} {:>14} {:>13} {:>9}",
            at, p.scenarios, p.evaluated, p.strict, p.by_parse, p.by_run, p.succeeded
        );
    }
    println!("\n-- mismatches: expected -> sent --");
    print_groups(&mismatches);
    println!(
        "\n-- succeeded where an error was expected: {} --",
        succeeded.values().map(|g| g.n).sum::<usize>()
    );
    print_groups(&succeeded);
    println!("\n-- probe: MATCH (n:L $m) RETURN n, m = {{k: 1}} --");
    println!("   {probed}");

    assert!(evaluated > 0, "the harness evaluated no error scenario");
}
