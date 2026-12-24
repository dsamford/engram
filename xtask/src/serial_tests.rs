//! `cargo xtask serial-tests` — the tests that load every CPU, run one at a
//! time, after the parallel run.
//!
//! A test that keeps every CPU the process may use busy, to make a thread
//! wait on a run queue or a CPU quota throttle the process, makes every
//! other test that runs beside it slower, and one with a deadline flaky. So
//! it is `#[ignore]`d, out of the parallel run, with a reason that names
//! this step, and [`SERIAL`] lists it for this step to run, alone and with
//! `--test-threads=1`.
//!
//! An ignored test that nothing runs is a test that stopped existing without
//! anyone deciding it should. So the hygiene gate holds the list to the tree
//! both ways ([`registered`]): an `#[ignore]` whose reason names [`STEP`]
//! on a test the list does not hold fails, and so does an entry whose test
//! is gone or no longer ignored so; and the workflow must run the step. And
//! the step requires each test to have run and passed, not that cargo
//! exited 0: libtest exits 0 having run nothing when no test has the name.

use std::fs;
use std::path::Path;

use crate::GateResult;

/// The step that runs the tests, as an ignore reason names it.
pub(crate) const STEP: &str = "cargo xtask serial-tests";

/// The workflow that must run [`STEP`].
const WORKFLOW: &str = ".github/workflows/ci.yml";

/// A test that loads every CPU: out of the parallel run by its `#[ignore]`,
/// whose reason names [`STEP`], and run by it, alone.
pub(crate) struct Serial {
    /// The package that holds it.
    pub(crate) package: &'static str,
    /// Its test target, `crates/<package>/tests/<target>.rs`.
    pub(crate) target: &'static str,
    /// Its function.
    pub(crate) name: &'static str,
}

impl Serial {
    fn path(&self) -> String {
        format!("crates/{}/tests/{}.rs", self.package, self.target)
    }
}

/// The tests [`STEP`] runs, in this order.
pub(crate) const SERIAL: &[Serial] = &[
    // A thread on every CPU the process may use, beside a statement whose
    // threads must wait on a run queue for some of its time.
    Serial {
        package: "engram-server",
        target: "the_threads_cpu_and_run_queue_wait_are_counted_by_pool",
        name: "a_statement_beside_every_cpu_kept_busy_waits_on_a_run_queue",
    },
    // A thread more than the CPUs a quota allows, each kept busy until the
    // cgroup throttles the process.
    Serial {
        package: "engram-server",
        target: "a_cpu_quotas_throttling_is_counted_from_its_cgroup",
        name: "threads_past_the_quota_are_throttled_and_the_throttling_is_counted",
    },
];

/// The rule's fixture: one test ignored for [`STEP`], at line 3, beside one
/// ignored for another reason, one not ignored, and a module doc that names
/// the step.
const FIXTURE: &str = "//! run by `cargo xtask serial-tests`\n\
#[test]\n\
#[ignore = \"loads every CPU: run serially by `cargo xtask serial-tests`\"]\n\
fn a_loaded_test() {}\n\
#[test]\n\
#[ignore = \"needs a live service\"]\n\
fn a_live_test() {}\n\
#[test]\n\
pub fn a_plain_test() {}\n";

/// The tests in `text` an `#[ignore]` naming [`STEP`] sits on: the line of
/// the attribute, from 1, and the function's name.
fn ignored_for_the_step(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if !(t.starts_with("#[ignore") && t.contains(STEP)) {
            continue;
        }
        // The function the attribute sits on: the first line after it that
        // is neither an attribute nor a comment.
        let Some(item) = lines[i + 1..]
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.starts_with("#[") && !l.starts_with("//"))
        else {
            continue;
        };
        let item = item.strip_prefix("pub ").unwrap_or(item);
        let item = item.strip_prefix("async ").unwrap_or(item);
        let Some(rest) = item.strip_prefix("fn ") else {
            continue;
        };
        let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if !name.is_empty() {
            out.push((i + 1, name));
        }
    }
    out
}

/// What is wrong between `entries` and the tree: `files` is every source
/// read, `(path from the root, text)`, and `workflow` the workflow's text.
fn judge(entries: &[Serial], files: &[(String, String)], workflow: Option<&str>) -> Vec<String> {
    let mut findings = Vec::new();
    for e in entries {
        let path = e.path();
        let Some((_, text)) = files.iter().find(|(p, _)| *p == path) else {
            findings.push(format!(
                "`{}` is listed for `{STEP}` in `{path}`, which does not exist: remove it from the list, or \
                 restore its file",
                e.name
            ));
            continue;
        };
        if !ignored_for_the_step(text).iter().any(|(_, n)| n == e.name) {
            findings.push(format!(
                "`{}` in `{path}` is listed for `{STEP}`, but no `#[ignore]` naming the step sits on it: it runs \
                 in the parallel run beside every other test, or is gone",
                e.name
            ));
        }
    }
    for (path, text) in files {
        for (line, name) in ignored_for_the_step(text) {
            if !entries.iter().any(|e| e.path() == *path && e.name == name) {
                findings.push(format!(
                    "`{name}` at {path}:{line} is ignored for `{STEP}`, which does not run it: list it in \
                     `SERIAL` (xtask/src/serial_tests.rs), or no gate runs it"
                ));
            }
        }
    }
    let runs = workflow.is_some_and(|w| {
        w.lines()
            .map(str::trim)
            .any(|l| !l.starts_with('#') && l.contains(STEP))
    });
    if !runs {
        findings.push(format!(
            "`{WORKFLOW}` runs no `{STEP}`: the tests it lists are ignored in every other run, so none runs them"
        ));
    }
    findings
}

/// The hygiene gate's rule: [`SERIAL`] and the tree's `#[ignore]`s naming
/// [`STEP`] agree, both ways, and the workflow runs the step. It proves
/// itself on [`FIXTURE`] first.
pub(crate) fn registered(root: &Path, findings: &mut Vec<String>) -> String {
    let found = ignored_for_the_step(FIXTURE);
    if found != [(3, "a_loaded_test".to_string())] {
        findings.push(format!(
            "the serial-test rule found {found:?} in its fixture, where only `a_loaded_test` at line 3 is \
             ignored for `{STEP}`: it would certify nothing"
        ));
    }
    let mut paths = Vec::new();
    crate::rust_files(&root.join("crates"), &mut paths);
    let files: Vec<(String, String)> = paths
        .iter()
        .filter_map(|p| {
            let rel = p.strip_prefix(root).ok()?.to_string_lossy().replace('\\', "/");
            Some((rel, fs::read_to_string(p).ok()?))
        })
        .collect();
    let ignored: usize = files.iter().map(|(_, t)| ignored_for_the_step(t).len()).sum();
    let workflow = fs::read_to_string(root.join(WORKFLOW)).ok();
    findings.extend(judge(SERIAL, &files, workflow.as_deref()));
    if files.len() < 300 {
        findings.push(format!(
            "the serial-test rule read {} file(s), too few to be the tree's: the walk is broken",
            files.len()
        ));
    }
    format!(
        "serial tests: {} listed, {ignored} ignored for `{STEP}`, over {} file(s) (fixture found)",
        SERIAL.len(),
        files.len()
    )
}

/// `cargo xtask serial-tests`: the list checked as hygiene checks it, then
/// each test run alone, `--ignored --exact` with `--test-threads=1`, its
/// output printed, and required to have run and passed.
pub(crate) fn gate(root: &Path) -> GateResult {
    let mut findings = Vec::new();
    let listed = registered(root, &mut findings);
    if !findings.is_empty() {
        return GateResult {
            name: "serial-tests",
            passed: false,
            scanned: format!("{listed}; none run"),
            findings,
        };
    }
    let mut ran = Vec::new();
    for e in SERIAL {
        let cmd = crate::pinned_cargo(&crate::gate_cargo()).map(|mut cmd| {
            cmd.args(["test", "-p", e.package, "--test", e.target, "--", "--ignored", "--exact", e.name])
                .args(["--test-threads=1", "--nocapture"])
                .current_dir(root);
            cmd
        });
        let out = match cmd.and_then(|mut cmd| cmd.output().map_err(|err| err.to_string())) {
            Ok(out) => out,
            Err(why) => {
                findings.push(format!("`{}` could not be run: {why}", e.name));
                continue;
            }
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("── {}::{} ──\n{}", e.target, e.name, stdout.trim_end());
        let passed_one = stdout.lines().any(|l| l.starts_with("test result: ok. 1 passed;"));
        if out.status.success() && passed_one {
            ran.push(e.name);
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let tail: Vec<&str> = stderr.lines().rev().take(12).collect();
            findings.push(format!(
                "`{}::{}` did not run and pass ({}): {}",
                e.target,
                e.name,
                out.status,
                tail.into_iter().rev().collect::<Vec<_>>().join(" / ")
            ));
        }
    }
    GateResult {
        name: "serial-tests",
        passed: findings.is_empty(),
        scanned: format!("{listed}; {} of {} run alone and passed", ran.len(), SERIAL.len()),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: Serial = Serial {
        package: "p",
        target: "t",
        name: "a_loaded_test",
    };
    const RUNS: &str = "jobs:\n  test:\n    steps:\n      - run: cargo xtask serial-tests\n";

    fn tree(text: &str) -> Vec<(String, String)> {
        vec![("crates/p/tests/t.rs".to_string(), text.to_string())]
    }

    #[test]
    fn the_fixture_finds_the_one_test_ignored_for_the_step() {
        assert_eq!(ignored_for_the_step(FIXTURE), vec![(3, "a_loaded_test".to_string())]);
    }

    #[test]
    fn a_listed_test_ignored_for_the_step_and_a_workflow_that_runs_it_pass() {
        assert_eq!(judge(&[ENTRY], &tree(FIXTURE), Some(RUNS)), Vec::<String>::new());
    }

    #[test]
    fn a_test_ignored_for_the_step_and_not_listed_fails() {
        let found = judge(&[], &tree(FIXTURE), Some(RUNS));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("which does not run it"), "{found:?}");
    }

    #[test]
    fn a_listed_test_no_longer_ignored_fails() {
        let text = FIXTURE.replace("run serially by `cargo xtask serial-tests`", "slow");
        let found = judge(&[ENTRY], &tree(&text), Some(RUNS));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("no `#[ignore]` naming the step"), "{found:?}");
    }

    #[test]
    fn a_listed_test_whose_file_is_gone_fails() {
        let found = judge(&[ENTRY], &[], Some(RUNS));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("does not exist"), "{found:?}");
    }

    #[test]
    fn a_workflow_that_runs_no_step_fails_and_a_comment_is_no_step() {
        for workflow in [None, Some("jobs: {}\n"), Some("      # cargo xtask serial-tests\n")] {
            let found = judge(&[ENTRY], &tree(FIXTURE), workflow);
            assert_eq!(found.len(), 1, "{workflow:?}: {found:?}");
            assert!(found[0].contains("runs no"), "{workflow:?}: {found:?}");
        }
    }

    #[test]
    fn the_trees_list_and_its_ignores_agree() {
        let mut findings = Vec::new();
        let scanned = registered(&crate::repo_root(), &mut findings);
        assert_eq!(findings, Vec::<String>::new(), "{scanned}");
    }
}
