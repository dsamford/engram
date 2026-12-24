//! `cargo xtask fuzz-matrix` — every fuzz target is built on every push and
//! searched on the schedule.
//!
//! # Why
//!
//! A fuzz target is three entries nothing ties together: its source in
//! `fuzz/fuzz_targets`, its `[[bin]]` in `fuzz/Cargo.toml`, and its line in
//! the matrix of the scheduled `fuzz` job in `.github/workflows/ci.yml`. A
//! source with no `[[bin]]` is never compiled, and a `[[bin]]` the matrix
//! does not list is compiled and never run; either reads, in the tree, like
//! a target that runs. And a target that stops compiling fails only the
//! scheduled search, where nobody is waiting for it: two of them did, for as
//! long as the sealers they used were fenced (remediation plan L6), so a job
//! that runs on every push must build them all, and fail the run when it
//! cannot.
//!
//! # What passes
//!
//! - every `fuzz_targets/*.rs` is the `path` of a `[[bin]]` named after it;
//! - every `[[bin]]`'s `path` is a file in `fuzz_targets`;
//! - the `fuzz` job's `target:` matrix lists every `[[bin]]`, and nothing
//!   else;
//! - a job with no `if:`, `needs:` or `continue-on-error:` of its own has a
//!   step whose `run:` is `cargo +nightly fuzz build` naming no target, which
//!   builds every one, and that step has no `if:` or `continue-on-error:` of
//!   its own. Each of those keeps the build off a push, or keeps its failure
//!   from failing the run.
//!
//! # How it reads
//!
//! Line by line, as `pinned-actions` does: xtask has no dependencies, so no
//! TOML or YAML parser. The matrix is read as a block sequence under
//! `target:` or as a flow sequence on its line, and a matrix in any other
//! shape is no matrix, which fails. The rule proves itself on a fixture
//! first.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::GateResult;

/// The fuzz workspace, relative to the root.
const FUZZ_DIR: &str = "fuzz";
/// The workflow whose `fuzz` job searches the targets.
const WORKFLOW: &str = ".github/workflows/ci.yml";
/// The scheduled job.
const SEARCH_JOB: &str = "fuzz";

/// One way the three lists disagree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Gap {
    /// A file in `fuzz_targets` that no `[[bin]]` builds.
    Unbuilt(String),
    /// A `[[bin]]` whose `path` is not a file in `fuzz_targets`.
    NoSource { bin: String, path: String },
    /// A `[[bin]]` named other than its file.
    Misnamed { bin: String, path: String },
    /// A `[[bin]]` the scheduled matrix does not run.
    Unscheduled(String),
    /// A matrix entry that no `[[bin]]` builds.
    Unknown(String),
    /// The workflow has no `fuzz` job, or it holds no `target:` matrix.
    NoMatrix,
    /// No job that runs on every push builds every target.
    NeverBuilt,
}

impl Gap {
    fn explain(&self) -> String {
        match self {
            Gap::Unbuilt(file) => format!(
                "fuzz/fuzz_targets/{file} is no `[[bin]]` in fuzz/Cargo.toml, so it is never compiled \
                 and never run — add its `[[bin]]`, and its line in the `{SEARCH_JOB}` job's matrix"
            ),
            Gap::NoSource { bin, path } => format!(
                "fuzz/Cargo.toml's `[[bin]]` `{bin}` builds `{path}`, which is not a file in \
                 fuzz/fuzz_targets — every fuzz build fails on it"
            ),
            Gap::Misnamed { bin, path } => format!(
                "fuzz/Cargo.toml's `[[bin]]` `{bin}` builds `{path}`: a target is named after its file, \
                 so `cargo fuzz run <name>` and the matrix name the same thing"
            ),
            Gap::Unscheduled(bin) => format!(
                "the `{SEARCH_JOB}` job's matrix in {WORKFLOW} does not list `{bin}`, so it is built and \
                 never searched — add `- {bin}` to its `target:` list"
            ),
            Gap::Unknown(target) => format!(
                "the `{SEARCH_JOB}` job's matrix in {WORKFLOW} lists `{target}`, which no `[[bin]]` in \
                 fuzz/Cargo.toml builds — that matrix entry fails on every run"
            ),
            Gap::NoMatrix => format!(
                "{WORKFLOW} has no `{SEARCH_JOB}` job with a `target:` matrix this gate can read (a block \
                 sequence under `target:`, or a flow sequence on its line), so nothing says which \
                 targets are searched"
            ),
            Gap::NeverBuilt => format!(
                "no job in {WORKFLOW} runs `cargo +nightly fuzz build` naming no target on every push and \
                 fails with it: a job with no `if:`, `needs:` or `continue-on-error:` of its own, in a \
                 step whose `run:` it is and which has no `if:` or `continue-on-error:` of its own. So a \
                 target that stops compiling fails only the scheduled search"
            ),
        }
    }
}

/// What the three lists came to.
#[derive(Debug, Default)]
struct Check {
    files: usize,
    bins: usize,
    matrix: usize,
    /// The job that builds every target on every push, if one does.
    builder: Option<String>,
    gaps: BTreeSet<Gap>,
}

/// A manifest, a workflow and a target directory that disagree in each way
/// a [`Gap`] names, once.
struct Fixture {
    manifest: &'static str,
    workflow: &'static str,
    files: &'static [&'static str],
}

const FIXTURE: Fixture = Fixture {
    manifest: concat!(
        "[package]\nname = \"f\"\n\n",
        "[[bin]]\nname = \"a\"\npath = \"fuzz_targets/a.rs\"\ntest = false\n\n",
        "[[bin]]\nname = \"b\"\npath = \"fuzz_targets/b.rs\"\n\n",
        "[[bin]]\nname = \"gone\"\npath = \"fuzz_targets/gone.rs\"\n\n",
        "[[bin]]\nname = \"other\"\npath = \"fuzz_targets/c.rs\"\n",
    ),
    workflow: concat!(
        "jobs:\n",
        "  build:\n",
        "    if: github.event_name == 'schedule'\n",
        "    steps:\n",
        "      - run: cargo +nightly fuzz build\n",
        // Each of these builds nothing on a push, or fails no run: the step
        // is conditional, the job or the step may fail, the job waits on
        // another, and the build is only in a step's name.
        "  build-on-schedule:\n",
        "    steps:\n",
        "      - name: build\n",
        "        if: github.event_name == 'schedule'\n",
        "        run: cargo +nightly fuzz build\n",
        "  build-may-fail:\n",
        "    continue-on-error: true\n",
        "    steps:\n",
        "      - run: cargo +nightly fuzz build\n",
        "  build-step-may-fail:\n",
        "    steps:\n",
        "      - run: cargo +nightly fuzz build\n",
        "        continue-on-error: true\n",
        "  build-after-another:\n",
        "    needs: fuzz\n",
        "    steps:\n",
        "      - run: cargo +nightly fuzz build\n",
        "  build-in-name-only:\n",
        "    steps:\n",
        "      - name: cargo +nightly fuzz build\n",
        "        run: cargo +nightly fuzz build a\n",
        "  fuzz:\n",
        "    strategy:\n",
        "      matrix:\n",
        "        target:\n",
        "          - a  # the first\n",
        "          # - b\n",
        "          - gone\n",
        "          - other\n",
        "          - stray\n",
        "    steps:\n",
        "      - run: cargo +nightly fuzz build a\n",
    ),
    files: &["a.rs", "b.rs", "c.rs", "unbuilt.rs"],
};

/// What [`FIXTURE`] must come to, and nothing else.
fn fixture_gaps() -> BTreeSet<Gap> {
    [
        Gap::Unbuilt("unbuilt.rs".into()),
        Gap::NoSource {
            bin: "gone".into(),
            path: "fuzz_targets/gone.rs".into(),
        },
        Gap::Misnamed {
            bin: "other".into(),
            path: "fuzz_targets/c.rs".into(),
        },
        Gap::Unscheduled("b".into()),
        Gap::Unknown("stray".into()),
        Gap::NeverBuilt,
    ]
    .into_iter()
    .collect()
}

pub(crate) fn gate(root: &Path) -> GateResult {
    gate_with(root, &FIXTURE)
}

/// The gate, with the rule proving itself on `fixture` first.
fn gate_with(root: &Path, fixture: &Fixture) -> GateResult {
    let mut findings = Vec::new();

    let files: Vec<String> = fixture.files.iter().map(|f| f.to_string()).collect();
    let canary = check(fixture.manifest, fixture.workflow, &files);
    let canary_exact = canary.gaps == fixture_gaps();
    if !canary_exact {
        findings.push(format!(
            "SELF-TEST FAILED: on its fixture the fuzz-matrix rule found {:?}, where it must find \
             exactly {:?}. It cannot tell a target that runs from one that does not, so its verdict on \
             the tree means nothing",
            canary.gaps,
            fixture_gaps()
        ));
    }

    let dir = root.join(FUZZ_DIR);
    let manifest = fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
    let workflow = fs::read_to_string(root.join(WORKFLOW)).unwrap_or_default();
    let mut files: Vec<String> = fs::read_dir(dir.join("fuzz_targets"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.path().is_file() && e.path().extension().is_some_and(|x| x == "rs"))
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let found = check(&manifest, &workflow, &files);
    findings.extend(found.gaps.iter().map(Gap::explain));

    // The reach floor: a manifest or a workflow that moved reads "no gaps"
    // exactly like three lists that agree.
    if found.files == 0 || found.bins == 0 || found.matrix == 0 {
        findings.push(format!(
            "SCANNED NOTHING: {} target file(s) in {FUZZ_DIR}/fuzz_targets, {} `[[bin]]` in \
             {FUZZ_DIR}/Cargo.toml, {} matrix entr(ies) in {WORKFLOW}. Either the fuzz lane is gone or \
             this gate has stopped reading it, and those print identically unless one is an error",
            found.files, found.bins, found.matrix
        ));
    }

    let canary = if canary_exact {
        format!("canary found exactly the {} gaps it must", fixture_gaps().len())
    } else {
        format!("canary WRONG (found {:?})", canary.gaps)
    };
    GateResult {
        name: "fuzz-matrix",
        passed: findings.is_empty(),
        scanned: format!(
            "{} target file(s), {} `[[bin]]`, {} in the scheduled matrix, every target built on every \
             push by {}, {canary}",
            found.files,
            found.bins,
            found.matrix,
            match &found.builder {
                Some(job) => format!("`{job}`"),
                None => "no job".to_string(),
            },
        ),
        findings,
    }
}

/// The rule, over a manifest's text, a workflow's text and the file names
/// in `fuzz_targets`. Pure, so the gate can run it on its fixture.
fn check(manifest: &str, workflow: &str, files: &[String]) -> Check {
    let bins = bins(manifest);
    let jobs = jobs(workflow);
    let matrix = jobs
        .iter()
        .find(|(id, _)| id == SEARCH_JOB)
        .and_then(|(_, lines)| matrix_targets(lines));
    let builder = jobs
        .iter()
        .find(|(_, lines)| builds_every_target(lines))
        .map(|(id, _)| id.clone());

    let mut gaps = BTreeSet::new();
    for file in files {
        if !bins.iter().any(|(_, path)| path == &format!("fuzz_targets/{file}")) {
            gaps.insert(Gap::Unbuilt(file.clone()));
        }
    }
    for (bin, path) in &bins {
        match path.strip_prefix("fuzz_targets/") {
            Some(file) if files.iter().any(|f| f == file) => {
                if file.strip_suffix(".rs") != Some(bin.as_str()) {
                    gaps.insert(Gap::Misnamed {
                        bin: bin.clone(),
                        path: path.clone(),
                    });
                }
            }
            _ => {
                gaps.insert(Gap::NoSource {
                    bin: bin.clone(),
                    path: path.clone(),
                });
            }
        }
    }
    match &matrix {
        None => {
            gaps.insert(Gap::NoMatrix);
        }
        Some(targets) => {
            for (bin, _) in &bins {
                if !targets.contains(bin) {
                    gaps.insert(Gap::Unscheduled(bin.clone()));
                }
            }
            for t in targets {
                if !bins.iter().any(|(bin, _)| bin == t) {
                    gaps.insert(Gap::Unknown(t.clone()));
                }
            }
        }
    }
    if builder.is_none() {
        gaps.insert(Gap::NeverBuilt);
    }
    Check {
        files: files.len(),
        bins: bins.len(),
        matrix: matrix.map_or(0, |m| m.len()),
        builder,
        gaps,
    }
}

/// Every `[[bin]]`'s `name` and `path`, in order.
fn bins(manifest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in manifest.lines().map(|l| uncommented(l).trim()) {
        if line.starts_with('[') {
            out.extend(current.take());
            if line == "[[bin]]" {
                current = Some((String::new(), String::new()));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').to_string();
        match (current.as_mut(), key.trim()) {
            (Some(bin), "name") => bin.0 = value,
            (Some(bin), "path") => bin.1 = value,
            _ => {}
        }
    }
    out.extend(current);
    out
}

/// The workflow's jobs, each with its lines: a job is a key two spaces in
/// under `jobs:`, and runs to the next.
fn jobs(workflow: &str) -> Vec<(String, Vec<&str>)> {
    let mut out: Vec<(String, Vec<&str>)> = Vec::new();
    let mut in_jobs = false;
    for line in workflow.lines() {
        let content = uncommented(line).trim_end();
        if content.trim().is_empty() {
            continue;
        }
        let indent = indent(content);
        if indent == 0 {
            in_jobs = content == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        if indent == 2 {
            if let Some(id) = content.trim().strip_suffix(':') {
                out.push((id.to_string(), Vec::new()));
                continue;
            }
        }
        if let Some((_, lines)) = out.last_mut() {
            lines.push(content);
        }
    }
    out
}

/// The `target:` matrix in a job's lines: a block sequence under the key,
/// or a flow sequence on its line.
fn matrix_targets(lines: &[&str]) -> Option<BTreeSet<String>> {
    let (at, line) = lines.iter().enumerate().find(|(_, l)| l.trim().starts_with("target:"))?;
    let key_indent = indent(line);
    let rest = line.trim()["target:".len()..].trim();
    if let Some(flow) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return Some(flow.split(',').map(unquoted).filter(|t| !t.is_empty()).collect());
    }
    if !rest.is_empty() {
        return None;
    }
    let mut targets = BTreeSet::new();
    for l in &lines[at + 1..] {
        if indent(l) <= key_indent {
            break;
        }
        let item = l.trim().strip_prefix('-')?;
        targets.insert(unquoted(item));
    }
    (!targets.is_empty()).then_some(targets)
}

/// Whether a job builds every target on every push and fails with the
/// build: it has no `if:`, `needs:` or `continue-on-error:` of its own, and
/// one of its steps runs `cargo +nightly fuzz build` naming no target (only
/// options after it) in its `run:`, with no `if:` or `continue-on-error:` of
/// its own. A job's keys are four spaces in, under a job two in.
fn builds_every_target(lines: &[&str]) -> bool {
    let conditional = lines.iter().any(|l| {
        let key = l.trim();
        indent(l) == 4 && (key.starts_with("if:") || key.starts_with("needs:") || may_fail(key))
    });
    !conditional
        && steps(lines)
            .iter()
            .any(|step| !step.keys().any(|k| k.starts_with("if:") || may_fail(k)) && step.runs().any(builds_all))
}

/// Whether a line of a `run:` is `cargo +nightly fuzz build` naming no
/// target.
fn builds_all(line: &str) -> bool {
    line.split_once("cargo +nightly fuzz build")
        .is_some_and(|(_, after)| after.split_whitespace().all(|w| w.starts_with('-')))
}

/// Whether a key is `continue-on-error:` with anything but `false`.
fn may_fail(key: &str) -> bool {
    key.strip_prefix("continue-on-error:").is_some_and(|v| unquoted(v) != "false")
}

/// One step of a job: its lines, each with the indent it stands at, the
/// first's `- ` read as indent, so that every key of the step stands at the
/// first line's.
struct Step<'a>(Vec<(usize, &'a str)>);

impl<'a> Step<'a> {
    /// The indent the step's own keys stand at.
    fn at(&self) -> usize {
        self.0.first().map_or(0, |l| l.0)
    }

    /// The step's own keys, each with what follows it on its line.
    fn keys(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.0.iter().filter(|l| l.0 == self.at()).map(|l| l.1)
    }

    /// The lines its `run:` holds: the rest of the key's line, or the lines
    /// of a block scalar (`run: |`) below it.
    fn runs(&self) -> impl Iterator<Item = &'a str> + '_ {
        let at = self.at();
        let key = self.0.iter().position(|l| l.0 == at && l.1.starts_with("run:"));
        key.into_iter().flat_map(move |i| {
            let value = self.0[i].1["run:".len()..].trim();
            let block = value.starts_with('|') || value.starts_with('>');
            let below = self.0[i + 1..].iter().take_while(move |l| block && l.0 > at).map(|l| l.1);
            (!block).then_some(value).into_iter().chain(below)
        })
    }
}

/// The steps under a job's `steps:` key: a step starts at each `-` at the
/// first one's indent.
fn steps<'a>(lines: &[&'a str]) -> Vec<Step<'a>> {
    let mut out: Vec<Step<'a>> = Vec::new();
    let Some(at) = lines.iter().position(|l| indent(l) == 4 && l.trim() == "steps:") else {
        return out;
    };
    let mut item = None;
    for line in &lines[at + 1..] {
        let depth = indent(line);
        if depth <= 4 {
            break;
        }
        let text = line.trim();
        match text.strip_prefix('-').filter(|_| item.is_none_or(|i| i == depth)) {
            Some(rest) => {
                item = Some(depth);
                let key = rest.trim_start();
                out.push(Step(vec![(depth + text.len() - key.len(), key)]));
            }
            None => {
                if let Some(step) = out.last_mut() {
                    step.0.push((depth, text));
                }
            }
        }
    }
    out
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// A line without its comment: a `#` at its head or after a blank.
fn uncommented(line: &str) -> &str {
    let mut prev = None;
    for (i, c) in line.char_indices() {
        if c == '#' && prev.is_none_or(char::is_whitespace) {
            return &line[..i];
        }
        prev = Some(c);
    }
    line
}

fn unquoted(s: &str) -> String {
    s.trim().trim_matches(|c| c == '"' || c == '\'').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "[[bin]]\nname = \"a\"\npath = \"fuzz_targets/a.rs\"\n";

    fn tree(manifest: &str, workflow: &str, files: &[&str]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("engram-fuzz-matrix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("fuzz/fuzz_targets")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(dir.join("fuzz/Cargo.toml"), manifest).unwrap();
        fs::write(dir.join(WORKFLOW), workflow).unwrap();
        for f in files {
            fs::write(dir.join("fuzz/fuzz_targets").join(f), "").unwrap();
        }
        dir
    }

    #[test]
    fn three_lists_that_agree_and_a_build_on_every_push_pass_the_self_test_too() {
        let workflow = "jobs:\n  fuzz-build:\n    steps:\n      - run: cargo +nightly fuzz build --dev\n  \
                        fuzz:\n    if: github.event_name == 'schedule'\n    strategy:\n      matrix:\n        \
                        target:\n          - a\n";
        let dir = tree(MANIFEST, workflow, &["a.rs"]);
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(r.passed, "{:?}", r.findings);
        assert!(r.scanned.contains("1 in the scheduled matrix"), "{}", r.scanned);
        assert!(r.scanned.contains("`fuzz-build`"), "{}", r.scanned);
        assert!(r.scanned.contains("canary found exactly"), "{}", r.scanned);
    }

    #[test]
    fn a_flow_sequence_matrix_is_read_and_a_quoted_entry_unquoted() {
        let lines = ["    strategy:", "      matrix:", "        target: [a, \"b\", 'c']"];
        let got = matrix_targets(&lines).expect("a matrix");
        assert_eq!(got, ["a", "b", "c"].into_iter().map(String::from).collect());
    }

    #[test]
    fn a_matrix_in_a_shape_this_gate_cannot_read_is_no_matrix() {
        let workflow = "jobs:\n  fuzz:\n    strategy:\n      matrix:\n        target: ${{ fromJSON(x) }}\n";
        let c = check(MANIFEST, workflow, &["a.rs".into()]);
        assert!(c.gaps.contains(&Gap::NoMatrix), "{:?}", c.gaps);
    }

    #[test]
    fn a_build_that_names_a_target_or_waits_for_the_schedule_builds_nothing_on_a_push() {
        let named = ["    steps:", "      - run: cargo +nightly fuzz build a"];
        assert!(!builds_every_target(&named));
        let scheduled = ["    if: github.event_name == 'schedule'", "    steps:", "      - run: cargo +nightly fuzz build"];
        assert!(!builds_every_target(&scheduled));
        let every = ["    steps:", "      - run: cargo +nightly fuzz build -O"];
        assert!(builds_every_target(&every));
    }

    /// Each way a build is kept off a push, or kept from failing the run, is
    /// told from a build that is not, case by case.
    #[test]
    fn a_condition_on_the_build_step_or_its_job_keeps_it_off_a_push() {
        let job = |head: &[&'static str], step: &[&'static str]| -> Vec<&'static str> {
            let mut lines = head.to_vec();
            lines.push("    steps:");
            lines.push("      - uses: actions/checkout@0000000000000000000000000000000000000000");
            lines.extend_from_slice(step);
            lines.push("      - if: failure()");
            lines.push("        run: echo failed");
            lines
        };
        let build = ["      - name: build", "        working-directory: fuzz", "        run: cargo +nightly fuzz build"];
        assert!(builds_every_target(&job(&[], &build)));
        assert!(builds_every_target(&job(&["    continue-on-error: false"], &build)));
        let block = ["      - name: build", "        run: |", "          cd fuzz", "          cargo +nightly fuzz build"];
        assert!(builds_every_target(&job(&[], &block)));
        let on_schedule = [
            "      - name: build",
            "        if: github.event_name == 'schedule'",
            "        run: cargo +nightly fuzz build",
        ];
        let may_fail = ["      - run: cargo +nightly fuzz build", "        continue-on-error: ${{ true }}"];
        let named = ["      - name: cargo +nightly fuzz build", "        run: cargo +nightly fuzz build a"];
        let cases: [(&str, &[&'static str], &[&'static str]); 6] = [
            ("a job-level `if:`", &["    if: github.event_name == 'schedule'"], &build),
            ("a job that may fail", &["    continue-on-error: true"], &build),
            ("a job that waits on another", &["    needs: [fuzz]"], &build),
            ("a step-level `if:`", &[], &on_schedule),
            ("a step that may fail", &[], &may_fail),
            ("the build in a step's name only", &[], &named),
        ];
        for (what, head, step) in cases {
            assert!(!builds_every_target(&job(head, step)), "{what} was taken for a build on every push");
        }
    }

    /// A rule that finds the wrong gaps fails, and says so beside its
    /// verdict.
    #[test]
    fn a_canary_that_finds_the_wrong_gaps_says_so_on_its_summary_line() {
        let wrong = Fixture {
            files: &["a.rs", "b.rs", "c.rs"],
            ..FIXTURE
        };
        let r = gate_with(Path::new("this-directory-does-not-exist"), &wrong);
        assert!(!r.passed);
        assert!(r.findings.iter().any(|f| f.starts_with("SELF-TEST FAILED")), "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.starts_with("SCANNED NOTHING")), "{:?}", r.findings);
        assert!(r.scanned.contains("canary WRONG"), "{}", r.scanned);
    }
}
