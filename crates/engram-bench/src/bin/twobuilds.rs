#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `twobuilds --feature <F> [--runs N] -- <cargo test|build args> [-- <run args>]`
//! `twobuilds --feature <F> --prebuilt <A> <B> [--runs N] [-- <run args>]`
//! — one measurement in two builds, the second with feature `F`, its
//! processes interleaved (remediation plan V12).
//!
//! # Why two builds
//!
//! Some costs have no lever: a check compiled into every loop (the
//! cancellation checkpoints, RP3), or a size (the +8 bytes RP6 names). The
//! arm without one is a build without it, so the A/B is two binaries. A
//! binary's figures drift with the machine, and a drift lands on whichever
//! build runs during it, so the two are run in turn — A then B, then B then
//! A — and each figure is the median of the processes' own figures, with
//! their range.
//!
//! # What it runs
//!
//! It builds the cargo target the arguments name twice — `cargo test` with
//! `--no-run`, or `cargo build` — the second time with `--features F`, and
//! copies each executable aside so neither build overwrites the other's.
//! Then it runs each of them `--runs` times (5 by default), interleaved, with
//! the arguments after the second `--`.
//!
//! With `--prebuilt A B` it builds nothing: A is the build without `F` and B
//! the build with it, made elsewhere — on the benchmark machine, which has no
//! toolchain, by its build pod (`measurements/pod/build-v12-pod.sh`) — and
//! the arguments after the one `--` are the run's. They are run and checked
//! as its own builds are, below.
//!
//! A process reports by printing JSON lines on its standard output:
//!
//! ```text
//! {"build": "checkpoints checked"}
//! {"build": "checkpoints checked", "shape": "two-hop count", "arm": "no flag", "value": 1.5, "unit": "ms"}
//! ```
//!
//! Its standard error passes through, for a reader watching the run.
//!
//! # A number is quoted only if its build is the one asked for
//!
//! Each process names its build as the measurement found it — by what the
//! build does (a set flag stops a statement, or does not), not by what it was
//! asked to be. Every process of a build must name the same build, the two
//! builds must name different ones, and a process that names two, or none,
//! or that fails, stops the run: a feature that did not reach the binary
//! would otherwise quote the same build twice as an A/B.
//!
//! ```text
//! cargo run --release -p engram-bench --bin twobuilds -- --feature no-cancel-checkpoints \
//!   --runs 7 -- test --release -p engram-graph --test cancellation_checkpoint_cost \
//!   -- --ignored --exact what_the_cancellation_checkpoints_cost --nocapture
//! ```

// THE ALLOCATOR THE SERVER RUNS ON (ledger L-1637). The benchmark machine runs this
// binary built for musl, whose system allocator is a single arena: every
// allocating thread queues on its one lock, and multi-GB churn collapses it
// (engram-server's Cargo.toml). Here it times nothing in its own process,
// running two builds' processes and reading their figures, and takes the
// server's allocator so the pod's build holds every binary it makes to one
// rule. engram-server installs mimalloc there, and so does every binary the
// pod's build makes (`measurements/pod/build-v12-pod.sh` refuses one that does
// not). musl-only; on every other target this compiles away.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use engram_cypher::Value;
use engram_cypher::json::from_json;

struct Args {
    feature: String,
    runs: usize,
    builds: Builds,
    run: Vec<String>,
}

/// Where the two builds come from.
#[derive(Debug, PartialEq, Eq)]
enum Builds {
    /// Built here, by cargo with these arguments (`test` or `build`), the
    /// second time with the feature.
    Cargo(Vec<String>),
    /// Built already, elsewhere: the build without the feature, and the
    /// build with it.
    Prebuilt(PathBuf, PathBuf),
}

fn usage() -> String {
    "usage: twobuilds --feature <F> [--runs N] -- <cargo test|build args> [-- <run args>]\n       \
     twobuilds --feature <F> --prebuilt <A> <B> [--runs N] [-- <run args>]"
        .to_string()
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut feature = None;
    let mut runs = 5usize;
    let mut prebuilt = None;
    let mut i = 0;
    while i < argv.len() && argv[i] != "--" {
        match argv[i].as_str() {
            "--feature" => {
                feature = argv.get(i + 1).cloned();
                i += 2;
            }
            "--prebuilt" => {
                let (Some(a), Some(b)) = (argv.get(i + 1), argv.get(i + 2)) else {
                    return Err(format!("--prebuilt takes two executables, A and B\n{}", usage()));
                };
                if a == "--" || b == "--" {
                    return Err(format!("--prebuilt takes two executables, A and B\n{}", usage()));
                }
                prebuilt = Some((PathBuf::from(a), PathBuf::from(b)));
                i += 3;
            }
            "--runs" => {
                runs = argv
                    .get(i + 1)
                    .and_then(|s| s.parse().ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("--runs takes a count above 0\n{}", usage()))?;
                i += 2;
            }
            other => return Err(format!("unknown argument `{other}`\n{}", usage())),
        }
    }
    let feature = feature.ok_or_else(usage)?;
    let rest = argv.get(i + 1..).unwrap_or_default();
    // Prebuilt, everything after the `--` is the run's: there is nothing to
    // build.
    if let Some((a, b)) = prebuilt {
        if a == b {
            return Err(format!(
                "--prebuilt names {} as both builds: one executable cannot be its own A/B",
                a.display()
            ));
        }
        return Ok(Args {
            feature,
            runs,
            builds: Builds::Prebuilt(a, b),
            run: rest.to_vec(),
        });
    }
    let (cargo, run) = match rest.iter().position(|a| a == "--") {
        Some(at) => (rest[..at].to_vec(), rest[at + 1..].to_vec()),
        None => (rest.to_vec(), Vec::new()),
    };
    if !matches!(cargo.first().map(String::as_str), Some("test" | "build")) {
        return Err(format!("the cargo arguments must start with `test` or `build`\n{}", usage()));
    }
    Ok(Args {
        feature,
        runs,
        builds: Builds::Cargo(cargo),
        run,
    })
}

fn str_of<'v>(m: &'v BTreeMap<String, Value>, k: &str) -> Option<&'v str> {
    match m.get(k) {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

/// Build the target `cargo` names, with `feature` when given, and copy its
/// one executable to `aside`.
fn build(cargo: &[String], feature: Option<&str>, aside: &Path) -> Result<PathBuf, String> {
    let program = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(program);
    cmd.args(cargo);
    if cargo.first().map(String::as_str) == Some("test") {
        cmd.arg("--no-run");
    }
    if let Some(f) = feature {
        cmd.args(["--features", f]);
    }
    cmd.arg("--message-format=json-render-diagnostics");
    cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());
    let out = cmd.output().map_err(|e| format!("cargo did not start: {e}"))?;
    if !out.status.success() {
        return Err(format!("the build failed ({})", out.status));
    }
    let mut executables = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Ok(Value::Map(m)) = from_json(line) else {
            continue;
        };
        if str_of(&m, "reason") != Some("compiler-artifact") {
            continue;
        }
        let runnable = match m.get("target") {
            Some(Value::Map(t)) => match t.get("kind") {
                Some(Value::List(kinds)) => kinds
                    .iter()
                    .any(|k| matches!(k, Value::Str(s) if s == "test" || s == "bin")),
                _ => false,
            },
            _ => false,
        };
        if let (true, Some(exe)) = (runnable, str_of(&m, "executable")) {
            executables.push(PathBuf::from(exe));
        }
    }
    let [exe] = executables.as_slice() else {
        return Err(format!(
            "the cargo arguments must name one runnable target, and they built {}: {executables:?}",
            executables.len()
        ));
    };
    std::fs::copy(exe, aside).map_err(|e| format!("copy {} to {}: {e}", exe.display(), aside.display()))?;
    Ok(aside.to_path_buf())
}

/// One process's report: the build it named, and its figures by (shape,
/// arm), with their unit.
struct Report {
    build: String,
    figures: BTreeMap<(String, String), (f64, String)>,
}

fn run_once(exe: &Path, args: &[String]) -> Result<Report, String> {
    let out = Command::new(exe)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("{} did not start: {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!("{} failed ({})", exe.display(), out.status));
    }
    let mut builds = BTreeSet::new();
    let mut figures = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(Value::Map(m)) = from_json(line) else {
            continue;
        };
        let Some(build) = str_of(&m, "build") else {
            continue;
        };
        builds.insert(build.to_string());
        let value = match m.get("value") {
            Some(Value::Float(f)) => Some(*f),
            Some(Value::Int(i)) => Some(*i as f64),
            _ => None,
        };
        if let (Some(shape), Some(arm), Some(value)) = (str_of(&m, "shape"), str_of(&m, "arm"), value) {
            let unit = str_of(&m, "unit").unwrap_or("").to_string();
            figures.insert((shape.to_string(), arm.to_string()), (value, unit));
        }
    }
    let mut builds = builds.into_iter();
    let (Some(build), None) = (builds.next(), builds.next()) else {
        return Err(format!("{} named no build, or more than one", exe.display()));
    };
    if figures.is_empty() {
        return Err(format!("{} reported no figure", exe.display()));
    }
    Ok(Report { build, figures })
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match two_builds(&args) {
        Ok(table) => {
            for line in table {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[twobuilds] refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Run the two builds, made here or handed over prebuilt, `--runs` times
/// each and interleaved: the table of their figures, its header first, once
/// every process named its build and the two builds named different ones.
fn two_builds(args: &Args) -> Result<Vec<String>, String> {
    let aside = std::env::temp_dir().join(format!("engram-twobuilds-{}", std::process::id()));
    let exe = |arm: &str| aside.join(format!("{arm}{}", std::env::consts::EXE_SUFFIX));
    let result = (|| {
        let (a, b) = match &args.builds {
            Builds::Cargo(cargo) => {
                std::fs::create_dir_all(&aside).map_err(|e| format!("{}: {e}", aside.display()))?;
                (build(cargo, None, &exe("a"))?, build(cargo, Some(&args.feature), &exe("b"))?)
            }
            Builds::Prebuilt(a, b) => (a.clone(), b.clone()),
        };
        let mut reports: [Vec<Report>; 2] = [Vec::new(), Vec::new()];
        for run in 0..args.runs {
            let order = if run % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                let path = if arm == 0 { &a } else { &b };
                eprintln!("[twobuilds] run {} of {}: build {}", run + 1, args.runs, ["A", "B"][arm]);
                reports[arm].push(run_once(path, &args.run)?);
            }
        }
        Ok::<_, String>(reports)
    })();
    // Only the copies a build here put aside; a prebuilt pair is the caller's.
    if matches!(args.builds, Builds::Cargo(_)) {
        let _ = std::fs::remove_dir_all(&aside);
    }
    let reports = result?;

    // Each build named one build, in every process, and not the other's.
    let named = |r: &[Report]| r.iter().map(|p| p.build.clone()).collect::<BTreeSet<_>>();
    let (na, nb) = (named(&reports[0]), named(&reports[1]));
    let (Some(build_a), Some(build_b)) = (na.first(), nb.first()) else {
        return Err("a build ran no process".into());
    };
    if na.len() != 1 || nb.len() != 1 || build_a == build_b {
        return Err(format!(
            "the builds are not told apart: the build without `{}` named {na:?}, the build with it {nb:?}",
            args.feature
        ));
    }

    let builds = match &args.builds {
        Builds::Cargo(cargo) => format!(
            "A = `{}` ({build_a}), B = A with `--features {}` ({build_b})",
            cargo.join(" "),
            args.feature
        ),
        Builds::Prebuilt(a, b) => format!(
            "A = {} ({build_a}), B = {}, the build with `--features {}` ({build_b}), both prebuilt",
            a.display(),
            b.display(),
            args.feature
        ),
    };
    let mut table = vec![format!(
        "# twobuilds: {builds}; {} runs of each, interleaved; the median of the runs' figures [range]",
        args.runs
    )];
    let keys: BTreeSet<(String, String)> = reports.iter().flatten().flat_map(|r| r.figures.keys().cloned()).collect();
    for key in keys {
        let of = |arm: usize| -> Option<(Vec<f64>, String)> {
            let found: Vec<&(f64, String)> = reports[arm].iter().filter_map(|r| r.figures.get(&key)).collect();
            (found.len() == reports[arm].len()).then(|| (found.iter().map(|(v, _)| *v).collect(), found[0].1.clone()))
        };
        let (Some((va, unit)), Some((vb, _))) = (of(0), of(1)) else {
            return Err(format!("{key:?} is missing from a process of one build"));
        };
        let ((ma, la, ha), (mb, lb, hb)) = (median(va), median(vb));
        let (shape, arm) = &key;
        table.push(format!(
            "{shape:<40} {arm:<20} A {ma:>12.3} [{la:.3}-{ha:.3}]  B {mb:>12.3} [{lb:.3}-{hb:.3}] {unit}  B-A {:+.3} ({:+.2}%)",
            mb - ma,
            (mb / ma - 1.0) * 100.0
        ));
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    /// Not a test of its own: the process each build runs in
    /// [`two_prebuilt_executables_are_run_in_place_of_the_builds`], a copy of
    /// this test binary that names its build by the file it was started
    /// from and reports one figure, 1 for `a` and 2 for `b`.
    #[test]
    #[ignore = "run by two_prebuilt_executables_are_run_in_place_of_the_builds, as each build's process"]
    fn a_process_that_names_its_build_by_its_file() {
        let exe = std::env::current_exe().expect("this executable");
        let build = exe.file_stem().and_then(|s| s.to_str()).expect("a file name").to_string();
        let value = if build == "b" { 2 } else { 1 };
        println!("{{\"build\":\"{build}\"}}");
        println!("{{\"build\":\"{build}\",\"shape\":\"named\",\"arm\":\"only\",\"value\":{value},\"unit\":\"ms\"}}");
    }

    /// A host with no toolchain — the benchmark machine, which runs the binaries its
    /// build pod made — runs the two builds made elsewhere: `--prebuilt A B`
    /// takes A as the build without the feature and B as the build with it,
    /// builds nothing, and runs and checks them as it runs its own builds.
    #[test]
    fn two_prebuilt_executables_are_run_in_place_of_the_builds() {
        let dir = std::env::temp_dir().join(format!("engram-twobuilds-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let me = std::env::current_exe().expect("this executable");
        let exe = |name: &str| dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        for name in ["a", "b"] {
            std::fs::copy(&me, exe(name)).expect("a copy of this test binary");
        }
        let (a, b) = (exe("a").display().to_string(), exe("b").display().to_string());
        let args = parse_args(&strings(&[
            "--feature",
            "a-feature",
            "--prebuilt",
            &a,
            &b,
            "--runs",
            "2",
            "--",
            "--ignored",
            "--exact",
            "tests::a_process_that_names_its_build_by_its_file",
            "--nocapture",
        ]))
        .expect("--prebuilt names the two executables");
        assert_eq!(args.builds, Builds::Prebuilt(exe("a"), exe("b")));
        let ran = two_builds(&args);
        // A prebuilt pair is the caller's: it is run, never moved or removed.
        let kept = exe("a").exists() && exe("b").exists();
        let _ = std::fs::remove_dir_all(&dir);
        let table = ran.expect("the two prebuilt executables ran, and named different builds");
        assert!(kept, "a prebuilt executable was removed");
        assert!(
            table[0].contains("(a)") && table[0].contains("(b)") && table[0].contains("both prebuilt"),
            "{table:?}"
        );
        let row = table.iter().find(|l| l.starts_with("named")).expect("the processes' figure");
        // The row's own widths (`A {ma:>12.3}`), so the expectation is no
        // run of spaces a lost continuation could leave.
        assert!(
            row.contains(&format!("A {:>12.3}", 1.0)) && row.contains(&format!("B {:>12.3}", 2.0)),
            "{row}"
        );
    }

    /// `--prebuilt` takes two executables, and two different ones: one
    /// executable run as both builds would quote one build twice as an A/B,
    /// and the builds' own names would tell them apart only if the process
    /// named its build by what it was asked to be.
    #[test]
    fn a_prebuilt_pair_names_two_executables() {
        // Each refused for its own reason. Every refusal carries the usage,
        // which names `--prebuilt`, so the flag's name in a refusal proves
        // nothing: a parser that did not know the flag would pass that.
        for (argv, reason) in [
            (&["--feature", "f", "--prebuilt", "a"][..], "--prebuilt takes two executables"),
            (&["--feature", "f", "--prebuilt", "a", "--", "x"][..], "--prebuilt takes two executables"),
            (&["--feature", "f", "--prebuilt", "a", "a", "--", "x"][..], "--prebuilt names a as both builds"),
        ] {
            let refused = parse_args(&strings(argv)).err().unwrap_or_else(|| panic!("{argv:?} was taken"));
            assert!(refused.contains(reason), "{argv:?} was not refused for `{reason}`: {refused}");
            assert!(!refused.contains("unknown argument"), "{argv:?}: {refused}");
        }
        let cargo =
            parse_args(&strings(&["--feature", "f", "--", "test", "-p", "x", "--", "--ignored"])).expect("parses");
        assert_eq!(cargo.builds, Builds::Cargo(strings(&["test", "-p", "x"])));
        assert_eq!(cargo.run, strings(&["--ignored"]));
    }
}
