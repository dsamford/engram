//! `purgecost` times a history purge of a data directory's log, and what
//! the writers beside it waited (ledger L-814), and quotes a round only
//! where it measured that: the purge dropped records, its three phases were
//! told in order, records were appended while its first phase read the log,
//! and a writer's commit was waiting while its second phase held the
//! group-commit mutex and the log latch. A round with no writer waiting on
//! that second phase says nothing about what it costs a writer, and is
//! refused, its figures not printed.
//!
//! Run here at a size that makes the run quick; what it measures is the
//! pod's to run (`measurements/security-v12.md`).

use std::process::{Command, Output};

fn purgecost(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_purgecost")).args(args).output().expect("purgecost runs")
}

fn said(out: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The number after `"key":` in a JSON line.
fn field(line: &str, key: &str) -> f64 {
    let at = line.find(&format!("\"{key}\":")).unwrap_or_else(|| panic!("no {key} in {line}"));
    let rest = &line[at + key.len() + 3..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().unwrap_or_else(|_| panic!("{key} is not a number in {line}"))
}

#[test]
fn purgecost_quotes_a_purge_only_with_writers_waiting_on_it() {
    let small = ["--rows", "3000", "--superseded", "0.5", "--rounds", "2", "--baseline-secs", "0.2"];

    // Two writers beside the purge: every round quoted.
    let mut args = small.to_vec();
    args.extend(["--writers", "2"]);
    let out = purgecost(&args);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let rounds: Vec<&str> = stdout.lines().filter(|l| l.starts_with("{\"purge_round\"")).collect();
    assert_eq!(rounds.len(), 2, "each round's line: {}", said(&out));
    for r in &rounds {
        assert!(field(r, "dropped") >= 1.0, "a quoted round's purge dropped records: {r}");
        assert!(field(r, "from_memory") >= 1.0, "and took records appended during its first phase: {r}");
        assert!(field(r, "phase2_writes") >= 1.0, "and had a writer waiting on its second phase: {r}");
        assert!(field(r, "phase1_ms") >= 0.0 && field(r, "phase2_ms") >= 0.0, "{r}");
    }
    assert!(
        stdout.lines().any(|l| l.starts_with("{\"purge\":") && l.contains("\"rounds\":2")),
        "the summary of the rounds quoted: {}",
        said(&out)
    );

    // No writer beside it: nothing waited on its second phase, so no round
    // is quoted and no figure printed.
    let mut args = small.to_vec();
    args.extend(["--writers", "0"]);
    let out = purgecost(&args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "a purge with no writer waiting on it is refused: {}", said(&out));
    assert!(!stdout.contains("\"purge_round\"") && !stdout.contains("\"purge\":"), "no figure was printed: {stdout}");
    assert!(
        stderr.contains("NOT QUOTED") && stderr.contains("second phase"),
        "the refusal says what the round lacked: {stderr}"
    );
}
