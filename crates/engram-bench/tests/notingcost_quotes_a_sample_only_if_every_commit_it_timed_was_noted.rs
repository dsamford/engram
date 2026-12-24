//! `notingcost` times the commits that noting a commit's point is weighed
//! against (ledger L-1116), from a build of engram-graph with none of its
//! test features: engram-bench enables none, so the `Graph` it times is the
//! one a serving build lays out. A sample is quoted only if every commit it
//! timed was noted — the graph's visible point its noted point once the
//! writers have ended — and its operations made the commits they make at
//! least, a bulk load one for each row put. Each refusal names what the
//! sample lacked.

use std::process::Command;

use engram_bench::noting::{self, PAIRS, Sample, Shape};

#[test]
fn notingcost_quotes_a_sample_only_if_every_commit_it_timed_was_noted() {
    // Every shape from two writers at once, at a test's size: quoted, and
    // what its operations made counted.
    for shape in Shape::ALL {
        let ops = if shape == Shape::BulkIngest { 1 } else { 20 };
        let s = noting::sample(shape, 2, ops).expect("a sample");
        assert_eq!(noting::refused(&s), None, "{s:?}");
        assert_eq!(s.visible_point, s.commit_point, "{s:?}");
        assert!(s.commits >= 2 * ops as u64 * shape.least_commits(), "{s:?}");
        assert!(s.ns_a_commit() > 0.0 && s.ns_a_commit() <= s.ns_an_op(), "{s:?}");
    }
    // A bulk load commits its rows one by one: its commits are counted.
    let bulk = noting::sample(Shape::BulkIngest, 1, 1).expect("a bulk load");
    assert!(bulk.commits_an_op() >= PAIRS as f64, "a bulk load's rows were not committed one by one: {bulk:?}");

    // Refused, each by name: a commit left between its rows becoming
    // visible and the graph noting it,
    let rows = noting::sample(Shape::RowPuts, 1, 10).expect("row puts");
    let unnoted = Sample {
        visible_point: rows.commit_point + 1,
        ..rows.clone()
    };
    let why = noting::refused(&unnoted).expect("a visible point past the noted one");
    assert!(why.contains("is not the noted point"), "{why}");
    // fewer commits than the operations make,
    let short = Sample { commits: 9, ..rows };
    let why = noting::refused(&short).expect("fewer commits than ten row puts make");
    assert!(why.contains("9 commit(s) published, where the writers' 10 operation(s) make 10 at least"), "{why}");
    // and a bulk load that committed once, which is one without bulk ingest.
    let once = Sample { commits: 1, ..bulk };
    let why = noting::refused(&once).expect("a bulk load that committed once");
    assert!(why.contains("bulk ingest"), "{why}");
}

#[test]
fn notingcost_reports_every_shape_at_every_writer_count_and_refuses_an_option_by_name() {
    let out = Command::new(env!("CARGO_BIN_EXE_notingcost"))
        .args(["--writers", "1,2", "--samples", "1", "--row-puts", "10", "--transactions", "5", "--loads", "1"])
        .output()
        .expect("notingcost runs");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    let text = String::from_utf8_lossy(&out.stdout);
    for shape in Shape::ALL {
        for writers in [1, 2] {
            let row = format!("| {} | {writers} |", shape.name());
            assert!(text.lines().any(|l| l.starts_with(&row)), "no row `{row}`: {text}");
        }
    }
    let out = Command::new(env!("CARGO_BIN_EXE_notingcost")).args(["--samples", "0"]).output().expect("notingcost runs");
    assert_eq!(out.status.code(), Some(2));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--samples takes a number of one or more, not `0`"), "{said}");
}
