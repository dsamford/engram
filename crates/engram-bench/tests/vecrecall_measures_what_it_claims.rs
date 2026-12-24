//! `vecrecall`, run end to end as a binary: on a small synthetic set its
//! exact arm reports recall 1.0 at every k, its approximate arm clears the
//! 0.95 floor, the document carries its stamps, and two runs over one seed
//! report the same recall.
//!
//! The rig is declared with `--allow-rig-mismatch`: this runs wherever the
//! test suite runs, and the machine is not a registered rig. The recorded
//! mismatch makes the DOCUMENT fail, which is the harness's rule, so the test
//! reads the figures and the failure list rather than the exit code alone.

use std::path::Path;
use std::process::Command;

use engram_cypher::Value;
use engram_cypher::json::from_json;

fn run(out: &Path, seed: u64) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_vecrecall"))
        .args([
            "--dataset",
            &format!("synthetic:2000:16:{seed}"),
            "--queries",
            "20",
            "--k",
            "10,50",
            "--exact-max",
            "100",
            "--rig",
            "vecrecall-test:local:4:none:4096",
            "--allow-rig-mismatch",
            "--thread-cap",
            "1",
            "--cache-mb",
            "0",
            "--json",
            out.to_str().expect("utf-8 path"),
        ])
        .output()
        .expect("vecrecall runs");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn doc(path: &Path) -> std::collections::BTreeMap<String, Value> {
    let text = std::fs::read_to_string(path).expect("the document was written");
    match from_json(&text).expect("the document parses") {
        Value::Map(m) => m,
        other => panic!("not an object: {other:?}"),
    }
}

/// `(arm, k) -> recall` from a document.
fn recalls(m: &std::collections::BTreeMap<String, Value>) -> Vec<(String, i64, f64)> {
    let Some(Value::List(arms)) = m.get("arms") else {
        panic!("no arms: {m:?}");
    };
    let mut out = Vec::new();
    for a in arms.iter() {
        let Value::Map(a) = a else { panic!("{a:?}") };
        let Some(Value::Str(name)) = a.get("arm") else { panic!("{a:?}") };
        let Some(Value::List(rows)) = a.get("results") else { panic!("{a:?}") };
        for r in rows.iter() {
            let Value::Map(r) = r else { panic!("{r:?}") };
            let (Some(Value::Int(k)), Some(Value::Float(recall))) = (r.get("k"), r.get("recall"))
            else {
                panic!("{r:?}")
            };
            out.push((name.clone(), *k, *recall));
        }
    }
    out
}

#[test]
fn a_small_run_measures_both_arms_and_is_reproducible() {
    let dir = std::env::temp_dir().join(format!("vecrecall-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (first, second) = (dir.join("a.json"), dir.join("b.json"));
    let (code, err) = run(&first, 7);
    let m = doc(&first);

    // The figures.
    let r = recalls(&m);
    assert_eq!(r.len(), 4, "two arms by two k: {r:?}");
    for (arm, k, recall) in &r {
        match arm.as_str() {
            "exact" => assert_eq!(*recall, 1.0, "the exact arm at k={k} is exact: {err}"),
            "ann" => assert!(*recall >= 0.95, "the approximate arm at k={k}: {recall}"),
            other => panic!("unknown arm {other}"),
        }
    }

    // The stamps.
    for key in ["rig", "rig_check", "fairness", "fairness_check", "engine_version", "memory"] {
        assert!(m.contains_key(key), "the document carries `{key}`");
    }
    assert_eq!(m.get("workload"), Some(&Value::Str("vecrecall".into())));

    // The allowed rig mismatch is the only failure, and it fails the run.
    let Some(Value::List(failures)) = m.get("failures") else {
        panic!("no failures list");
    };
    assert!(
        failures
            .iter()
            .all(|f| matches!(f, Value::Str(s) if s.contains("rig"))),
        "only the rig may fail this run: {failures:?}"
    );
    assert_eq!(
        code != 0,
        !failures.is_empty(),
        "the exit code follows the document: {err}"
    );

    // Two runs over one seed agree on every recall figure.
    let _ = run(&second, 7);
    assert_eq!(recalls(&doc(&second)), r);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_without_its_stamps_is_refused() {
    let o = Command::new(env!("CARGO_BIN_EXE_vecrecall"))
        .args(["--dataset", "synthetic:100:4:1", "--queries", "2", "--k", "5"])
        .output()
        .expect("vecrecall runs");
    assert_ne!(o.status.code(), Some(0));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("--rig"), "{err}");
}
