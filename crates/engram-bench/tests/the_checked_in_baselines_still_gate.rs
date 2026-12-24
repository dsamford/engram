//! The regression baselines checked in under `measurements/baselines/` must stay
//! usable as the report format evolves: each parses, is comparable with itself,
//! binds its own parameters, and reports no regression against itself.
//!
//! A baseline that stopped parsing would not fail the scheduled gate loudly —
//! `harness report` would exit 1 on the file and a lane that reads only exit 4
//! as "regressed" would carry on green. This test is where that surfaces.

use std::collections::BTreeMap;

use engram_bench::{catalogue, report};

fn baseline(name: &str) -> report::Comparable {
    let path = format!(
        "{}/../../measurements/baselines/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    report::parse(&text).unwrap_or_else(|e| panic!("{path} no longer parses: {e}"))
}

#[test]
fn each_checked_in_baseline_parses_and_gates_clean_against_itself() {
    for (name, workload, quotable_at_least) in [
        ("snb-bi-sf3-cypher.json", "snb-bi", 19),
        ("snb-bi-sf3-cypher_engram.json", "snb-bi", 8),
        // IC7 and IC10 are refused on a typed corpus (their reference texts do
        // epoch arithmetic on a DATETIME), as they are on Neo4j.
        ("snb-interactive-sf3-cypher.json", "snb-interactive", 19),
    ] {
        let b = baseline(name);
        assert_eq!(b.workload, workload, "{name}");
        let quotable = b.rows.iter().filter(|r| r.quotable).count();
        assert!(
            quotable >= quotable_at_least,
            "{name}: {quotable} quotable rows, recorded with {quotable_at_least}"
        );
        assert!(
            b.rows.iter().filter(|r| r.quotable).all(|r| r.probe.is_some()),
            "{name}: a quotable row carries no binding, so a parameter change could not be seen"
        );
        report::compare(&[&b, &b]).unwrap_or_else(|e| panic!("{name} refuses itself: {e}"));
        assert!(report::parameter_mismatches(&b, &b).is_empty(), "{name}");
        assert!(report::regressions(&b, &b, 0.0).is_empty(), "{name}");
        // and as the README gates it: two repetitions, a 5 ms floor
        assert!(
            report::regressions_in_every(&b, &[&b, &b], 0.0, 5.0).is_empty(),
            "{name}"
        );
    }
}

/// Whether `recorded` is `template` with each `${name}` replaced by some text:
/// what a candidate from this tree, binding the baseline's own parameters,
/// would issue. A template with no placeholders must match exactly. (The BI
/// dialects bind natively and record the template itself; the Interactive
/// texts are rendered, so their recorded statement carries the values.)
fn renders_to(template: &str, recorded: &str) -> bool {
    let mut parts = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find("${") {
        let Some(j) = rest[i..].find('}') else {
            return template == recorded;
        };
        parts.push(&rest[..i]);
        rest = &rest[i + j + 1..];
    }
    parts.push(rest);
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if parts.len() == 1 {
        return template == recorded;
    }
    if recorded.len() < first.len() + last.len()
        || !recorded.starts_with(first)
        || !recorded.ends_with(last)
    {
        return false;
    }
    let (mut at, end) = (first.len(), recorded.len() - last.len());
    for mid in &parts[1..parts.len() - 1] {
        match recorded[at..end].find(mid) {
            Some(k) => at += k + mid.len(),
            None => return false,
        }
    }
    true
}

#[test]
fn the_template_matcher_is_exact_where_it_must_be() {
    assert!(renders_to("MATCH (n) RETURN n", "MATCH (n) RETURN n"));
    assert!(!renders_to("MATCH (n) RETURN n", "MATCH (n) RETURN n LIMIT 1"));
    let t = "MATCH (p:Person {id: ${personId}}) WHERE p.name = '${name}' RETURN p";
    assert!(renders_to(t, "MATCH (p:Person {id: 17049}) WHERE p.name = 'Faisal' RETURN p"));
    assert!(!renders_to(t, "MATCH (p:Person {id: 17049}) WHERE p.name = 'Faisal' RETURN q"));
    assert!(!renders_to(t, "MATCH (p:Post {id: 1}) WHERE p.name = 'x' RETURN p"));
}

/// Each baseline, the dialect it ran, and whether the gate has to answer
/// "same questions?" key by key. Each is decided by its digest: the BI
/// baselines were recorded under `snb-bi` digest `1e527223a70f57eb` (the file
/// read with CRLF line endings, before two notes were reworded) and the
/// Interactive one under its own earlier digest, each a declared pair with
/// this tree's.
const BASELINES: [(&str, &str, &str, bool); 3] = [
    ("snb-bi-sf3-cypher.json", "snb-bi", "cypher", false),
    ("snb-bi-sf3-cypher_engram.json", "snb-bi", "cypher_engram", false),
    ("snb-interactive-sf3-cypher.json", "snb-interactive", "cypher", false),
];

#[test]
fn each_checked_in_baseline_gates_a_candidate_built_from_this_tree() {
    // The candidate a run of THIS tree would record against the baseline's own
    // parameters: this tree's family digest, and per key the statement this
    // tree's catalogue would issue. The gate must reach a verdict on it. The
    // failure this guards is the silent one: a catalogue edit that changes a
    // baselined statement, or moves the digest with no way to show it did not,
    // leaves the scheduled gate refusing every run from then on.
    for (name, family, dialect, per_key) in BASELINES {
        let b = baseline(name);
        let fam = catalogue::family(family).expect("family");
        let cat = fam.load().expect("the family parses");
        let dialect = catalogue::Dialect::parse(dialect).expect("dialect");
        // key -> query, as the runner builds keys
        let mut query_of = BTreeMap::new();
        for q in cat.query_names(fam.queries_path).expect("query names") {
            query_of.insert(q.clone(), q.clone());
            let variants = cat.variants(fam.queries_path, &q).expect("variants");
            if variants.len() > 1 {
                for (label, _) in &variants {
                    query_of.insert(catalogue::variant_key(&q, label), q.clone());
                }
            }
        }
        let mut cand = b.clone();
        cand.catalogue_family_digests
            .insert(family.to_string(), format!("{:016x}", fam.digest()));
        for row in &mut cand.rows {
            let q = query_of.get(&row.key).unwrap_or_else(|| {
                panic!("{name}: `{}` is no longer a query of `{family}`", row.key)
            });
            let entry = cat
                .query(fam.queries_path, q, dialect)
                .unwrap_or_else(|e| panic!("{name}: `{}`: {e}", row.key));
            if !entry.status.runnable() {
                row.statement = None;
                row.quotable = false;
                row.cause = Some("query_status_unmappable".into());
                continue;
            }
            row.statement = match &row.statement {
                Some(was) if renders_to(&entry.text, was) => Some(was.clone()),
                _ => Some(entry.text.clone()),
            };
        }
        match report::gate_compare(&b, &cand) {
            Ok(report::SameQuestions::Digest) => assert!(!per_key, "{name}: decided by digest"),
            Ok(report::SameQuestions::Statements { keys, .. }) => {
                assert!(per_key, "{name}: needed a per-key answer");
                let timed = b.rows.iter().filter(|r| r.quotable).count();
                assert_eq!(keys, timed, "{name}: every timed key was checked");
            }
            Err(why) => panic!(
                "\n{name} can no longer gate a run of this tree: {why}\n\n\
                 Either a statement this baseline timed changed (re-record the baseline \
                 against the current text, on its rig and protocol: \
                 measurements/baselines/README.md), or the baseline cannot show key by \
                 key that it asked the same questions."
            ),
        }
    }
}

#[test]
fn bi17_is_not_in_the_baselines() {
    // bi17 is run apart from the family battery (it is the heaviest query in
    // the set), and the baselines' query lists leave it out by name.
    for name in ["snb-bi-sf3-cypher.json", "snb-bi-sf3-cypher_engram.json"] {
        let b = baseline(name);
        assert!(
            b.rows.iter().all(|r| !r.key.starts_with("bi17")),
            "{name} carries bi17"
        );
        assert!(
            b.rows.iter().all(|r| r.why.as_deref() != Some("status abandoned-upstream")),
            "{name}: a row was abandoned after a timeout"
        );
    }
}
