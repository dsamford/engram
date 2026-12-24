//! The `retrieval` family holds one application's retrieval statements exactly
//! as it sends them, and Engram's own reader is held to every one.
//!
//! The family exists so Engram can later be timed against Neo4j on the
//! statements an application actually runs. Before any timing means anything,
//! three things have to hold, and each test below is one of them:
//!
//! * the family is registered and says what its statuses mean;
//! * Engram's parser reads every text — or, where it cannot, the entry SAYS so,
//!   and the test fails the day that stops being true in either direction. A
//!   gap that closes is a promotion somebody has to make, not a silent pass;
//! * every `$param` a text uses is declared, typed, and read back by the same
//!   reader the harness uses, so a later lane cannot bind a statement the
//!   catalogue never described.
//!
//! The fourth — that each entry's `source_file` exists — needs the
//! application's tree, which is not part of this repository. It runs when
//! `APPLICATION_TREE_ROOT` names that tree and says plainly that it skipped
//! when it does not.
//!
//! The family is the application's own statements, so a published tree does
//! not carry it (see the crate's `build.rs`), and there this file compiles to
//! nothing.
#![cfg(application_families)]

use std::collections::{BTreeMap, BTreeSet};

use engram_bench::catalogue::{self, Dialect, RETRIEVAL, Status};
use engram_cypher::json::from_json;
use engram_cypher::{
    MIN_PARSER_STACK_BYTES, Stmt, TokenKind, Value, parse_any, parse_statement, tokenize,
};

/// Every entry Engram's parser does NOT read yet, with the feature it lacks.
///
/// Each entry here carries the line `Engram parse gap: <feature>.` in its
/// `notes`, and the test holds the two together: an entry that fails to parse
/// without being listed fails the test, and so does a listed entry that
/// parses. When Engram gains the feature, remove the pair here and the note
/// there — the entry has been promoted.
///
/// Empty: `vec_constrained_exact` (the constrained search's exact arm) was
/// the last entry, for want of the unquoted `vector.similarity.cosine`, whose
/// first segment the lexer reserves as the keyword VECTOR. The parser now
/// reads a reserved word as a function-name segment (`Parser::call_name_ahead`).
const PARSE_GAPS: &[(&str, &str)] = &[];

type Map = BTreeMap<String, Value>;

fn root() -> Map {
    match from_json(RETRIEVAL.source) {
        Ok(Value::Map(m)) => m,
        other => panic!("retrieval.json is not a JSON object: {other:?}"),
    }
}

fn obj<'a>(m: &'a Map, k: &str, at: &str) -> &'a Map {
    match m.get(k) {
        Some(Value::Map(x)) => x,
        other => panic!("{at}.{k} is not an object: {other:?}"),
    }
}

fn string<'a>(m: &'a Map, k: &str, at: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("{at}.{k} is not a string: {other:?}"),
    }
}

fn list<'a>(m: &'a Map, k: &str, at: &str) -> &'a [Value] {
    match m.get(k) {
        Some(Value::List(l)) => l,
        other => panic!("{at}.{k} is not a list: {other:?}"),
    }
}

fn queries() -> Map {
    obj(&root(), "queries", "retrieval").clone()
}

/// Every text an entry sends: its `cypher` text, then each instance's, labelled.
fn texts(key: &str, entry: &Map) -> Vec<(String, String)> {
    let mut out = vec![(
        key.to_string(),
        string(obj(entry, "cypher", key), "text", key).to_string(),
    )];
    if let Some(Value::List(inst)) = entry.get("instances") {
        for (i, v) in inst.iter().enumerate() {
            let Value::Map(m) = v else {
                panic!("{key}.instances[{i}] is not an object")
            };
            let at = format!("{key}.instances[{i}]");
            out.push((
                format!("{key} [{}]", string(m, "name", &at)),
                string(m, "text", &at).to_string(),
            ));
        }
    }
    out
}

fn notes(key: &str, entry: &Map) -> Vec<String> {
    list(entry, "notes", key)
        .iter()
        .map(|v| match v {
            Value::Str(s) => s.clone(),
            other => panic!("{key}.notes holds a non-string: {other:?}"),
        })
        .collect()
}

/// The `$name`s in a text, in order of first appearance, by Engram's own lexer
/// — so a `$` inside a string literal, a comment or a backticked name is not a
/// parameter, exactly as the engine will see it.
fn params_in(label: &str, text: &str) -> Vec<String> {
    let toks =
        tokenize(text).unwrap_or_else(|e| panic!("{label}: Engram's lexer refuses the text: {e}"));
    let mut out: Vec<String> = Vec::new();
    for t in toks {
        if let TokenKind::Param(n) = t.kind {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

#[test]
fn the_family_is_registered_loads_and_declares_exactly_the_statuses_it_uses() {
    assert_eq!(
        catalogue::family("retrieval").map(|f| f.name),
        Some("retrieval")
    );
    assert_eq!(
        catalogue::family_for_workload("retrieval").map(|f| f.name),
        Some("retrieval")
    );
    assert!(
        catalogue::FAMILIES.iter().any(|f| f.name == "retrieval"),
        "a run stamps every family in FAMILIES; the retrieval family must be among them"
    );

    let r = root();
    assert_eq!(string(&r, "family", "retrieval"), "retrieval");
    let commit = string(obj(&r, "provenance", "retrieval"), "commit", "provenance");
    assert!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "provenance.commit must be the full sha the texts were extracted at, got `{commit}`"
    );
    // A published catalogue names no host: a statement that needs one is not a
    // statement this family should hold.
    assert!(
        !RETRIEVAL.source.contains("://"),
        "retrieval.json names a URL"
    );

    let declared: BTreeSet<String> = obj(&r, "status_values", "retrieval")
        .keys()
        .cloned()
        .collect();
    let cat = RETRIEVAL.load().expect("the retrieval family parses");
    let names = cat.query_names(RETRIEVAL.queries_path).expect("queries");
    assert!(
        names.len() >= 40,
        "the family holds {} statements; it was transcribed with 46",
        names.len()
    );
    let mut used = BTreeSet::new();
    for n in &names {
        let c = cat
            .query(RETRIEVAL.queries_path, n, Dialect::Cypher)
            .expect("cypher entry");
        assert_eq!(
            c.status,
            Status::Unverified,
            "{n}: nothing in this family has been executed, so nothing may claim more than `unverified`"
        );
        assert!(!c.text.trim().is_empty(), "{n}: empty cypher text");
        used.insert(c.status.as_str().to_string());
        for d in [Dialect::CypherLadybug, Dialect::Sql] {
            let e = cat
                .query(RETRIEVAL.queries_path, n, d)
                .expect("dialect entry");
            let Status::Unsupported(reason) = &e.status else {
                panic!(
                    "{n} [{}]: the application sends no such text, so the entry must be unsupported",
                    d.key()
                );
            };
            assert!(
                !reason.trim().is_empty(),
                "{n} [{}]: unsupported with no reason",
                d.key()
            );
            used.insert(e.status.as_str().to_string());
        }
    }
    assert_eq!(
        declared, used,
        "status_values must declare exactly the statuses the family uses"
    );
}

#[test]
fn every_cypher_text_parses_with_engrams_own_reader_or_is_a_declared_gap() {
    let qs = queries();
    // The parser recurses per expression level; give it the stack it documents
    // needing rather than whatever the test thread happened to get.
    let failures: BTreeMap<String, Vec<(String, String)>> = std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(move || {
            let mut failures: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
            for (key, v) in &qs {
                let Value::Map(entry) = v else {
                    panic!("{key} is not an object")
                };
                let ddl = string(entry, "kind", key).starts_with("ddl_");
                for (label, text) in texts(key, entry) {
                    // DDL is a schema command, which only `parse_any` reads, and it
                    // must come back AS one; every other text is a query, read by
                    // `parse_statement` as a Bolt RUN of it would be.
                    let res = if ddl {
                        match parse_any(&text) {
                            Ok(Stmt::Schema(_)) => Ok(()),
                            Ok(Stmt::Query(_)) => {
                                Err("parsed as a QUERY, not a schema command".to_string())
                            }
                            Ok(Stmt::Admin(_)) => Err(
                                "parsed as an ADMINISTRATIVE statement, not a schema command".to_string(),
                            ),
                            Err(e) => Err(e.to_string()),
                        }
                    } else {
                        parse_statement(&text)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    };
                    if let Err(e) = res {
                        failures.entry(key.clone()).or_default().push((label, e));
                    }
                }
            }
            failures
        })
        .expect("spawn the parsing thread")
        .join()
        .expect("the parsing thread panicked");

    let qs = queries();
    let gaps: BTreeMap<&str, &str> = PARSE_GAPS.iter().copied().collect();
    let mut wrong = Vec::new();
    for (key, v) in &qs {
        let Value::Map(entry) = v else { unreachable!() };
        let declared: Vec<String> = notes(key, entry)
            .into_iter()
            .filter(|n| n.starts_with("Engram parse gap: "))
            .collect();
        let n_texts = texts(key, entry).len();
        let failed = failures.get(key).map_or(0, Vec::len);
        match gaps.get(key.as_str()) {
            None => {
                if failed > 0 {
                    wrong.push(format!(
                        "{key}: Engram's parser refuses {failed} of its {n_texts} text(s) and no gap is declared: {:?}",
                        failures[key]
                    ));
                }
                if !declared.is_empty() {
                    wrong.push(format!(
                        "{key}: its notes declare {declared:?} but PARSE_GAPS does not list it"
                    ));
                }
            }
            Some(feature) => {
                if failed < n_texts {
                    wrong.push(format!(
                        "{key}: listed as needing `{feature}`, but {} of its {n_texts} text(s) now PARSE. Promote it: \
                         remove it from PARSE_GAPS and its `Engram parse gap` note.",
                        n_texts - failed
                    ));
                }
                let want = format!("Engram parse gap: {feature}.");
                if declared != [want.clone()] {
                    wrong.push(format!(
                        "{key}: its notes must declare exactly `{want}`, found {declared:?}"
                    ));
                }
            }
        }
    }
    for (key, _) in PARSE_GAPS {
        assert!(
            qs.contains_key(*key),
            "PARSE_GAPS names `{key}`, which the family does not hold"
        );
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn every_parameter_a_text_uses_is_declared_typed_and_read_back_by_the_harness_reader() {
    let r = root();
    let declared = obj(obj(&r, "parameters", "retrieval"), "declared", "parameters");
    let cat = RETRIEVAL.load().expect("parses");
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut wrong = Vec::new();

    for (key, v) in obj(&r, "queries", "retrieval") {
        let Value::Map(entry) = v else { unreachable!() };
        let all = texts(key, entry);
        // The rendered-placeholder rule, checked the way the harness checks a
        // statement before sending it: `${` would be a text substitution this
        // family does not do.
        for (label, text) in &all {
            if catalogue::has_unbound(text) {
                wrong.push(format!(
                    "{label}: holds a `${{...}}` placeholder; this family's parameters are `$name`"
                ));
            }
            used.extend(params_in(label, text));
        }
        // The entry's own declaration: its canonical text's parameters, in order.
        let want = params_in(key, &all[0].1);
        let got: Vec<(String, String)> = list(entry, "parameters", key)
            .iter()
            .map(|p| {
                let Value::Map(m) = p else {
                    panic!("{key}.parameters holds a non-object")
                };
                (
                    string(m, "name", key).to_string(),
                    string(m, "type", key).to_string(),
                )
            })
            .collect();
        let got_names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        if got_names != want.iter().map(String::as_str).collect::<Vec<_>>() {
            wrong.push(format!(
                "{key}: declares parameters {got_names:?}, its text uses {want:?}"
            ));
        }
        for (name, ty) in &got {
            match declared.get(name) {
                Some(Value::Map(d)) if string(d, "type", name) == ty => {}
                Some(Value::Map(d)) => wrong.push(format!(
                    "{key}: types ${name} as {ty}, the family declares {}",
                    string(d, "type", name)
                )),
                _ => {}
            }
        }
        // The harness reads parameters through `Catalogue::variants`; it must
        // see the same declaration this test just checked.
        let vs = cat
            .variants(RETRIEVAL.queries_path, key)
            .unwrap_or_else(|e| panic!("{key}: the harness reader refuses its parameters: {e}"));
        let read: Vec<(String, String)> = vs
            .into_iter()
            .flat_map(|(_, specs)| specs.into_iter().map(|s| (s.name, s.ty)))
            .collect();
        if read != got {
            wrong.push(format!(
                "{key}: Catalogue::variants reads {read:?}, the entry declares {got:?}"
            ));
        }
    }

    let names: BTreeSet<String> = declared.keys().cloned().collect();
    let undeclared: Vec<_> = used.difference(&names).collect();
    let unused: Vec<_> = names.difference(&used).collect();
    if !undeclared.is_empty() {
        wrong.push(format!(
            "used by a text but not in parameters.declared: {undeclared:?}"
        ));
    }
    if !unused.is_empty() {
        wrong.push(format!(
            "in parameters.declared but used by no text: {unused:?}"
        ));
    }
    for (name, d) in declared {
        let Value::Map(d) = d else {
            panic!("parameters.declared.{name} is not an object")
        };
        let ty = string(d, "type", name);
        assert!(
            ["STRING", "INT", "BOOLEAN", "FLOAT[]", "STRING[]"].contains(&ty),
            "${name}: type `{ty}` is outside the vocabulary params::coerce reads"
        );
        assert!(
            !string(d, "meaning", name).trim().is_empty(),
            "${name} has no meaning"
        );
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn every_source_file_exists_in_the_application_tree_when_application_tree_root_is_set() {
    let qs = queries();
    // What can be checked without the tree: every entry names a relative,
    // forward-slashed path and a line, so the check below has something to do.
    let mut files: Vec<(String, String)> = Vec::new();
    for (key, v) in &qs {
        let Value::Map(entry) = v else { unreachable!() };
        let f = string(entry, "source_file", key);
        assert!(
            !f.is_empty() && !f.contains('\\') && !f.contains(':') && !f.starts_with('/'),
            "{key}: source_file `{f}` must be a path relative to the application's root"
        );
        assert!(
            matches!(entry.get("source_line"), Some(Value::Int(n)) if *n > 0),
            "{key}: source_line must be a positive line number"
        );
        files.push((key.clone(), f.to_string()));
        if let Some(Value::List(also)) = entry.get("also_sent_from") {
            for a in also.iter() {
                let Value::Str(site) = a else {
                    panic!("{key}.also_sent_from holds a non-string")
                };
                let (path, line) = site
                    .rsplit_once(':')
                    .unwrap_or_else(|| panic!("{key}: `{site}` is not path:line"));
                assert!(
                    line.parse::<u32>().is_ok_and(|n| n > 0),
                    "{key}: `{site}` has no line number"
                );
                files.push((key.clone(), path.to_string()));
            }
        }
    }

    let Some(root) = std::env::var_os("APPLICATION_TREE_ROOT") else {
        eprintln!(
            "SKIPPED the source-file existence check: APPLICATION_TREE_ROOT is not set. Point it at the \
             application's checkout to check the {} source files the retrieval family names.",
            files.len()
        );
        return;
    };
    let root = std::path::PathBuf::from(root);
    assert!(
        root.is_dir(),
        "APPLICATION_TREE_ROOT={} is not a directory",
        root.display()
    );
    let missing: Vec<_> = files
        .iter()
        .filter(|(_, f)| !root.join(f).is_file())
        .collect();
    assert!(
        missing.is_empty(),
        "source files named by the retrieval family are missing under {}: {missing:?}",
        root.display()
    );
}
