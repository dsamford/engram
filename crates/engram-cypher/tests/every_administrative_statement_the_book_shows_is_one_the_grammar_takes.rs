//! Every administrative statement the book shows is one the grammar takes
//! (remediation plan G7). The docs gate holds each statement a page names to
//! a row of its register by the statement's family and words; only the
//! parser can say whether a variant of a family — a mode, a clause — is one
//! it has. So every concrete line of a `cypher` block in the book's using and
//! reference chapters is parsed here, and a line the parser recognises as
//! administrative and then refuses is a statement the book promises and the
//! server refuses.
//!
//! A line written as a template — `[optional]` parts, `a | b` alternatives,
//! `…` — is no statement to parse, and is left to the gate. The realm and
//! namespace placeholders the book writes (`r`, `n`, `r/n`) are read as
//! numbers.

use std::path::{Path, PathBuf};

use engram_cypher::admin::is_administrative;
use engram_cypher::{Stmt, parse_any};

/// The chapters whose statements an operator copies: the docs gate's own.
const CHAPTERS: [&str; 2] = ["using", "reference"];

/// Fewer concrete statements than this, and the scan has stopped reading the
/// book rather than found it right.
const AT_LEAST: usize = 30;

fn book() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/book/src")
}

fn pages(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            pages(&p, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            out.push(p);
        }
    }
}

/// Every line of a `cypher` block in `text`, its comment cut, by its line
/// number.
fn cypher_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut fence: Option<&str> = None;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if let Some(lang) = t.strip_prefix("```") {
            fence = match fence {
                None => Some(lang.trim()),
                Some(_) => None,
            };
            continue;
        }
        if fence != Some("cypher") {
            continue;
        }
        let mut t = t;
        for marker in [" --", " //"] {
            if let Some(at) = t.find(marker) {
                t = t[..at].trim_end();
            }
        }
        if !t.is_empty() && !t.starts_with("--") && !t.starts_with("//") {
            out.push((i + 1, t.to_string()));
        }
    }
    out
}

/// A line written as a template rather than as a statement: optional parts
/// in brackets (`[IF EXISTS]`, though not a list such as `['eu', 'uk']`),
/// alternatives, a placeholder in angle brackets, or an elision.
fn template(line: &str) -> bool {
    line.contains('…')
        || line.contains('|')
        || line.contains('<')
        || line
            .match_indices('[')
            .any(|(i, _)| line[i + 1..].starts_with(|c: char| c.is_ascii_uppercase()))
}

/// The line with the book's realm and namespace placeholders read as
/// numbers.
fn instantiated(line: &str) -> String {
    line.split_whitespace()
        .map(|w| match w {
            "r/n" => "7/1",
            "r" => "7",
            "n" => "1",
            w => w,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Why the parser does not take `stmt` as an administrative statement, if
/// it does not.
fn refused(stmt: &str) -> Option<String> {
    match parse_any(stmt) {
        Ok(Stmt::Admin(_)) => None,
        Ok(other) => Some(format!("parsed as {other:?}, not as an administrative statement")),
        Err(e) => Some(e.to_string()),
    }
}

#[test]
fn every_administrative_statement_the_book_shows_is_one_the_grammar_takes() {
    // The check bites on what the docs gate cannot see: a mode the grammar
    // has no word for, and a clause it has no form of, each in a family it
    // has.
    for wrong in [
        "ALTER PROPERTY p ON GRAPH 7/1 ENCRYPT WITH KEY k MODE DETERMINISTIC",
        "SHOW PRIVILEGES FOR GROUP admins",
    ] {
        assert!(is_administrative(wrong), "`{wrong}` is not recognised as administrative");
        assert!(refused(wrong).is_some(), "`{wrong}` was taken");
    }

    let root = book();
    let mut files = Vec::new();
    for chapter in CHAPTERS {
        pages(&root.join(chapter), &mut files);
    }
    files.sort();
    let (mut checked, mut templates, mut wrong) = (0usize, 0usize, Vec::new());
    for f in &files {
        let text = std::fs::read_to_string(f).expect("a page of the book");
        let page = f.strip_prefix(&root).unwrap_or(f).display().to_string();
        for (n, line) in cypher_lines(&text) {
            let stmt = instantiated(&line);
            if !is_administrative(&stmt) {
                continue;
            }
            if template(&line) {
                templates += 1;
                continue;
            }
            checked += 1;
            if let Some(why) = refused(&stmt) {
                wrong.push(format!("{page}:{n}: `{line}`: {why}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "the book shows administrative statements the grammar refuses:\n{}",
        wrong.join("\n")
    );
    assert!(
        checked >= AT_LEAST,
        "{checked} concrete administrative statement(s) and {templates} template(s) across {} page(s) \
         under {}: fewer than {AT_LEAST}, so the scan no longer reads the book",
        files.len(),
        root.display()
    );
}
