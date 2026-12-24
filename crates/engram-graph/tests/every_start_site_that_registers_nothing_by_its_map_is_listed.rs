//! Every site that answers that a start sought by its map registers nothing
//! is listed, with its reason (ledger L-2451).
//!
//! Each call that can reach `note_row_restriction` states its site's
//! `StartWhere`. `NoWhere` and `UnderAWhere` say what the site's clause holds.
//! `CannotSay` registers nothing and is counted where a recording transaction
//! reaches it, a gap with its own number. Such a site is easy to write and
//! hard to see, so this reads engram-graph's sources, finds each `CannotSay`
//! outside the one function that counts it, names the function it is in by
//! rustfmt's layout (a function's body ends at a `}` alone at its own
//! indent), and holds them to the list below: a site not listed, a count that
//! changed, and a listed site that has gone each fail, so a new site is
//! argued before it lands.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The answers that register nothing by the map and are not the clause's own.
const ANSWERS: &[&str] = &["StartWhere::CannotSay"];

/// The function that decides by the answer, where naming it is no site.
const DECIDER: &str = "registers_by_its_map";

/// (file under `src`, function, answer, sites in it, why). None today: every
/// site says whether its clause, body or comprehension has a WHERE.
const SITES: &[(&str, &str, &str, usize, &str)] = &[];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The indent and name of a function whose body opens on this line.
fn fn_opened(line: &str) -> Option<(usize, String)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    let mut rest = &line[indent..];
    if let Some(r) = rest.strip_prefix("pub") {
        rest = match r.strip_prefix('(') {
            Some(r) => r.split_once(')')?.1,
            None => r,
        };
        rest = rest.strip_prefix(' ')?;
    }
    for word in ["const ", "unsafe "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    let end = line.trim_end();
    (!name.is_empty() && !end.ends_with(';') && !end.ends_with('}')).then_some((indent, name))
}

#[test]
fn every_start_site_that_registers_nothing_by_its_map_is_listed() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    assert!(files.len() >= 20, "the premise: engram-graph's sources were found: {} files", files.len());
    let mut found: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut decider_seen = false;
    let mut kind_seen = false;
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let rel = file.strip_prefix(&src).expect("under src").to_string_lossy().replace('\\', "/");
        kind_seen |= text.contains("pub(crate) enum StartWhere {");
        let mut open: Vec<(usize, String)> = Vec::new();
        for line in text.lines() {
            let indent = line.len() - line.trim_start_matches(' ').len();
            if line.trim() == "}" && open.last().is_some_and(|(i, _)| *i == indent) {
                open.pop();
                continue;
            }
            if let Some(f) = fn_opened(line) {
                decider_seen |= f.1 == DECIDER;
                open.push(f);
            }
            let code = line.split("//").next().unwrap_or("");
            for answer in ANSWERS {
                let n = code.matches(answer).count();
                if n == 0 {
                    continue;
                }
                let name = open.last().map_or("?", |(_, f)| f.as_str()).to_string();
                if name == DECIDER {
                    continue;
                }
                *found.entry((rel.clone(), name, answer.to_string())).or_default() += n;
            }
        }
    }
    assert!(kind_seen && decider_seen, "the premise: the site kind and the function deciding by it were found");
    let listed: BTreeMap<(String, String, String), usize> =
        SITES.iter().map(|(f, n, a, c, _)| ((f.to_string(), n.to_string(), a.to_string()), *c)).collect();
    assert_eq!(listed.len(), SITES.len(), "the premise: each site is listed once");
    assert!(SITES.iter().all(|(_, _, _, c, why)| *c > 0 && !why.is_empty()), "the premise: every row has sites and a reason");
    let mut wrong = Vec::new();
    for ((file, name, answer), n) in &found {
        match listed.get(&(file.clone(), name.clone(), answer.clone())) {
            None => wrong.push(format!("{file} {name}: {n} site(s) answering {answer}, not listed")),
            Some(m) if m != n => wrong.push(format!("{file} {name}: {n} site(s) answering {answer}, listed with {m}")),
            Some(_) => {}
        }
    }
    for ((file, name, answer), m) in &listed {
        if !found.contains_key(&(file.clone(), name.clone(), answer.clone())) {
            wrong.push(format!("{file} {name}: listed with {m} site(s) answering {answer}, has none"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a start sought by a literal or parameter map registers nothing where its site answers {ANSWERS:?}, and a \
         phantom may enter it. Say whether the site's clause has a WHERE, or list it here with its reason (and on \
         the book's list of what precision locking does not cover):\n{}",
        wrong.join("\n")
    );
}
