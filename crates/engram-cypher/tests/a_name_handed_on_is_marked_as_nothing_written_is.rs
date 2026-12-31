//! A name the parser hands on to a clause of a body is told by its item's text, an EMPTY one (`ProjItem::hands_on`). Held
//! here: nothing written has an empty text, and no other place in the sources makes an item with one. A statement kept as
//! text is parsed from its own words again, and is the same statement.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::stmt::{Clause, ProjItem, Query, Stmt};
use engram_cypher::{StatementCache, parse_any};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())).flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The text each `ProjItem { … }` of `source` gives its item: `None`, a name that holds one, or what is written there. Not
/// of a pattern, which leaves fields out by `..`.
fn texts(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, open) in source.match_indices("ProjItem {") {
        let before = source[..at].trim_end();
        if ["struct", "impl", "->", "let"].iter().any(|w| before.ends_with(w)) {
            continue;
        }
        let rest = &source[at + open.len()..];
        // Its fields, each up to a comma outside every bracket.
        let (mut depth, mut from, mut fields) = (0usize, 0usize, Vec::new());
        for (i, c) in rest.char_indices() {
            match c {
                '}' if depth == 0 => {
                    fields.push(rest[from..i].trim());
                    break;
                }
                '{' | '(' | '[' => depth += 1,
                '}' | ')' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    fields.push(rest[from..i].trim());
                    from = i + 1;
                }
                _ => {}
            }
        }
        if fields.contains(&"..") {
            continue;
        }
        let text = fields.iter().find_map(|f| match f.strip_prefix("text") {
            Some("") => Some("text".to_string()),
            Some(given) => given.trim_start().strip_prefix(':').map(|v| v.trim().to_string()),
            None => None,
        });
        out.push(text.unwrap_or_else(|| format!("no text field: {fields:?}")));
    }
    out
}

/// Every maker of an item, in every crate: it says none, or hands over the text of what was written, or of the item it is
/// made of. One place alone writes a text of its own.
#[test]
fn one_place_makes_an_item_with_an_empty_text() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("the crates").flatten() {
        let src = entry.path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let (mut met, mut marks, mut others) = (0, Vec::new(), Vec::new());
    for file in &files {
        let source = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let name = file.to_string_lossy().replace('\\', "/");
        for text in texts(&source) {
            met += 1;
            match text.as_str() {
                "None" | "text" | "it.text.clone()" => {}
                "Some(String::new())" if name.ends_with("engram-cypher/src/clause/lasting.rs") => {
                    marks.push(name.clone())
                }
                _ => others.push(format!("{name}: text: {text}")),
            }
        }
        // Nor is the text of one that is there set. A `Vec` is no item's: that is an `Option<String>`, and it wouldn't compile.
        let set = source.lines().filter(|l| l.contains(".text = ") && !l.trim().ends_with(".text = Vec::new();"));
        others.extend(set.map(|l| format!("{name}: {}", l.trim())));
    }
    assert!(met > 20, "the sources were read wrong: {met} makers of an item met");
    assert_eq!(marks.len(), 1, "the parser's own mark: {marks:?}");
    assert!(
        others.is_empty(),
        "an item's text is written by hand, and an empty one says that the parser hands on a name from around a body: \
         {others:#?}"
    );
}

/// The reader itself: one that writes an empty text is told, however it is laid out.
#[test]
fn a_maker_is_read_however_it_is_written() {
    let source = "let a = ProjItem { expr: f(x, y), alias: None, text: Some(\"\".into()) };\n\
                  ProjItem {\n    expr,\n    alias: Some(v.clone()),\n    text: Some(String::new()),\n}\n\
                  ProjItem { expr, alias, text }\nif let [ProjItem { expr: Expr::Var(v), .. }] = items {}\n\
                  let ProjItem { expr: e, alias, text } = i;\nimpl ProjItem {}";
    assert_eq!(texts(source), ["Some(\"\".into())", "Some(String::new())", "text"]);
}

fn items(src: &str) -> Vec<ProjItem> {
    let Stmt::Query(Query::Single(q)) = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")) else {
        panic!("`{src}` is one query")
    };
    q.clauses
        .into_iter()
        .flat_map(|c| match c {
            Clause::With { proj, .. } | Clause::Return { proj } => proj.items,
            _ => Vec::new(),
        })
        .collect()
}

/// An expression has a word at least, and so has its item's text.
#[test]
fn nothing_written_has_an_empty_text() {
    for src in [
        "WITH 1 AS a RETURN a",
        "RETURN '' AS e, \"\" AS f, [] AS g, {} AS h",
        "RETURN ''",
        "UNWIND [1] AS a LET b = a RETURN b",
        "RETURN 1 AS a /* a comment */ , /* and another */ 2 AS b",
    ] {
        for it in items(src) {
            assert!(it.text.as_deref() != Some("") && it.hands_on().is_none(), "`{src}`: {it:?}");
        }
    }
}

/// What is kept of a statement is its text, and the tree of it for as long as there is room. Parsed again, it is the tree
/// it was, and no name is handed on twice.
#[test]
fn a_statement_parsed_again_from_its_text_is_the_same() {
    for src in [
        "UNWIND [1] AS i CALL (i) { MATCH (n) WITH count(n) AS c RETURN c + i AS x } RETURN x",
        "MATCH (n) RETURN COLLECT { WITH 1 AS a MATCH (n)-->(m) RETURN m.k + a } AS x",
        "UNWIND [1] AS i CALL (*) { WITH 1 AS a CALL (*) { WITH 2 AS b RETURN a + b + i AS y } RETURN y AS x } RETURN x",
    ] {
        let first = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        assert!(format!("{first:?}").contains("text: Some(\"\")"), "the premise: a name is handed on in `{src}`");
        assert_eq!(parse_any(src).expect("again"), first, "`{src}`");
        let cache = StatementCache::new(8, 1 << 20);
        let scope = (1, 1);
        let kept = cache.parse(scope, src).expect("kept");
        assert_eq!(*kept, first, "`{src}`, kept");
        cache.let_go_of_scope(scope);
        let again = cache.parse(scope, src).expect("again");
        assert!(!Arc::ptr_eq(&kept, &again), "the premise: it was parsed anew");
        assert_eq!(*again, first, "`{src}`, let go of and parsed again");
    }
}
