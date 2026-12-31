//! What a thread keeps for a statement's speed goes as the statement ends, and no
//! `thread_local!` can be added that is not let go of, or is not looked at first.
//!
//! The memos of a run are declared in one place, which lets go of every one it declares
//! (`src/interp/run_memos.rs`, whose own tests run the statements that fill them). This reads
//! the source of the engine and of the evaluator for every other `thread_local!` that can
//! hold more than a number, and names each: let go of as a statement ends, or reviewed below
//! with why it may stand. One written so that this cannot read it is named too. What the
//! process keeps for all threads, behind a lock, is the memory report's to tell and not
//! looked at here.

/// The functions a statement's end runs, by file: a static one of them empties is let go of.
const LET_GO: &[(&str, &str)] = &[
    ("engram-graph/src/interp.rs", "pub(crate) fn let_go_of_statement_memos() {"),
    ("engram-graph/src/interp.rs", "fn let_go_of_statement_writes() {"),
    ("engram-graph/src/site.rs", "pub(crate) fn let_go_of_sites() {"),
    ("engram-graph/src/txn_folds.rs", "fn keep_only(serial: Option<u64>) {"),
    ("engram-graph/src/stmt_memory.rs", "impl Drop for Entered {"),
    ("engram-graph/src/algo/graph.rs", "pub(crate) fn release_statement_projection() {"),
    ("engram-graph/src/algo/graph.rs", "pub(crate) fn release_named_projections() {"),
    ("engram-cypher/src/eval.rs", "pub fn let_go_of_list_memos() {"),
];

/// What may stand past a statement, and why.
const REVIEWED: &[(&str, &[&str], &str)] = &[
    (
        "engram-graph/src/access.rs",
        &["SCOPE", "WRITE"],
        "installed around a statement and put back by its guard",
    ),
    (
        "engram-graph/src/access.rs",
        &["MEMO"],
        "the names of the labels and types the thread's session met: no more than the dictionary holds",
    ),
    ("engram-graph/src/columns.rs", &["READER"], "installed and put back by its guard"),
    ("engram-graph/src/counts.rs", &["TALLY"], "installed and put back by its guard"),
    ("engram-graph/src/embed.rs", &["CALLER", "RELEASE"], "installed and put back by its guard"),
    (
        "engram-graph/src/embed_answers.rs",
        &["ANSWERS"],
        "let go of by the guard of its statement's last run, or of the statement that may run again",
    ),
    ("engram-graph/src/federation.rs", &["FEDERATION"], "installed and put back by its guard"),
    ("engram-graph/src/follower.rs", &["FOLLOWER"], "two names"),
    ("engram-graph/src/gather_gate.rs", &["SERVER_STOPS"], "a handle on one flag"),
    (
        "engram-graph/src/export.rs",
        &["EXPORTS"],
        "a record a file, which the adapter takes after the statement for the audit trail",
    ),
    (
        "engram-graph/src/load_csv.rs",
        &["IMPORTS"],
        "a record a file, at most a statement's files, which the adapter takes after it",
    ),
    (
        "engram-graph/src/interp.rs",
        &["STATEMENT_REALM"],
        "a handle on one count, kept so that the next statement of the realm takes none",
    ),
    (
        "engram-graph/src/interp/run_memos.rs",
        &["$name"],
        "each memo of a run, let go of by what declares it: the tests below and the file's own",
    ),
    (
        "engram-graph/src/interp/from_around.rs",
        &["HELD"],
        "one row, installed around a body and put back by its guard; no memo, for the body's answer is made of it",
    ),
    ("engram-graph/src/interp.rs", &["STATEMENT"], "four numbers"),
    (
        "engram-graph/src/interp.rs",
        &["HOP_END_MISSES"],
        "a name and a count for each label the statement's hops end at",
    ),
    (
        "engram-graph/src/interp.rs",
        &["PART_PINS", "CALL_OUTPUT_DEMAND", "CARRIED_STATEMENT"],
        "installed around a part or a body and put back by its guard",
    ),
    ("engram-graph/src/interp.rs", &["SEED_SHARE"], "taken back by the part that was handed it"),
    ("engram-graph/src/lib.rs", &["ADJ_SERVED_PENDING"], "a number"),
    ("engram-graph/src/lib.rs", &["PUBLISH_NOTE", "PUBLISHING_FENCES"], "installed and put back by its guard"),
    (
        "engram-graph/src/lib.rs",
        &["ACTIVE_TXN", "SET_ASIDE", "TXN_TOUCHED"],
        "the open transaction, on the thread for one statement and taken off by its guard",
    ),
    (
        "engram-graph/src/lib.rs",
        &["ADJ_SNAP_MEMO"],
        "eight handles on tables the graph counts, let go of as the thread stands idle",
    ),
    ("engram-graph/src/positions.rs", &["POSITIONS"], "installed and put back by its guard"),
    ("engram-graph/src/show_catalogue.rs", &["CALLABLE"], "installed and put back by its guard"),
    ("engram-graph/src/stmt_memory.rs", &["PIPELINE_KEPT"], "two numbers"),
    (
        "engram-graph/src/stmt_memory.rs",
        &["METER", "NAME", "GIVING_UP"],
        "installed around a statement and put back by its guard",
    ),
    ("engram-graph/src/stmt_memory.rs", &["COUNTED", "KEPT"], "there while one row is sized"),
    ("engram-cypher/src/cancel.rs", &["FLAG"], "installed and put back by its guard"),
    ("engram-cypher/src/eval.rs", &["BUILDING"], "there while one built-in fills its list"),
    (
        "engram-cypher/src/regex/cache.rs",
        &["CACHE", "ENABLED"],
        "the last 64 patterns compiled, for any statement, a mebibyte each at most",
    ),
];

fn source(path: &str) -> String {
    std::fs::read_to_string(format!("{}/../{path}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// Its lines as a serving build compiles them: without its test modules.
fn served(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i] == "#[cfg(test)]" {
            let mut j = i + 1;
            while j < lines.len() && lines[j].starts_with("#[") {
                j += 1;
            }
            let module = lines.get(j).is_some_and(|l| l.contains("mod ") && l.ends_with('{'));
            if module {
                while j < lines.len() && lines[j] != "}" {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
        }
        out.push(lines[i]);
        i += 1;
    }
    out
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The lines from `at`, which opens a block, to the one that closes it.
fn block<'a>(lines: &[&'a str], at: usize) -> Vec<&'a str> {
    let end = lines[at + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with('}') && indent(l) == indent(lines[at]))
        .unwrap_or_else(|| panic!("a block without an end: {}", lines[at]));
    lines[at..=at + 1 + end].to_vec()
}

/// What a `Cell` that holds one of these can keep on the heap.
const HEAP: &[&str] = &["Box<", "Rc<", "Arc<", "Weak<", "Vec<", "Map<", "Set<", "Deque<", "String", "Value"];

/// The statics of its `thread_local!`s that can hold more than a number: not a `Cell`'s of
/// plain values, and not one a build for tests alone has. What is written so that no name or
/// no type is read stands here by its line.
fn holders(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("//") || !line.contains("thread_local!") {
            continue;
        }
        if !line.trim_end().ends_with("thread_local! {") {
            out.push(line.trim().to_string());
            continue;
        }
        let fenced = lines[..i]
            .iter()
            .rev()
            .map(|l| l.trim_start())
            .take_while(|l| l.starts_with("#[") || l.starts_with("//"))
            .any(|l| l.starts_with("#[cfg("));
        if fenced {
            continue;
        }
        for l in block(lines, i) {
            let l = l.trim_start();
            if l.starts_with("//") {
                continue;
            }
            // A declaration, and not a `'static` in a type or a value.
            if !["static ", "pub ", "pub(", "$("].iter().any(|how| l.starts_with(how)) || !l.contains("static ") {
                continue;
            }
            let Some((name, of)) = l.split_once("static ").and_then(|(_, rest)| rest.split_once(": ")) else {
                out.push(l.to_string());
                continue;
            };
            let of = of.trim_start_matches("std::cell::");
            let number = of.starts_with("Cell<") && !HEAP.iter().any(|h| of.contains(h));
            if !number {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// Every served source file of the two crates, from the folder that holds them.
fn files() -> Vec<String> {
    let mut out = Vec::new();
    let above = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let mut stack = vec!["engram-graph/src".to_string(), "engram-cypher/src".to_string()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(format!("{above}/{at}")).unwrap_or_else(|e| panic!("read {at}: {e}")) {
            let entry = entry.expect("an entry");
            let path = format!("{at}/{}", entry.file_name().to_string_lossy());
            if entry.file_type().expect("its type").is_dir() {
                stack.push(path);
            } else if path.ends_with(".rs") && !path.ends_with("_tests.rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn every_thread_local_that_holds_something_is_let_go_of_or_reviewed() {
    let mut ends = String::new();
    for (file, header) in LET_GO {
        let text = source(file);
        let lines = served(&text);
        let at = lines.iter().position(|l| l.trim_start() == *header).unwrap_or_else(|| {
            panic!("{file} has no `{header}`: name here what lets go of a thread's memos as a statement ends")
        });
        for l in block(&lines, at) {
            ends.push_str(&format!("{file} {l}\n"));
        }
    }
    let mut met = 0;
    let mut forgotten = Vec::new();
    for file in files() {
        for name in holders(&served(&source(&file))) {
            met += 1;
            let let_go = ends.lines().any(|l| {
                l.strip_prefix(file.as_str()).is_some_and(|l| {
                    let l = l.trim_start();
                    // As a whole word: `STATEMENT` is not in `STATEMENT_WRITES.with(`.
                    [".with(", ".try_with("].iter().any(|how| {
                        l.split_once(&format!("{name}{how}")).is_some_and(|(before, _)| {
                            !before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                        })
                    })
                })
            });
            let reviewed = REVIEWED.iter().any(|(f, names, _)| *f == file && names.contains(&name.as_str()));
            if !let_go && !reviewed {
                forgotten.push(format!("{file}: {name}"));
            }
        }
    }
    assert!(met > 40, "the source was read wrong: {met} statics met");
    assert!(
        forgotten.is_empty(),
        "a thread keeps these past its statement and nobody has said why: {forgotten:?}. A memo of a run is declared \
         in interp/run_memos.rs, which lets go of it; anything else is named in this test."
    );
}

/// The reader itself: every way to write one that holds rows is named, and a number's is not.
#[test]
fn a_thread_local_is_read_however_it_is_written() {
    let text = "thread_local! {\n    static KEPT: Cell<Option<Box<Row>>> = const { Cell::new(None) };\n    \
                static COUNT: Cell<u64> = const { Cell::new(0) };\n    pub(crate) static ROWS: RefCell<Vec<Row>> = \
                const { RefCell::new(Vec::new()) };\n    static LONG:\n        RefCell<Row> = RefCell::default();\n}\n\
                thread_local!(static ONE: RefCell<Row> = RefCell::default());";
    assert_eq!(
        holders(&text.lines().collect::<Vec<_>>()),
        ["KEPT", "ROWS", "static LONG:", "thread_local!(static ONE: RefCell<Row> = RefCell::default());"]
    );
}

/// What declares a run's memos lets go of each, and a statement's end asks it to.
#[test]
fn the_memos_of_a_run_are_declared_where_they_are_let_go_of() {
    let memos = source("engram-graph/src/interp/run_memos.rs");
    for name in ["PINNED_WALKS", "MIDDLE_JOIN", "HOP0_MEMO", "NEAR_SETS", "CARRIED_ENDS", "SPARSE_ENDS"] {
        assert!(memos.contains(&format!("\n    {name}: ")), "{name} is declared in run_memos.rs");
    }
    // Served code of the file declares no `thread_local!` with a memo of its own beside them.
    assert_eq!(holders(&served(&memos)), ["$name"]);
    let interp = source("engram-graph/src/interp.rs");
    let lines = served(&interp);
    let body = |header: &str| {
        let at = lines.iter().position(|l| l.trim_start() == header).unwrap_or_else(|| panic!("no `{header}`"));
        block(&lines, at).join("\n")
    };
    assert!(body("pub(crate) fn let_go_of_statement_memos() {").contains("run_memos::let_go();"));
    assert!(body("impl Drop for StatementScope {").contains("run_memos::ended("));
    assert!(body("impl crate::ScopedExec for CarryStatement {").contains("run_memos::keep_for("));
}
