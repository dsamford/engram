//! The databases of a namespace are served whole or not at all.
//!
//! A namespace's databases are built in portions: the list and its numbers,
//! the statements that make and list one, the `db` a driver names, the drop,
//! and what holds a statement to a database's access.
//! With some of them a client can make a database and not reach it, or reach
//! one and not close it. So a constant, [`CONSTANT`], says whether every one
//! is in the tree, and this rule holds what follows from it:
//!
//! - while it is `false`, a client's statement on databases is refused before
//!   anything else is asked of it, but where a test asked for them by name;
//! - once it is `true`, each portion's own function is in the tree, and a
//!   database closed to writes is kept closed ([`crate::databases_turn`]).
//!
//! A text that says neither is refused, and so is a tree whose refusal was
//! moved behind what it is there to stop. The rule reads source as text and
//! proves itself on fixtures in its tests.

use std::fs;
use std::path::Path;

/// The constant, in [`BOLT`].
const CONSTANT: &str = "pub const ALL_PORTIONS_ARE_IN: bool = ";

/// What decides whether a statement is run, the whole of it and word for word:
/// what a test asked for by name, and else the constant.
const REACHABLE: &str = "pub fn reachable() -> bool {
    #[cfg(any(test, feature = \"databases-for-test\"))]
    if let Some(on) = *ASKED_FOR.read().unwrap_or_else(|e| e.into_inner()) {
        return on;
    }
    ALL_PORTIONS_ARE_IN
}
";

/// Whether `bolt` has one function `reachable`, and it is [`REACHABLE`]: as
/// text, with the feature's name in it, and as code, which a comment is not.
fn is_as_agreed(bolt: &str) -> bool {
    let code = |text: &str| crate::databases_turn::bodies(text, "reachable");
    bolt.matches(REACHABLE).count() == 1 && code(bolt) == code(REACHABLE)
}

/// Where the constant and the question are.
const BOLT: &str = "crates/engram-bolt/src/server/databases.rs";

/// Where every administrative statement of a client's comes by.
const SESSION: &str = "crates/engram-bolt/src/server.rs";

/// The refusal, and what it must stand before.
const REFUSES: &str = "matches!(cmd, engram_cypher::AdminCmd::Database(_)) && !databases::reachable()";
const RUNS: &str = "self.run_open_databases(cmd, query, (params, tx_deadline), out)";
const EXECUTES: &str = "exec.execute(&mut cx, cmd)";

/// Each portion, by what it is, where it is, and a line only it has.
const PORTIONS: &[(&str, &str, &str)] = &[
    ("the list and its numbers", "crates/engram-server/src/databases.rs", "pub fn hides(&self, "),
    ("CREATE and SHOW DATABASE", "crates/engram-server/src/admin/databases.rs", "fn database_statement("),
    ("the `db` a driver names", "crates/engram-bolt/src/server/standing.rs", "fn serve_database("),
    ("DROP DATABASE", "crates/engram-server/src/admin/databases.rs", "fn drop_database("),
    ("what a database closed to writes refuses", "crates/engram-bolt/src/server/standing.rs", "fn its_database_takes("),
];

/// The rule over the tree at `root`: what it finds wrong goes to `findings`,
/// and what it read is said.
pub(crate) fn served_whole(root: &Path, findings: &mut Vec<String>) -> String {
    let read = |rel: &str| fs::read_to_string(root.join(rel)).unwrap_or_default();
    let missing: Vec<&str> = PORTIONS
        .iter()
        .filter(|(_, file, line)| !read(file).contains(line))
        .map(|(what, ..)| *what)
        .collect();
    let (all, wrong) = judged(&read(BOLT), &read(SESSION), &missing);
    findings.extend(wrong);
    findings.extend(crate::databases_turn::kept_closed(all == Some(true), &read));
    format!(
        "databases: {} of {} portion(s) in, {}",
        PORTIONS.len() - missing.len(),
        PORTIONS.len(),
        match all {
            Some(true) => "served",
            Some(false) => "refused in every build that serves",
            None => "the constant not found",
        }
    )
}

/// What the constant says, and what is wrong with the tree by it: `bolt` and
/// `session` are the texts of [`BOLT`] and [`SESSION`], and `missing` the
/// portions that are not in.
fn judged(bolt: &str, session: &str, missing: &[&str]) -> (Option<bool>, Vec<String>) {
    let said: Vec<&str> = bolt.lines().filter_map(|l| l.strip_prefix(CONSTANT)).collect();
    let all = match said[..] {
        ["true;"] => true,
        ["false;"] => false,
        _ => {
            return (
                None,
                vec![format!("{BOLT} does not say once whether every portion of the databases is in: `{CONSTANT}..;`")],
            );
        }
    };
    let mut wrong = Vec::new();
    if all {
        if !missing.is_empty() {
            wrong.push(format!(
                "{BOLT} says that every portion of the databases is in, and these are not: {}. A database one can \
                 make and not reach, or reach and not close, is worse than none",
                missing.join(", ")
            ));
        }
        return (Some(true), wrong);
    }
    if !is_as_agreed(bolt) {
        wrong.push(format!(
            "{BOLT}: `reachable` is not the constant, and what a test asked for by name, alone, so a build that \
             serves may run a statement on databases that are not all there"
        ));
    }
    let refuses = session.find(REFUSES);
    let ways: Vec<Option<usize>> = [RUNS, EXECUTES].iter().map(|w| session.find(w)).collect();
    let first = match refuses {
        Some(at) => ways.iter().all(|w| w.is_some_and(|w| at < w)),
        None => false,
    };
    if !first {
        wrong.push(format!(
            "{SESSION} does not refuse a statement on databases before it runs one, while {BOLT} says that not every \
             portion is in"
        ));
    }
    (Some(false), wrong)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bolt(said: &str, reachable: &str) -> String {
        format!("{CONSTANT}{said};\n\n{reachable}")
    }

    fn session() -> String {
        format!("if {REFUSES} {{ return; }}\nif let Some(a) = {RUNS} {{}}\n{EXECUTES}\n")
    }

    #[test]
    fn while_a_portion_is_missing_the_statements_are_refused_first() {
        assert_eq!(judged(&bolt("false", REACHABLE), &session(), &["DROP DATABASE"]), (Some(false), Vec::new()));
        for (what, bolt, session) in [
            ("always run", bolt("false", "pub fn reachable() -> bool {\n    true\n}\n"), session()),
            ("run by a line ahead", bolt("false", &REACHABLE.replacen("{\n", "{\n    if served() { return true; }\n", 1)), session()),
            ("run by another build", bolt("false", &REACHABLE.replace("databases-for", "stall-seam-for")), session()),
            ("run, and refused in a comment", bolt("false", &format!("/*\n{REACHABLE}*/ pub  fn reachable() -> bool {{ true }}\n")), session()),
            ("never refused", bolt("false", REACHABLE), session().replace(REFUSES, "false")),
            ("refused too late", bolt("false", REACHABLE), format!("{RUNS}\n{EXECUTES}\nif {REFUSES} {{}}\n")),
        ] {
            assert_eq!(judged(&bolt, &session, &["DROP DATABASE"]).1.len(), 1, "a tree where they are {what} passed");
        }
    }

    #[test]
    fn what_says_that_every_portion_is_in_has_every_portion() {
        assert_eq!(judged(&bolt("true", REACHABLE), &session(), &[]), (Some(true), Vec::new()));
        assert_eq!(judged(&bolt("true", REACHABLE), &session(), &["DROP DATABASE"]).1.len(), 1, "a missing portion passed");
        assert_eq!(judged(&bolt("1 == 1", REACHABLE), &session(), &[]).0, None);
        assert_eq!(judged("", &session(), &[]).1.len(), 1, "a tree that says neither passed");
    }
}
