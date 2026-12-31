//! The databases are turned on with what keeps a closed one closed.
//!
//! `ALTER DATABASE name SET ACCESS READ ONLY` is a promise two places keep: a
//! statement that writes is refused before it runs, and a transaction that
//! wrote is refused at its COMMIT, since the database can be closed between
//! the two. While the constant [`crate::databases_whole`] reads is `false`
//! nobody closes one, and nothing is asked here. Once it is `true`, both ask
//! the server whether the database takes writes, each in the function it
//! belongs to, and the server answers from the database's own row.
//!
//! The functions are read as code: a comment, a string, a declaration without
//! a body and a test's own item are none of it.

use crate::hygiene::code_tokens;

/// What each file is read for: where, what it is, and what it holds.
const STANDING: &str = "crates/engram-bolt/src/server/standing.rs";
const SESSION: &str = "crates/engram-bolt/src/server.rs";
const DOOR: &str = "crates/engram-server/src/databases.rs";

/// One step of an asking: the file, the function, and the code its body
/// holds, a space between its tokens.
type Step = (&'static str, &'static str, &'static str);

/// What both askings go by: the session's question and the server's answer.
const ANSWERED: &[Step] = &[
    (STANDING, "is_read_only", ". takes_writes ("),
    (DOOR, "takes_writes", ". read_only"),
];

/// The asking at a statement that writes, from where it is run.
const AT_A_STATEMENT: &[Step] = &[
    (SESSION, "run_untimed", "if ! self . its_database_takes ("),
    (STANDING, "its_database_takes", "writes_anything ("),
    (STANDING, "its_database_takes", "self . is_read_only ("),
];

/// The asking at the COMMIT, from where it is handled.
const AT_THE_COMMIT: &[Step] = &[
    (SESSION, "handle", "self . its_database_was_closed_to_writes ("),
    (STANDING, "its_database_was_closed_to_writes", "self . is_read_only ("),
];

/// The code of every function `name` of `text` that has a body, a space
/// between its tokens.
pub(crate) fn bodies(text: &str, name: &str) -> Vec<String> {
    let tokens = code_tokens(text);
    let is = |i: usize, t: &str| tokens.get(i).is_some_and(|(_, x)| x == t);
    let mut out = Vec::new();
    for at in (0..tokens.len()).filter(|i| is(*i, "fn") && is(i + 1, name)) {
        let Some(open) = (at..tokens.len()).find(|i| is(*i, "{") || is(*i, ";")).filter(|i| is(*i, "{")) else {
            continue;
        };
        let mut depth = 0usize;
        let mut body = Vec::new();
        for (_, t) in &tokens[open..] {
            body.push(t.as_str());
            match t.as_str() {
                "{" => depth += 1,
                "}" => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break;
            }
        }
        out.push(body.join(" "));
    }
    out
}

/// What is wrong with a tree whose databases are turned on (`on`), by the
/// texts `read` gives of its files.
pub(crate) fn kept_closed(on: bool, read: &dyn Fn(&str) -> String) -> Vec<String> {
    if !on {
        return Vec::new();
    }
    let missing = |steps: &[Step]| -> Vec<String> {
        let gone = steps.iter().filter(|(file, name, code)| !bodies(&read(file), name).iter().any(|b| b.contains(code)));
        gone.map(|(file, name, code)| format!("`fn {name}` of {file} has no `{code}`")).collect()
    };
    [("at a statement that writes", AT_A_STATEMENT), ("at the COMMIT", AT_THE_COMMIT), ("by anything", ANSWERED)]
        .into_iter()
        .filter_map(|(when, steps)| {
            let gone = missing(steps);
            (!gone.is_empty()).then(|| {
                format!(
                    "the databases are turned on, and whether one is closed to writes is not asked {when}: {}. A \
                     database set READ ONLY would take writes",
                    gone.join("; ")
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATEMENT: &str = "fn its_database_takes(&mut self) -> bool {\n    if super::writes_anything(parsed) && \
                             self.is_read_only() { return false; }\n    true\n}\n";
    const COMMIT: &str =
        "fn its_database_was_closed_to_writes(&mut self) -> bool {\n    wrote && self.is_read_only()\n}\n";
    const ASKS: &str = "trait Door {\n    fn takes_writes(&self, n: u32) -> bool;\n}\nfn is_read_only(&self) -> bool \
                        {\n    !self.door.takes_writes(n)\n}\n";
    const RUNS: &str = "fn handle(&mut self) {\n    if gone || self.its_database_was_closed_to_writes(out)? { return; \
                        }\n}\nfn run_untimed(&mut self) {\n    if !self.its_database_takes(&parsed)? { return; }\n}\n";
    const ANSWERS: &str = "fn takes_writes(&self, n: u32) -> bool {\n    self.at(n).is_some_and(|d| !d.read_only)\n}\n";

    /// What is wrong with a tree of these texts.
    fn wrong(on: bool, standing: &str, session: &str, door: &str) -> Vec<String> {
        kept_closed(on, &|file: &str| {
            match file {
                STANDING => standing,
                SESSION => session,
                _ => door,
            }
            .to_string()
        })
    }

    #[test]
    fn the_databases_are_turned_on_with_both_askings_or_not_at_all() {
        let both = format!("{ASKS}{STATEMENT}{COMMIT}");
        assert_eq!(wrong(false, "", "", ""), Vec::<String>::new(), "a tree that serves no database is asked for more");
        assert_eq!(wrong(true, &both, RUNS, ANSWERS), Vec::<String>::new());
        assert_eq!(wrong(true, "", "", "").len(), 3, "a tree turned on with neither asking passed");
        for (what, standing) in [("statement", format!("{ASKS}{COMMIT}")), ("COMMIT", format!("{ASKS}{STATEMENT}"))] {
            assert_eq!(wrong(true, &standing, RUNS, ANSWERS).len(), 1, "a tree turned on with no asking at the {what} passed");
        }
    }

    /// Each function alone is not enough: it has to be called from where the
    /// session runs a statement and handles a COMMIT, and answered.
    #[test]
    fn an_asking_nobody_calls_or_answers_is_none() {
        let both = format!("{ASKS}{STATEMENT}{COMMIT}");
        for (what, call) in [
            ("statement", "if !self.its_database_takes(&parsed)? { return; }"),
            ("COMMIT", "if gone || self.its_database_was_closed_to_writes(out)? { return; }"),
        ] {
            assert!(RUNS.contains(call), "the control: the fixture calls it");
            assert_eq!(wrong(true, &both, &RUNS.replace(call, ""), ANSWERS).len(), 1, "an asking not called at the {what} passed");
        }
        assert_eq!(wrong(true, &both, RUNS, "").len(), 1, "an asking the server does not answer passed");
        let declared = "trait Door {\n    fn takes_writes(&self, n: u32) -> bool;\n}\n";
        assert_eq!(wrong(true, &both, RUNS, declared).len(), 1, "a declaration was taken for the answer");
    }

    #[test]
    fn a_comment_a_string_and_a_tests_own_item_ask_nothing() {
        let asked = "wrote && self.is_read_only()";
        for (what, hidden) in [
            ("a comment", "true // self.is_read_only()"),
            ("a block comment", "true /* self.is_read_only() */"),
            ("a string", "said(\"self.is_read_only()\")"),
        ] {
            let standing = format!("{ASKS}{STATEMENT}{}", COMMIT.replace(asked, hidden));
            assert_eq!(wrong(true, &standing, RUNS, ANSWERS).len(), 1, "{what} was taken for an asking");
        }
        let of_a_test = format!("{ASKS}{STATEMENT}#[cfg(test)]\nmod tests {{\n{COMMIT}}}\n");
        assert_eq!(wrong(true, &of_a_test, RUNS, ANSWERS).len(), 1, "a test's own item was taken for an asking");
    }
}
