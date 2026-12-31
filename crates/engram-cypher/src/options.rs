//! What may stand before a statement: `CYPHER`, a version of the language, and options of a planner and a runtime.
//!
//! ```text
//! CYPHER 5 runtime=parallel planner=cost MATCH (n) RETURN n
//! ```
//!
//! engram reads one Cypher, whichever version is named, and has a planner and a runtime of its own. So a version and an
//! option that Neo4j 5 knows are read and change nothing, and one it does not know is refused in its words, before
//! anything runs. The names and the values are those of its `CypherQueryOptions`, in any case.
//!
//! WHOEVER READS A STATEMENT'S TEXT FROM ITS START reads it from here on ([`tokens_of_statement`],
//! [`crate::plan_prefix`]): what a statement does, which database it names and what is masked in its shape are told by
//! its first words, and `CYPHER 5` is not among them.

use crate::parser::ParseError;
use crate::token::{LexError, Token, tokenize};

/// The versions there are.
const VERSIONS: [&str; 2] = ["5", "25"];

/// Each option by its name in lower case, its name as written, and its values. Each takes `default` too.
const OPTIONS: &[(&str, &str, &[&str])] = &[
    ("connectcomponentsplanner", "connectComponentsPlanner", &["greedy", "idp"]),
    (
        "debug",
        "debug",
        &[
            "ast",
            "disableexistssubquerycaching",
            "generate_java_source",
            "graphviz",
            "inverse_cost",
            "logcostcomparisons",
            "logicalplan",
            "logicalplanbuilder",
            "mermaid",
            "printcostcomparisons",
            "querygraph",
            "rawcardinalities",
            "renderdistinctness",
            "semanticstate",
            "show_bytecode",
            "show_java_source",
            "tostring",
            "verboseeagernessreasons",
            "visualizepipelines",
            "warnoncompilationerrors",
        ],
    ),
    ("eageranalyzer", "eagerAnalyzer", &["ir", "lp"]),
    ("expressionengine", "expressionEngine", &["compiled", "interpreted", "only_when_hot"]),
    ("inferschemaparts", "inferSchemaParts", &["most_selective_label", "off"]),
    ("interpretedpipesfallback", "interpretedPipesFallback", &["all", "disabled", "whitelisted_plans_only"]),
    ("operatorengine", "operatorEngine", &["compiled", "interpreted"]),
    ("parallelruntimesupport", "parallelRuntimeSupport", &["all", "disabled"]),
    ("planner", "planner", &["cost", "dp", "idp"]),
    ("planvarexpandinto", "planVarExpandInto", &["minimum_cost", "single_row"]),
    ("replan", "replan", &["force", "skip"]),
    ("runtime", "runtime", &["interpreted", "legacy", "parallel", "pipelined", "slotted"]),
    (
        "statefulshortestplanningmode",
        "statefulShortestPlanningMode",
        &["all_if_possible", "cardinality_heuristic", "into_only"],
    ),
    ("updatestrategy", "updateStrategy", &["eager"]),
];

/// The place of the first byte from `i` on that is no space and no comment, or the end. One comment that nothing
/// closes stands where it opens, for the parser to refuse.
pub(crate) fn past_space(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    while let Some(c) = b.get(i) {
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i += b[i..].iter().position(|c| *c == b'\n').unwrap_or(b.len() - i);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => match src[i + 2..].find("*/") {
                Some(n) => i += 2 + n + 2,
                None => break,
            },
            _ => break,
        }
    }
    i
}

/// The word at `i`, a run of letters, digits, `_` and what is past ASCII: empty where none begins there.
pub(crate) fn word_at(src: &str, i: usize) -> &str {
    let rest = &src[i..];
    let end = rest.bytes().position(|c| !(c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80));
    &rest[..end.unwrap_or(rest.len())]
}

/// Where the statement of `src` begins, past `CYPHER` and what belongs to it: 0 where `src` begins with none.
///
/// # Errors
/// [`ParseError::Option`]: a version, an option or a value Neo4j 5 does not know, or two values of one option.
pub(crate) fn end(src: &str) -> Result<usize, ParseError> {
    let refused = |at: usize, says: String| Err(ParseError::Option { says, at });
    let begins = past_space(src, 0);
    let word = word_at(src, begins);
    if !word.eq_ignore_ascii_case("CYPHER") {
        return Ok(0);
    }
    let mut end = begins + word.len();
    let at = past_space(src, end);
    let version: &str = {
        let rest = &src[at..];
        &rest[..rest.bytes().position(|c| !(c.is_ascii_digit() || c == b'.')).unwrap_or(rest.len())]
    };
    if !version.is_empty() {
        if !VERSIONS.contains(&version) {
            let known = VERSIONS.join(", ");
            return refused(at, format!("{version} is not a valid option for cypher version. Valid options are: {known}"));
        }
        end = at + version.len();
    }
    // The value each option has been given.
    let mut given: Vec<(&str, String)> = Vec::new();
    loop {
        let at = past_space(src, end);
        let name = word_at(src, at);
        let eq = past_space(src, at + name.len());
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) || src.as_bytes().get(eq) != Some(&b'=') {
            return Ok(end);
        }
        let value_at = past_space(src, eq + 1);
        let value = word_at(src, value_at);
        let lower = name.to_lowercase();
        let Some((key, written, values)) = OPTIONS.iter().find(|(key, _, _)| *key == lower) else {
            return refused(at, format!("Unsupported options: {lower}"));
        };
        let chosen = value.to_lowercase();
        if chosen != "default" && !values.contains(&chosen.as_str()) {
            let known = values.join(", ");
            return refused(
                value_at,
                format!("{value} is not a valid option for {written}. Valid options are: {known}"),
            );
        }
        // `debug` alone takes several.
        if *key != "debug" && given.iter().any(|(k, v)| k == key && *v != chosen) {
            return refused(at, format!("Can't specify multiple conflicting values for {written}"));
        }
        if !given.iter().any(|(k, v)| k == key && *v == chosen) {
            given.push((*key, chosen));
        }
        end = value_at + value.len();
    }
}

/// Whether what stands before the statement of `src` after `CYPHER` is refused: where the statement begins is then not
/// known, and nothing told by its first words is.
#[must_use]
pub fn options_are_refused(src: &str) -> bool {
    end(src).is_err()
}

/// The tokens of `src` as a statement: those past its options, each where it stands in `src`. Options that are refused
/// are left in, for the parser to refuse.
///
/// # Errors
/// What [`tokenize`] refuses.
pub fn tokens_of_statement(src: &str) -> Result<Vec<Token>, LexError> {
    let mut tokens = tokenize(src)?;
    let begins = end(src).unwrap_or(0);
    if begins > 0 {
        tokens.retain(|t| t.at >= begins);
    }
    Ok(tokens)
}
