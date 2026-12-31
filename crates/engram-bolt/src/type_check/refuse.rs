//! The statement-wide type check's refusing mode (`[diagnostics] type_check =
//! "refuse"`): the verdict the report mode counts, answered to the client. A
//! statement Neo4j's compiler would refuse for its types is refused before
//! anything of it runs, as a syntax error, which is what Neo4j calls it.
//!
//! The verdict is of the statement's text and its parameters' types alone:
//! nothing of the graph is in it, and nothing a session may not see can be
//! told from it. The refusal says the site and the types in the check's own
//! words: no text of the statement, and no value of a parameter. A panic in
//! the check refuses nothing: the statement runs.

use super::*;

impl TypeCheck {
    /// A check that refuses what the report mode would only count.
    #[must_use]
    pub fn refusing() -> TypeCheck {
        TypeCheck { refuses: true, ..TypeCheck::default() }
    }

    /// Whether this check refuses, and is asked by [`TypeCheck::refusal`];
    /// otherwise it reports ([`TypeCheck::report`]).
    #[must_use]
    pub fn refuses(&self) -> bool {
        self.refuses
    }

    /// Why `stmt` is refused, or `None` where it runs: [`TypeCheck::report`]'s
    /// verdict, reached and kept as there, for the client. A check that
    /// failed is named in the log by `digest`, and its statement runs.
    #[allow(clippy::too_many_arguments)]
    pub fn refusal(
        &self,
        verdicts: &mut Verdicts,
        whose: Option<(&str, &str)>,
        keep: bool,
        text: &str,
        stmt: &Stmt,
        params: &BTreeMap<String, Value>,
        digest: impl FnOnce() -> u64,
        now_us: Option<u64>,
    ) -> Option<String> {
        match self.verdict(verdicts, whose, keep, text, stmt, params) {
            Verdict::Passes => None,
            Verdict::WouldRefuse(m) => Some(m.to_string()),
            Verdict::Failed => {
                let digest = digest();
                if self.due(digest, now_us) {
                    engram_observe::log_warn!(
                        "[bolt] type check: the check failed on statement {digest:016x}, which runs as it would \
                         without it (engram_bolt_type_check_failed_total)"
                    );
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fault of the check costs no client its statement, in this mode too.
    #[test]
    fn a_check_that_panics_refuses_nothing() {
        let text = "WITH 1.7 AS x RETURN [7, 8, 9][x ..] AS r";
        let stmt = engram_cypher::parse_any(text).expect("parses");
        let asked = || {
            let (check, mut verdicts) = (TypeCheck::refusing(), Verdicts::new());
            check.refusal(&mut verdicts, None, true, text, &stmt, &BTreeMap::new(), || 7, Some(0))
        };
        assert!(asked().is_some(), "the fixture: the check refuses it");
        panic_in_the_check_for_test(true);
        let answer = asked();
        panic_in_the_check_for_test(false);
        assert_eq!(answer, None, "a check that failed refused the statement");
    }
}
