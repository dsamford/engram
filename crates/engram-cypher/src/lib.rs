//! M7 — the Cypher front end, first slice: tokenizer, expression parser,
//! the value model with three-valued logic, and the constant evaluator.
//!
//! The corpus this must eventually serve is "large but shallow" (the plan's
//! census): broad clause coverage, five APOC functions, three-valued NULL
//! logic RELIED ON (`null = 'x'` failing closed is load-bearing). Clauses and
//! patterns build on this layer; every semantic decision about null, type
//! refusal and overflow is made once, here, where a unit test can pin it.
//!
//! The kill criterion for M7 is corpus pass rate measured as IDENTICAL
//! DECODED DRIVER VALUES — which is why the evaluator exists from the first
//! revision: a parser alone can only claim "parses", the claim the plan
//! explicitly rejects as near-zero value.

#![forbid(unsafe_code)]

pub mod admin;
mod apoc;
pub mod ast;
pub mod bindings;
pub mod cache;
pub mod cancel;
pub mod clause;
pub mod csv;
pub mod functions;
pub mod reads;
pub mod regex;
pub use bindings::VarMap;
pub use cache::{CacheScope, IndexHints, StatementCache, StatementCacheStats, expr_bytes, held_hints};
pub mod eval;
pub mod json;
pub mod made_up;
mod options;
pub mod parser;
pub mod point;
mod split_text;
mod stack;
pub mod stmt;
pub mod temporal;
pub mod token;
pub mod use_database;
pub mod typecheck;
pub mod types;
mod unicode;
pub mod value;

pub use admin::{AdminCmd, AdminCondition, AdminResource, AdminUser};
pub use apoc::write::instead_of as instead_of_an_apoc_name;
pub use ast::{BinOp, Expr, Fold};
pub use clause::{
    ClausesDo, PlanMode, TransactionIds, TransactionsCmd, asks_of_transactions_alone, index_hints, parse_any,
    parse_any_hinted, parse_statement, plan_prefix, what_its_clauses_do, writes_at_a_clause,
};
pub use eval::{
    DurationTotal, EvalError, Gathered, GraphHooks, ListAllowance, ListGrowth, ListMeter, MAX_VALUE_DEPTH, Scope, eval,
    eval_with, let_go_of_list_memos, list_allowance, set_copy_meter, set_list_growth, set_list_meter,
    take_evaluation_made,
};
pub use parser::{MIN_PARSER_STACK_BYTES, ParseError, parse_expression};
pub use stmt::{
    ANY_OF, ArgForm, Batches, Clause, ConstraintKind, Effects, FilterOp, Gives, IndexHint, IndexHintKind, NameAt, NamePlace,
    NamedClause, NoName, NodePattern, OnError,
    OrderItem, PathPattern, Pattern, ProjItem, Projection, Query, RelDir, RelPattern, RemoveItem, RowsBody, SchemaCmd, Search,
    SearchFilter, SearchKind, SetItem, SetOf, Shortest, ShowTail, SingleQuery, Stmt, SubqueryBody, VarLength, Which,
};
pub use temporal::{FixedZones, ZoneProvider};
pub use options::{options_are_refused, tokens_of_statement};
pub use token::{LexError, ParameterNames, Token, TokenKind, escape_for_log, parameter_names, tokenize};
pub use point::{NoPoint, PointValue, Srid};
pub use value::{MatrixCodes, MatrixValue, SparseValue, Truth, Value, VectorValue, maxsim};

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// A FLOAT AS CYPHER TEXT (ledger L-2259): what `toString` and
/// `toStringOrNull` answer for a float and what `+` joins to a string.
///
/// Neo4j writes Java's `Double.toString`, by the rule of JDK 19 and later,
/// and so does this:
///
/// - `NaN`, `Infinity` and `-Infinity` by those names;
/// - the SHORTEST digits that read back as the same float, and two digits
///   at least: where one digit would read back, the second is 0 unless a
///   closer two-digit decimal exists, which only the smallest subnormals
///   have (the least positive float is `4.9E-324`);
/// - for a magnitude from 10^-3 up to but not 10^7, plain decimal with at
///   least one digit after the point: `3.0`, `100.0`, `0.001`, `1234567.125`;
/// - for any other, one digit, the point, the rest (or `0`), `E` and the
///   exponent: `1.0E7`, `1.23456789E7`, `1.0E-4`, `-1.5E10`.
///
/// `toFloat` reads back everything this writes. A Neo4j on a Java before 19
/// writes more digits than the shortest for some values (`2.0E-3` aside,
/// `8.41E21` is `8.409999999999999E21` there); this is the later rule.
///
/// NOT this function's: a number in JSON, in `EXPLAIN` and trace text, in
/// an error message or in a client's printing is not a Cypher value's text
/// and is written as its own format says.
#[must_use]
pub fn float_text(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f < 0.0 { "-Infinity" } else { "Infinity" }.to_string();
    }
    // Rust's exponent form with no precision is the shortest digits that
    // read back: `-1.2345e-7`, `3e0`, `0e0`.
    fn parts(sci: &str) -> (String, i32) {
        let (mantissa, exponent) = sci.split_once('e').expect("an exponent form has its e");
        let digits = mantissa.chars().filter(char::is_ascii_digit).collect();
        (digits, exponent.parse().expect("an exponent form's exponent is an integer"))
    }
    let (mut digits, mut exponent) = parts(&format!("{f:e}"));
    if digits.len() == 1 && f != 0.0 {
        // One digit reads back. Java writes two, the two closest to the
        // value: the same digit and 0 for every float but the smallest
        // subnormals, whose spacing is wider than a second digit.
        let (two, its_exponent) = parts(&format!("{f:.1e}"));
        if !two.ends_with('0') {
            digits = two;
        } else {
            digits.truncate(0);
            digits.push_str(&two[..1]);
        }
        exponent = its_exponent;
    }
    let mut out = String::with_capacity(digits.len() + 8);
    if f.is_sign_negative() {
        out.push('-');
    }
    if (-3..7).contains(&exponent) {
        if exponent >= 0 {
            let whole = exponent as usize + 1;
            if digits.len() <= whole {
                out.push_str(&digits);
                out.extend(std::iter::repeat_n('0', whole - digits.len()));
                out.push_str(".0");
            } else {
                out.push_str(&digits[..whole]);
                out.push('.');
                out.push_str(&digits[whole..]);
            }
        } else {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-exponent - 1) as usize));
            out.push_str(&digits);
        }
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(if digits.len() > 1 { &digits[1..] } else { "0" });
        out.push('E');
        out.push_str(&exponent.to_string());
    }
    out
}

/// A TEMPORAL AS CYPHER TEXT (ledger L-2260): what `toString` and
/// `toStringOrNull` answer for a date, a time, a local time, a datetime, a
/// local datetime and a duration. Neo4j 5.26's form: a time of day is
/// `HH:MM:SS` always, then the fraction's digits with no trailing zero
/// (`2026-01-01T00:00:00Z`, `10:30:15.5`), then the offset (`Z`, `+01:00`)
/// and a zone's name in brackets. A date and a duration are written as
/// [`temporal_to_string`] writes them. The constructors read back whatever
/// this writes, and the shorter forms too.
///
/// NOT this function's: how a result value is rendered for the openCypher
/// TCK's comparison, a temporal in JSON, and diagnostics. Those are
/// [`temporal_to_string`], the TCK's canonical form, and stay as they are.
#[must_use]
pub fn temporal_text(v: &Value) -> String {
    temporal_as(v, temporal::format_time_of_day_in_full)
}

/// Render a temporal value in the openCypher TCK's canonical form (`12:31`
/// with no seconds field where it is zero, a fraction in groups of three
/// digits): the TCK harness's comparison, JSON, and diagnostics.
/// Non-temporal values render via Debug (callers gate on kind first). What
/// `toString` writes is [`temporal_text`].
pub fn temporal_to_string(v: &Value) -> String {
    temporal_as(v, temporal::format_time_of_day)
}

/// A temporal written with `time_of_day` for its time of day.
fn temporal_as(v: &Value, time_of_day: fn(i64) -> String) -> String {
    match v {
        Value::Date(days) => temporal::format_date(*days),
        Value::LocalTime(nanos) => time_of_day(*nanos),
        Value::Time {
            nanos,
            offset_seconds,
        } => {
            format!("{}{}", time_of_day(*nanos), temporal::format_offset(*offset_seconds))
        }
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => {
            let days = epoch_seconds.div_euclid(86_400);
            let tod = epoch_seconds.rem_euclid(86_400) * 1_000_000_000 + i64::from(*nanos);
            format!("{}T{}", temporal::format_date(days), time_of_day(tod))
        }
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => {
            let local = epoch_seconds + i64::from(*offset_seconds);
            let days = local.div_euclid(86_400);
            let tod = local.rem_euclid(86_400) * 1_000_000_000 + i64::from(*nanos);
            let mut out = format!(
                "{}T{}{}",
                temporal::format_date(days),
                time_of_day(tod),
                temporal::format_offset(*offset_seconds)
            );
            if let Some(z) = zone {
                out.push('[');
                out.push_str(z);
                out.push(']');
            }
            out
        }
        Value::Duration {
            months,
            days,
            seconds,
            nanos,
        } => temporal::format_duration(*months, *days, *seconds, *nanos),
        other => format!("{other:?}"),
    }
}

/// The Cypher front end, as a registered subsystem.
pub struct CypherFrontend;

impl Subsystem for CypherFrontend {
    const NAME: &'static str = "cypher";

    fn register() -> Registration {
        Registration::new()
            .no_crash_points("it lexes, parses and binds: nothing it does is durable")
            .sometimes("cypher.lex refused")
            .sometimes("cypher.parse refused")
            .sometimes("cypher.null propagated through a predicate")
            .sometimes("cypher.unknown function refused")
            .counter("csv.a record past its bound was refused")
            .counter("cypher.expressions parsed")
            .counter("cypher.statements parsed")
            .counter("cypher.expressions evaluated")
            .counter("cypher.IN tested a held list in place")
            .counter("cypher.regex evaluations")
            // Counted in clause.rs.
            .counter("cypher.with where-first tail desugared")
            .counter("cypher.search clauses parsed")
            .counter("cypher.planner hints read and set aside")
            .counter("cypher.planner hints given their label by their MATCH's WHERE")
            // Counted in eval.rs.
            .counter("cypher.IN hoisted a node list to a set")
            .counter("cypher.IN sorted a held list's scalars once for lookups")
            .counter("cypher.IN looked a scalar up in its held list's sorted values")
            .counter("cypher.IN answered by its list alone: null or empty")
            .counter("cypher.IN took a right side that is no list as a list of that one value")
            .counter("cypher.lists refused past the row budget")
            .counter("cypher.values refused past the nesting limit")
            .counter("cypher.comprehension membership hoisted to a set")
            .counter("cypher.subquery operand skipped by a decided connective")
            // Counted in stmt.rs.
            .counter("cypher.a subquery's names were gathered to tell whether it asks a provider")
            // Counted in eval.rs.
            .counter("cypher.an operand's error was hidden by the operand that decided its connective")
            // Counted in parser.rs.
            .counter("cypher.long connective chains built balanced")
            .counter("cypher.long arithmetic chains built flat")
            .gate(
                Gate::new(
                    "null fails closed everywhere a predicate reads it",
                    Canary::new("d3-null-equals-a-string-is-false"),
                )
                .and_canary(Canary::new("d3-in-passes-over-an-unknown-element")),
            )
            .gate(
                Gate::new(
                    "a refusal names its position and expectation",
                    Canary::new("d3-a-parse-refusal-loses-its-position"),
                ),
            )
            .gate(
                Gate::new(
                    "integer arithmetic never wraps",
                    Canary::new("d3-integer-addition-wraps"),
                ),
            )
            .gate(
                Gate::new(
                    "an APOC function is charged for what it builds before it builds it, and a set holds each value once",
                    Canary::new("d3-an-apoc-list-is-built-before-it-is-charged"),
                )
                .and_canary(Canary::new("d3-an-apoc-set-tells-an-integer-from-its-float"))
                .and_canary(Canary::new("d3-an-apoc-replacement-is-built-before-it-is-charged"))
                .and_canary(Canary::new("d3-an-apoc-text-passes-over-an-empty-match"))
                .and_canary(Canary::new("d3-an-apoc-split-is-charged-for-its-text-alone"))
                .and_canary(Canary::new("d3-an-apoc-degree-counts-either-way"))
                .and_canary(Canary::new("d3-an-apoc-merge-takes-its-names-from-a-value"))
                .and_canary(Canary::new("d3-a-statements-options-hide-its-first-word"))
                .and_canary(Canary::new("d3-an-option-nobody-knows-is-passed-over"))
                .and_canary(Canary::new("d3-a-with-forgets-the-record-its-row-came-from"))
                .and_canary(Canary::new("d3-an-index-is-asked-for-letters-a-pattern-does-not-need"))
                .and_canary(Canary::new("d3-a-mistyped-option-shows-a-databases-name"))
                .and_canary(Canary::new("d3-a-call-read-as-its-clause-loses-its-name"))
                .and_canary(Canary::new("d3-a-session-is-told-of-a-merge-it-is-refused"))
                .and_canary(Canary::new("d3-an-apoc-date-is-read-at-the-epochs-offset"))
                .and_canary(Canary::new("d3-an-apoc-number-is-rounded-up-at-its-half"))
                .and_canary(Canary::new("d3-an-apoc-dates-months-have-no-bound"))
                .and_canary(Canary::new("d3-an-apoc-dates-hundred-years-begin-on-no-day")),
            )
            .gate(
                Gate::new(
                    "a text is brought into a normal form within its charge and its statement's stop",
                    Canary::new("d3-a-normal-form-is-made-before-it-is-charged"),
                )
                .and_canary(Canary::new("d3-a-run-of-marks-hears-no-stop")),
            )
            .gate(
                Gate::new(
                    "INSERT, LET and FILTER are read as the clauses they mean, and a LET gives no variable a second value",
                    Canary::new("d3-a-let-gives-a-variable-again"),
                )
                .and_canary(Canary::new("d3-a-let-in-a-subquery-gives-a-variable-again"))
                .and_canary(Canary::new("d3-a-filter-is-an-optional-matchs-where"))
                .and_canary(Canary::new("d3-a-filter-is-a-shortest-paths-where"))
                .and_canary(Canary::new("d3-a-let-in-a-call-of-all-gives-a-variable-again"))
                .and_canary(Canary::new("d3-a-let-that-begins-a-call-takes-the-row-in"))
                .and_canary(Canary::new("d3-an-insert-is-told-for-a-read")),
            )
            .gate(
                Gate::new(
                    "SHOW FUNCTIONS lists the functions a statement can call, every one and no other",
                    Canary::new("d3-a-function-is-called-and-not-listed"),
                )
                .and_canary(Canary::new("d3-a-function-is-listed-and-not-called")),
            )
            .gate(
                Gate::new(
                    "an unknown function is a NAMED refusal, never null",
                    Canary::new("d3-an-unknown-function-is-null"),
                ),
            )
            .gate(
                Gate::new(
                    "a sort's words and END name a variable as they stand, and a word that tells a write from a read \
                     does not",
                    Canary::new("d3-end-names-no-variable"),
                )
                .and_canary(Canary::new("d3-with-names-a-variable")),
            )
            .gate(
                Gate::new(
                    "the type check passes what Neo4j was not measured to refuse: a UNION's column of several types, a \
                     subquery's own names, a list or a map that is worked out",
                    Canary::new("d3-a-unions-column-is-typed-by-its-last-arm"),
                )
                .and_canary(Canary::new("d3-a-subquerys-own-name-types-the-one-around-it"))
                .and_canary(Canary::new("d3-a-worked-out-list-is-refused-as-a-literal-is")),
            )
            .gate(
                Gate::new(
                    "a date no calendar has and a time no clock has is refused, from a map, a truncation and a text, and \
                     a day taken from another date is shortened to the month",
                    Canary::new("d3-a-given-day-is-held-to-no-month"),
                )
                .and_canary(Canary::new("d3-a-texts-day-is-held-to-no-month"))
                .and_canary(Canary::new("d3-a-text-names-a-week-its-year-has-not"))
                .and_canary(Canary::new("d3-a-bases-day-is-not-shortened-to-the-month"))
                .and_canary(Canary::new("d3-a-truncated-time-loses-its-millisecond")),
            )
            .gate(
                Gate::new(
                    "a point is held to its coordinate system wherever it comes from, and equal points are the same bits",
                    Canary::new("d3-a-point-keeps-the-zero-below-zero"),
                )
                .and_canary(Canary::new("d3-a-clients-point-may-be-nowhere"))
                .and_canary(Canary::new("d3-a-longitude-stays-past-the-meridian"))
                .and_canary(Canary::new("d3-points-of-two-systems-are-one"))
                .and_canary(Canary::new("d3-points-of-two-systems-have-a-distance"))
                .and_canary(Canary::new("d3-a-distance-is-another-in-its-last-digit"))
                .and_canary(Canary::new("d3-a-box-has-no-borders"))
                .and_canary(Canary::new("d3-a-box-does-not-cross-the-meridian"))
                .and_canary(Canary::new("d3-a-null-is-not-asked-for-first")),
            )
            .gate(
                Gate::new(
                    "a MERGE's properties are a map literal: a parameter there is refused before anything runs",
                    Canary::new("d3-a-merge-takes-a-parameter-map"),
                ),
            )
            .gate(
                Gate::new(
                    "CALL { .. } IN TRANSACTIONS inside another subquery, or in an arm of a UNION, is refused before \
                     anything is written (ledger L-2772)",
                    Canary::new("d3-batches-stand-inside-another-query"),
                )
                .and_canary(Canary::new("d3-batches-stand-in-an-arm-of-a-union")),
            )
            .gate(
                Gate::new(
                    "coalesce answers its first argument that is not null and evaluates none after it, so what a \
                     later argument would raise is never met (ledger L-2642)",
                    Canary::new("d3-coalesce-evaluates-every-argument"),
                ),
            )
            .gate(
                Gate::new(
                    "IN takes its list first: a null list is unknown and an empty one false without the left side \
                     evaluated, so what the left side would raise is never met there; and a right side that is no \
                     list is a list of that one value, never refused (ledger L-2644)",
                    Canary::new("d3-in-evaluates-its-left-side-first"),
                )
                .and_canary(Canary::new("d3-in-refuses-a-right-side-that-is-no-list")),
            )
            .gate(
                Gate::new(
                    "a `_` between two digits says nothing, and the least integer is written with its sign and no other way",
                    Canary::new("d3-a-number-ends-at-its-underscore"),
                )
                .and_canary(Canary::new("d3-the-least-integer-is-taken-from-what-stands-before-it"))
                .and_canary(Canary::new("d3-the-least-integer-is-refused-in-hex")),
            )
            .gate(
                Gate::new(
                    "COLLECT { .. }, and a COUNT { .. } over a UNION, is told by every arm: what it draws, calls and reads by \
                     parameter; and `collect {..}` is a projection where a key follows its brace",
                    Canary::new("d3-collect-draws-once-for-every-row"),
                )
                .and_canary(Canary::new("d3-collect-calls-nothing"))
                .and_canary(Canary::new("d3-collect-is-remembered-without-its-parameters"))
                .and_canary(Canary::new("d3-collect-takes-a-projection-for-a-query")),
            )
            .gate(Gate::new(
                "shortestPath(..) and allShortestPaths(..) as an expression are read between two nodes the row names",
                Canary::new("d3-shortest-expr-takes-an-end-without-a-name"),
            )
            .and_canary(Canary::new("d3-shortest-expr-written-twice-is-two")))
            .gate(
                Gate::new(
                    "a clause with a name chosen at run time is told for what it does with the name in it, and a value \
                     that is no name is refused and never told",
                    Canary::new("d3-what-gives-a-name-is-not-told"),
                )
                .and_canary(Canary::new("d3-a-chosen-names-parameter-is-not-told"))
                .and_canary(Canary::new("d3-a-clause-with-a-chosen-name-only-reads"))
                .and_canary(Canary::new("d3-any-of-several-labels-asks-for-all"))
                .and_canary(Canary::new("d3-any-of-no-labels-asks-for-nothing"))
                .and_canary(Canary::new("d3-a-refusal-tells-the-value-of-a-name")),
            )
            .gate(
                Gate::new(
                    "a CSV file's records are the same in whatever pieces it comes, held to their bounds, and a fault in \
                     one is told by its line and never by its text",
                    Canary::new("d3-a-csv-files-mark-is-its-first-header"),
                )
                .and_canary(Canary::new("d3-a-csv-quote-is-closed-by-the-next"))
                .and_canary(Canary::new("d3-a-csv-record-has-no-bound"))
                .and_canary(Canary::new("d3-a-csv-delimiter-in-two-pieces-is-text"))
                .and_canary(Canary::new("d3-a-csv-fault-tells-no-line")),
            )
            .gate(
                Gate::new(
                    "a whole number is a boolean, 0 false and any other true, and a list is no path to length(), \
                     nodes() and relationships()",
                    Canary::new("d3-a-whole-number-past-one-is-no-true"),
                )
                .and_canary(Canary::new("d3-a-list-has-a-length-as-a-path-has"))
                .and_canary(Canary::new("d3-a-list-has-nodes-as-a-path-has")),
            )
            .gate(Gate::new(
                "split() at an empty text gives the characters of a text, each whole, and no empty one beside them",
                Canary::new("d3-a-text-split-at-nothing-has-empty-ends"),
            ))
            .gate(Gate::new(
                "split() at a list of separators ends a piece at the nearest, and of two at one place at the first in \
                 the list",
                Canary::new("d3-of-two-separators-at-one-place-the-last-wins"),
            ))
            .gate(
                Gate::new(
                    "split() looks at what it splits an empty text at after the text, and is charged its pieces at a \
                     list before it builds one",
                    Canary::new("d3-an-empty-text-is-split-at-a-text-alone"),
                )
                .and_canary(Canary::new("d3-a-split-at-a-list-is-charged-once-built")),
            )
            .gate(
                Gate::new(
                    "nullIf(a, b) is CASE WHEN a = b THEN null ELSE a END: null where the two are equal by Cypher's \
                     equality, a otherwise (ledger L-2644)",
                    Canary::new("d3-nullif-never-answers-null"),
                ),
            )
            .gate(
                Gate::new(
                    "a constraint asks a property for a type a property can be of, in one form whatever its words, and \
                     no type nests past its limit",
                    Canary::new("d3-a-list-that-may-hold-null-is-asked-for"),
                )
                .and_canary(Canary::new("d3-a-types-union-stands-as-written"))
                .and_canary(Canary::new("d3-a-types-union-stands-in-the-order-of-its-names"))
                .and_canary(Canary::new("d3-a-types-lists-stand-among-its-single-values"))
                .and_canary(Canary::new("d3-a-type-nests-past-the-limit")),
            )
    }
}

#[cfg(test)]
mod a_float_is_written_as_neo4j_writes_it {
    use super::float_text;

    /// What Neo4j 5.26.27 answered for `toString(f)`, constant expressions
    /// on a production server, 2026-11-11: every value here was measured.
    const MEASURED: &[(f64, &str)] = &[
        (3.0, "3.0"),
        (-0.0, "-0.0"),
        (0.0, "0.0"),
        (1.5, "1.5"),
        (100.0, "100.0"),
        (1e21, "1.0E21"),
        (1e7, "1.0E7"),
        (9999999.0, "9999999.0"),
        (12345678.9, "1.23456789E7"),
        (0.001, "0.001"),
        (0.0001, "1.0E-4"),
        (0.00012345, "1.2345E-4"),
        (1e-7, "1.0E-7"),
        (123456789012345680.0, "1.2345678901234568E17"),
        (1e16, "1.0E16"),
        (0.1 + 0.2, "0.30000000000000004"),
        (1.0 / 3.0, "0.3333333333333333"),
        (2.5e-5, "2.5E-5"),
        (1e22, "1.0E22"),
        (1e23, "1.0E23"),
        (4.9e-324, "4.9E-324"),
        (f64::MAX, "1.7976931348623157E308"),
        (9007199254740992.0, "9.007199254740992E15"),
        (0.5, "0.5"),
        (1234567.0, "1234567.0"),
        (1234567.125, "1234567.125"),
        (999999.9999, "999999.9999"),
        (0.00999, "0.00999"),
        (9.999e-4, "9.999E-4"),
        (8.41e21, "8.41E21"),
        (2e23, "2.0E23"),
        (5e-324, "4.9E-324"),
        (1.0e100, "1.0E100"),
        (123.456e-10, "1.23456E-8"),
        (-1.5e10, "-1.5E10"),
        (-7.0, "-7.0"),
        (f64::INFINITY, "Infinity"),
        (f64::NEG_INFINITY, "-Infinity"),
        (f64::NAN, "NaN"),
        // The second battery: the two values that tell the JDK 19 rule
        // from the one before it, and the smallest subnormals.
        (2.82879384806159e17, "2.82879384806159E17"),
        (2.0e-3, "0.002"),
        (1e-323, "9.9E-324"),
        (5e-323, "4.9E-323"),
        (2e-323, "2.0E-323"),
        (1.5e-323, "1.5E-323"),
        (6e-323, "5.9E-323"),
        (1.0e-320, "1.0E-320"),
        (1.0e-5, "1.0E-5"),
        (123456.7, "123456.7"),
        (0.1, "0.1"),
        (100000.0, "100000.0"),
        (1e6, "1000000.0"),
        (999999.9999999999, "999999.9999999999"),
        (4.35, "4.35"),
        (0.000001, "1.0E-6"),
        (1.0e-10, "1.0E-10"),
        (9223372036854775807.0, "9.223372036854776E18"),
        (1e15, "1.0E15"),
        (12345678901234567890.0, "1.2345678901234567E19"),
        (0.0010000000000000002, "0.0010000000000000002"),
        (9999999.999999998, "9999999.999999998"),
        (0.00099999999999999, "9.9999999999999E-4"),
        (10000000.000000002, "1.0000000000000002E7"),
        (2.2250738585072014e-308, "2.2250738585072014E-308"),
        (2.225073858507201e-308, "2.225073858507201E-308"),
        (123.0, "123.0"),
        (-123.456, "-123.456"),
    ];

    #[test]
    fn every_measured_value_is_written_as_neo4j_wrote_it() {
        for (f, text) in MEASURED {
            assert_eq!(float_text(*f), *text, "{f:e}");
        }
    }

    /// The text reads back as the float it was written from, bit for bit,
    /// over every measured value and a spread of bit patterns: each power
    /// of two with its neighbours either side, and a walk of the whole
    /// range by a fixed stride of bits. And its form is the rule's: two
    /// digits at least, one point, an `E` exactly outside [10^-3, 10^7).
    #[test]
    fn the_text_reads_back_and_has_the_rules_form() {
        let mut values: Vec<f64> = MEASURED.iter().map(|(f, _)| *f).filter(|f| f.is_finite()).collect();
        for e in -1074..=1023 {
            let p = 2f64.powi(e);
            for f in [p, f64::from_bits(p.to_bits() + 1), f64::from_bits(p.to_bits().saturating_sub(1))] {
                values.extend([f, -f]);
            }
        }
        let mut bits = 1u64;
        while bits < f64::INFINITY.to_bits() {
            values.push(f64::from_bits(bits));
            bits += 0x0003_9E37_79B9_7F4A;
        }
        assert!(values.len() > 20_000, "{}", values.len());
        for f in values {
            let text = float_text(f);
            let back: f64 = text.parse().unwrap_or_else(|e| panic!("{text} does not read back: {e}"));
            assert_eq!(back.to_bits(), f.to_bits(), "{text} reads back as {back:e}, written from {f:e}");
            let magnitude = f.abs();
            let plain = magnitude == 0.0 || (1e-3..1e7).contains(&magnitude);
            assert_eq!(text.contains('E'), !plain, "{text}");
            assert_eq!(text.matches('.').count(), 1, "{text}");
            let mantissa = text.split('E').next().expect("a mantissa");
            let (whole, fraction) = mantissa.trim_start_matches('-').split_once('.').expect("a point");
            assert!(!whole.is_empty() && !fraction.is_empty(), "{text}");
            if !plain {
                assert_eq!(whole.len(), 1, "{text}");
                assert_ne!(whole, "0", "{text}");
            }
            assert!(fraction == "0" || !fraction.ends_with('0'), "a trailing zero: {text}");
        }
    }
}
