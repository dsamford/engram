//! The clause parser — MATCH through CALL, on top of the expression parser.
//!
//! The parser is deliberately permissive about clause ORDER (a RETURN in the
//! middle parses); ordering is a semantic rule the binder owns, where it can
//! be stated once with a good message rather than encoded in a grammar that
//! produces "expected end of input".

use engram_observe::counted;

mod catalogue;
mod csv_place;
mod gql;
mod lasting;
mod names;
mod path_modes;
mod paths;
mod property_type;
mod search_rel;

pub use csv_place::csv_functions_as_written;
pub(crate) use csv_place::{CsvPlace, is_of_the_csv_record};
pub(crate) use gql::Body;
pub use lasting::NAMES_HANDED_ON_MOST;
mod shortest;
mod show_kinds;
mod transactions;
pub use transactions::{TransactionIds, TransactionsCmd, asks_of_transactions_alone};

use crate::ast::{BinOp, Expr, MapProjectionItem};
use crate::parser::{ParseError, Parser};
use crate::stack::{
    STACK_PER_CLAUSE, STACK_PER_EXPR_LEVEL, STACK_PER_HOP, STACK_PER_MATCH, STACK_PER_REL_PAIR,
};
use crate::stmt::{
    Batches, Clause, FilterOp, NameAt, NodePattern, OnError, OrderItem, PathPattern, Pattern, ProjItem, Projection, Query,
    RelDir, RelPattern, RemoveItem, Search, SearchFilter, SearchKind, SetItem, SetOf, Shortest,
    ShowTail, SingleQuery, SubqueryBody, VarLength,
};
use crate::token::TokenKind;

/// Parse a whole statement (one query, optional trailing `;`).
pub fn parse_statement(src: &str) -> Result<Query, ParseError> {
    let mut p = Parser::of_statement(src)?;
    let mut q = p.query()?;
    let _ = p.eat(&TokenKind::Semicolon);
    p.expect_eof()?;
    counted!("cypher.statements parsed");
    lasting::carry(&mut q)?;
    Ok(q)
}

/// What the clause that holds a pattern does with it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PatternUse {
    /// Finds what it describes: a MATCH, a subquery.
    Match,
    /// Finds what it describes, where an expression could stand: a pattern
    /// predicate or comprehension, read on trial ([`Parser::trial_path`]).
    Expression,
    /// Makes it: `CREATE`.
    Create,
    /// Finds it or makes it: `MERGE`, whose nodes and relationships take their
    /// properties from a map literal only ([`Parser::pattern_props`]).
    Merge,
}

impl PatternUse {
    /// Whether the pattern only finds: what is made takes no condition.
    fn finds(self) -> bool {
        matches!(self, PatternUse::Match | PatternUse::Expression)
    }
}

/// A label expression as it is read: what is asked of a node's labels, or of a
/// relationship's type.
pub(crate) enum Labels {
    /// The label is there.
    Name(String),
    /// `%`: any label is.
    Any,
    Not(Box<Labels>),
    All(Vec<Labels>),
    AnyOf(Vec<Labels>),
}

impl Labels {
    /// The names, where every one of them and nothing else is asked for.
    pub(crate) fn names(self) -> Result<Vec<String>, Labels> {
        let plain = match &self {
            Labels::Name(_) => true,
            Labels::All(parts) => parts.iter().all(|p| matches!(p, Labels::Name(_))),
            _ => false,
        };
        if !plain {
            return Err(self);
        }
        Ok(self
            .required()
            .into_iter()
            .filter_map(|p| match p {
                Labels::Name(name) => Some(name),
                _ => None,
            })
            .collect())
    }

    /// The names, where any one of them will do.
    fn any_of(self) -> Result<Vec<String>, Labels> {
        match self {
            Labels::Name(name) => Ok(vec![name]),
            Labels::AnyOf(parts) if parts.iter().all(|p| matches!(p, Labels::Name(_))) => Ok(parts
                .into_iter()
                .filter_map(|p| match p {
                    Labels::Name(name) => Some(name),
                    _ => None,
                })
                .collect()),
            other => Err(other),
        }
    }

    /// The parts that must all hold.
    fn required(self) -> Vec<Labels> {
        match self {
            Labels::All(parts) => parts,
            other => vec![other],
        }
    }

    /// How many levels its test stands over the node it asks of: the test of a
    /// name is one, `%` three, and operands are joined shallow.
    pub(crate) fn levels(&self) -> u32 {
        match self {
            Labels::Name(_) => 1,
            Labels::Any => 3,
            Labels::Not(inner) => inner.levels().saturating_add(1),
            Labels::All(parts) | Labels::AnyOf(parts) => {
                let joined = parts.len().next_power_of_two().trailing_zeros();
                parts.iter().map(Labels::levels).max().unwrap_or(0).saturating_add(joined)
            }
        }
    }
}

/// The procedure `LOAD CSV` is a call of.
pub(crate) const LOAD_CSV: &str = "engram.load.csv";

/// `(ORDER BY keys, SKIP, LIMIT)` -- the tail every projection may carry.
type ProjectionTail = (Vec<OrderItem>, Option<Expr>, Option<Expr>);

/// Keywords that BEGIN a clause — used to decide whether an `EXISTS {…}`
/// body is a subquery or a bare pattern.
fn starts_clause(k: &TokenKind) -> bool {
    matches!(
        k,
        TokenKind::Keyword(
            "MATCH"
                | "OPTIONAL"
                | "UNWIND"
                | "WITH"
                | "RETURN"
                | "CREATE"
                | "MERGE"
                | "SET"
                | "REMOVE"
                | "DELETE"
                | "DETACH"
                | "FOREACH"
                | "CALL"
        )
    )
}

impl Parser<'_> {
    pub(crate) fn query(&mut self) -> Result<Query, ParseError> {
        let opens_the_statement = self.at == 0;
        let mut first = self.single_query()?;
        if opens_the_statement {
            self.answer_what_is_made(&mut first);
        }
        if !matches!(self.peek(), TokenKind::Keyword("UNION")) {
            return Ok(Query::Single(first));
        }
        // The arms run one after another, each from an empty stack, so the
        // union needs what its hungriest arm needs — not their sum. Each
        // arm's estimate is taken as it completes and the largest carried on
        // (see `crate::stack`): summing them would refuse a union of many
        // small arms, which is iterative here and in the interpreter and has
        // no depth to bound.
        let mut hungriest = self.take_estimate();
        let mut arms = vec![first];
        let mut all: Option<bool> = None;
        while self.eat_kw("UNION") {
            let this_all = self.eat_kw("ALL");
            match all {
                None => all = Some(this_all),
                Some(prev) if prev != this_all => {
                    return self.refuse("consistent UNION / UNION ALL (mixing them is invalid)");
                }
                Some(_) => {}
            }
            let mut arm = self.single_query()?;
            if opens_the_statement {
                self.answer_what_is_made(&mut arm);
            }
            arms.push(arm);
            hungriest = hungriest.max(self.take_estimate());
        }
        self.tall = hungriest;
        // A batch of one arm would commit what the arms before it wrote
        // (ledger L-2772). One further in was refused where it stands.
        if arms.iter().flat_map(|a| &a.clauses).any(|c| matches!(c, Clause::CallSubquery { batches: Some(_), .. })) {
            return self.refuse("a UNION without CALL { .. } IN TRANSACTIONS in its arms (it is not supported there)");
        }
        Ok(Query::Union {
            all: all.expect("at least one UNION"),
            arms,
        })
    }

    /// `q`, a whole statement or an arm of one, answers what a procedure read
    /// as its clause made where it ends in that call, and not in `FINISH`.
    fn answer_what_is_made(&self, q: &mut SingleQuery) {
        let last = self.at.checked_sub(1).map(|i| &self.tokens[i].kind);
        if !matches!(last, Some(TokenKind::Ident(w)) if w.eq_ignore_ascii_case("FINISH")) {
            crate::apoc::write::answer_what_is_made(&mut q.clauses);
        }
    }

    /// One query of a statement, a union's arm or a subquery's body, read
    /// in the namespace the query around it reads unless its own `USE
    /// NAMESPACE` names another ([`Parser::use_namespace`]): what its index
    /// hints are recorded with. An arm of a union reads what the query
    /// around the union reads, never what an arm before it named.
    fn single_query(&mut self) -> Result<SingleQuery, ParseError> {
        let around = self.use_namespace;
        // What a query inside this one is the body of is an expression's, but
        // where a CALL says otherwise.
        let body = std::mem::replace(&mut self.next_body, Body::Expression);
        let outer = std::mem::replace(&mut self.body, body.clone());
        // In an expression's body they are the row's around it. A CALL's has rows of its own.
        let csv_around = self.csv_place;
        self.csv_place = match (&body, csv_around) {
            (Body::Expression, CsvPlace::Of(n)) => CsvPlace::Around(n),
            (Body::Expression, place) => place,
            (Body::Whole, _) | (_, CsvPlace::None) => CsvPlace::None,
            _ => CsvPlace::Lost,
        };
        let mut q = self.single_query_in();
        if let Ok(q) = &mut q {
            self.carry_the_csv_record(q);
        }
        self.csv_place = csv_around;
        self.body = outer;
        self.next_body = body;
        self.use_namespace = around;
        q
    }

    fn single_query_in(&mut self) -> Result<SingleQuery, ParseError> {
        let opens_the_statement = self.at == 0;
        let mut clauses = Vec::new();
        // `USE NAMESPACE n`, only ever first: what a query reads is decided
        // before any of it runs, never half way through.
        if self.ident_is("USE") && self.ident_ahead(1, "NAMESPACE") {
            self.bump();
            self.bump();
            let namespace = match self.peek().clone() {
                TokenKind::Int(n) if (0..=i64::from(u32::MAX)).contains(&n) => {
                    self.bump();
                    n as u32
                }
                _ => return self.refuse("a namespace number after USE NAMESPACE"),
            };
            clauses.push(Clause::Use { namespace });
            self.use_namespace = Some(namespace);
            if matches!(
                self.peek(),
                TokenKind::Eof | TokenKind::Semicolon | TokenKind::RBrace | TokenKind::Keyword("UNION")
            ) {
                return self.refuse("a clause after USE NAMESPACE: it names what the query reads, and reads nothing itself");
            }
        }
        loop {
            match self.peek() {
                TokenKind::Eof
                | TokenKind::Semicolon
                | TokenKind::RBrace
                | TokenKind::Keyword("UNION") => break,
                TokenKind::Ident(w) if w.eq_ignore_ascii_case("FINISH") && !clauses.is_empty() => {
                    self.finish(&mut clauses, opens_the_statement)?;
                    break;
                }
                _ => self.clause_into(&mut clauses)?,
            }
        }
        if clauses.is_empty() {
            return self.refuse("a clause");
        }
        // Standalone: the statement's one clause, in no subquery and no arm of
        // a union, with nothing after it (a WHERE would be read as its own).
        if let Some(expected) = self.standalone.take() {
            let alone = clauses.len() == 1
                && opens_the_statement
                && (matches!(clauses[0], Clause::CallProcedure { where_: None, .. })
                    || crate::apoc::write::is_a_bare_call(&clauses[0]))
                && matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon);
            if !alone {
                return self.refuse(expected);
            }
        }
        Ok(SingleQuery { clauses })
    }

    /// `FINISH`, Neo4j's end of a statement that answers nothing (5.19), after
    /// `clauses`. After an update, or a subquery, it says what the statement
    /// does without it and is left out, so the statement is the one it would
    /// be. After a read it is the clause that lets the statement end there,
    /// which only a whole statement may: in a subquery or an arm of a union
    /// Neo4j's manual does not say what it means.
    fn finish(&mut self, clauses: &mut Vec<Clause>, whole: bool) -> Result<(), ParseError> {
        let says_nothing = matches!(clauses.last(), Some(Clause::Named(n)) if n.clause.may_write()) || matches!(
            clauses.last(),
            Some(
                Clause::Create { .. }
                    | Clause::Merge { .. }
                    | Clause::Set { .. }
                    | Clause::Remove { .. }
                    | Clause::Delete { .. }
                    | Clause::Foreach { .. }
                    | Clause::CallSubquery { .. }
            )
        );
        if matches!(clauses.last(), Some(Clause::Return { .. } | Clause::Use { .. })) {
            return self.refuse("the end of the query after RETURN, or a clause before FINISH");
        }
        self.bump();
        if !matches!(
            self.peek(),
            TokenKind::Eof | TokenKind::Semicolon | TokenKind::RBrace | TokenKind::Keyword("UNION")
        ) {
            return self.refuse("the end of the query after FINISH");
        }
        if says_nothing {
            return Ok(());
        }
        if !whole || !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
            return self.refuse("FINISH after a read only at the end of a whole statement (not in a subquery or a UNION)");
        }
        clauses.push(Clause::Finish);
        Ok(())
    }

    /// Parse one clause into `out` -- one AST clause, or the two a desugared
    /// form produces (see `Parser::pending`).
    fn clause_into(&mut self, out: &mut Vec<Clause>) -> Result<(), ParseError> {
        let (began, told) = (out.len(), self.inner_lets.len());
        // INSERT, LET and FILTER, each as the clause it means.
        if self.gql_clause_into(out)? {
            return self.lets_inside(out, began, told);
        }
        // The clause around this one, whose expression holds it, keeps its own.
        let around = std::mem::take(&mut self.open_names);
        let first = self.clause()?;
        let places = std::mem::replace(&mut self.open_names, around);
        self.csv_after(&first);
        out.push(self.with_its_names(first, places)?);
        if let Some(second) = self.pending.take() {
            out.push(second);
        }
        self.lets_inside(out, began, told)
    }

    fn clause(&mut self) -> Result<Clause, ParseError> {
        if self.ident_is("USE") && self.ident_ahead(1, "NAMESPACE") {
            return self.refuse(
                "a clause: USE NAMESPACE begins a query or a CALL subquery, and is never later in one",
            );
        }
        if self.eat_kw("OPTIONAL") {
            if self.eat_kw("CALL") {
                return self.optional_call();
            }
            if !self.eat_kw("MATCH") {
                return self.refuse("MATCH or CALL after OPTIONAL");
            }
            return self.match_body(true);
        }
        if self.eat_kw("MATCH") {
            return self.match_body(false);
        }
        if self.ident_is("LOAD") && self.ident_ahead(1, "CSV") {
            return self.load_csv();
        }
        if self.eat_kw("UNWIND") {
            let expr = self.expr()?;
            if !self.eat_kw("AS") {
                return self.refuse("AS after the UNWIND expression");
            }
            let alias = self.variable_token("a variable after AS")?;
            self.hold(STACK_PER_CLAUSE)?;
            return Ok(Clause::Unwind { expr, alias });
        }
        if self.eat_kw("WITH") {
            let proj = self.projection()?;
            let where_ = if self.eat_kw("WHERE") {
                Some(self.expr()?)
            } else {
                None
            };
            // Neo4j (5.26 verified) also accepts the sub-clauses AFTER the WHERE:
            // `WITH s, count(e) AS n WHERE n >= 1 ORDER BY n DESC LIMIT 5`. openCypher
            // puts ORDER BY / SKIP / LIMIT before WHERE, and the two orders MEAN
            // different things — canonical `WITH … ORDER BY … LIMIT k WHERE p`
            // limits first and filters the k survivors; this form filters first and
            // orders/limits what is left. Its ORDER BY sees only the projected names
            // (Neo4j: "Variable `v` not defined" for a pre-projection variable),
            // which is exactly `WITH * ORDER BY … SKIP … LIMIT …` on the filtered
            // rows — so that is what it parses to: this WITH keeps the filter, and a
            // second, `*` WITH carries the tail. A production read of this form
            // was the first a comparison run refused for it.
            if where_.is_some()
                && proj.order.is_empty()
                && proj.skip.is_none()
                && proj.limit.is_none()
                && (matches!(self.peek(), TokenKind::Keyword("ORDER" | "SKIP" | "LIMIT")) || self.ident_is("OFFSET"))
            {
                let (order, skip, limit) = self.order_skip_limit()?;
                counted!("cypher.with where-first tail desugared");
                // The desugared second WITH is a clause like any other.
                self.hold(STACK_PER_CLAUSE)?;
                self.pending = Some(Clause::With {
                    proj: Projection {
                        distinct: false,
                        star: true,
                        items: Vec::new(),
                        order,
                        skip,
                        limit,
                    },
                    where_: None,
                });
            }
            self.hold(STACK_PER_CLAUSE)?;
            return Ok(Clause::With { proj, where_ });
        }
        if self.eat_kw("RETURN") {
            let proj = self.projection()?;
            self.hold(STACK_PER_CLAUSE)?;
            return Ok(Clause::Return { proj });
        }
        if self.eat_kw("CREATE") {
            return Ok(Clause::Create {
                pattern: self.pattern_of(PatternUse::Create)?,
            });
        }
        if self.eat_kw("MERGE") {
            self.name_at = Some(NameAt::Label { path: 0, node: 0 });
            let path = self.path_pattern_of(PatternUse::Merge)?;
            let (mut on_create, mut on_match) = (Vec::new(), Vec::new());
            while self.eat_kw("ON") {
                if self.eat_kw("CREATE") {
                    if !self.eat_kw("SET") {
                        return self.refuse("SET after ON CREATE");
                    }
                    self.set_items_into(&mut on_create, SetOf::OnCreate)?;
                } else if self.eat_kw("MATCH") {
                    if !self.eat_kw("SET") {
                        return self.refuse("SET after ON MATCH");
                    }
                    self.set_items_into(&mut on_match, SetOf::OnMatch)?;
                } else {
                    return self.refuse("CREATE or MATCH after ON");
                }
            }
            return Ok(Clause::Merge {
                path,
                on_create,
                on_match,
            });
        }
        if self.eat_kw("SET") {
            let mut items = Vec::new();
            self.set_items_into(&mut items, SetOf::Set)?;
            return Ok(Clause::Set { items });
        }
        if self.eat_kw("REMOVE") {
            let mut items = vec![self.remove_item(0)?];
            while self.eat(&TokenKind::Comma) {
                items.push(self.remove_item(items.len())?);
            }
            return Ok(Clause::Remove { items });
        }
        if self.eat_kw("DETACH") {
            if !self.eat_kw("DELETE") {
                return self.refuse("DELETE after DETACH");
            }
            return self.delete_body(true);
        }
        if self.eat_kw("DELETE") {
            return self.delete_body(false);
        }
        if self.eat_kw("FOREACH") {
            self.expect(&TokenKind::LParen, "`(` after FOREACH")?;
            let var = self.variable_token("the FOREACH variable")?;
            if !self.eat_kw("IN") {
                return self.refuse("IN after the FOREACH variable");
            }
            let source = self.expr()?;
            self.expect(&TokenKind::Pipe, "`|` before the FOREACH updates")?;
            // The body is a query of its own, run per element — and re-entered
            // the clause grammar with no bound: `FOREACH (… | FOREACH (… | …))`
            // recursed in the PARSER until the process died, 192 levels on the
            // declared stack. See `Parser::nested`.
            let updates = self.nested(|p| {
                let mut updates = Vec::new();
                while !matches!(p.peek(), TokenKind::RParen | TokenKind::Eof) {
                    p.updates_only()?;
                    p.clause_into(&mut updates)?;
                }
                Ok(updates)
            })?;
            self.expect(&TokenKind::RParen, "`)` closing FOREACH")?;
            if updates.is_empty() {
                return self.refuse("at least one update clause in FOREACH");
            }
            return Ok(Clause::Foreach {
                var,
                source,
                updates,
            });
        }
        if self.eat_kw("CALL") {
            return self.call();
        }
        self.refuse("a clause (MATCH, RETURN, WITH, CREATE, MERGE, …)")
    }

    /// What stands after `OPTIONAL CALL`: a subquery, or a procedure with the
    /// columns it yields.
    ///
    /// A procedure is written as the body of a subquery that yields and
    /// returns them, `OPTIONAL CALL p(x) YIELD a` as `OPTIONAL CALL (*) {
    /// CALL p(x) YIELD a RETURN a }`: whatever holds a session, a commit or a
    /// memory to what a call does knows it there already.
    fn optional_call(&mut self) -> Result<Clause, ParseError> {
        match self.call()? {
            Clause::CallSubquery { query, batches, imports, optional: _ } => {
                Ok(Clause::CallSubquery { query, batches, imports, optional: true })
            }
            Clause::CallProcedure { name, args, yields, where_ } => {
                if yields.is_empty() {
                    return self.refuse("YIELD and the columns' names after a procedure's OPTIONAL CALL");
                }
                let items = yields
                    .iter()
                    .map(|(column, alias)| {
                        let named = alias.clone().unwrap_or_else(|| column.clone());
                        ProjItem { expr: Expr::Var(named.clone()), alias: Some(named), text: None }
                    })
                    .collect();
                let proj = Projection { distinct: false, star: false, items, order: Vec::new(), skip: None, limit: None };
                self.hold(STACK_PER_CLAUSE)?;
                Ok(Clause::CallSubquery {
                    query: Box::new(Query::Single(SingleQuery {
                        clauses: vec![Clause::CallProcedure { name, args, yields, where_ }, Clause::Return { proj }],
                    })),
                    batches: None,
                    imports: vec!["*".to_string()],
                    optional: true,
                })
            }
            _ => self.refuse("a subquery or a procedure after OPTIONAL CALL"),
        }
    }

    /// What stands after `CALL`.
    fn call(&mut self) -> Result<Clause, ParseError> {
        // The Cypher-5 scoped form: CALL (a, b) { … } / CALL (*) { … }.
        if matches!(self.peek(), TokenKind::LParen) {
            self.bump();
            let mut imports = Vec::new();
            if self.eat(&TokenKind::Star) {
                imports.push("*".to_string());
            } else if !matches!(self.peek(), TokenKind::RParen) {
                loop {
                    imports.push(self.variable_token("an imported variable")?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
            }
            self.expect(&TokenKind::RParen, "`)` closing the import list")?;
            self.expect(&TokenKind::LBrace, "`{` opening the subquery")?;
            let query = self.called(&imports)?;
            self.expect(&TokenKind::RBrace, "`}` closing the subquery")?;
            self.hold(STACK_PER_CLAUSE)?;
            let batches = self.batches()?;
            return Ok(Clause::CallSubquery {
                query: Box::new(query),
                batches,
                imports,
                optional: false,
            });
        }
        if self.eat(&TokenKind::LBrace) {
            // A subquery re-entered the grammar at `query()` with no bound:
            // `CALL { CALL { CALL { …` recursed in the PARSER until the
            // process died — 177 levels on the declared stack, before
            // anything ran. See `Parser::nested`.
            let query = self.called(&[])?;
            self.expect(&TokenKind::RBrace, "`}` closing the subquery")?;
            self.hold(STACK_PER_CLAUSE)?;
            let batches = self.batches()?;
            return Ok(Clause::CallSubquery {
                query: Box::new(query),
                batches,
                imports: Vec::new(),
                optional: false,
            });
        }
        // A procedure call: dotted name, args, YIELD.
        let mut parts = vec![self.name_token("a procedure name")?];
        while self.eat(&TokenKind::Dot) {
            parts.push(self.name_token("a procedure name segment")?);
        }
        let name = parts.join(".").to_lowercase();
        let mut args = Vec::new();
        // Neo4j lets a call that is the whole statement leave out the
        // parentheses of a procedure that takes no argument. One that
        // needs an argument is refused by its signature: the arguments
        // Neo4j then takes from parameters of the same names are not read.
        if matches!(
            self.peek(),
            TokenKind::Eof | TokenKind::Semicolon | TokenKind::Keyword("YIELD")
        ) {
            self.standalone = Some("`(` opening procedure arguments (they are left out only by a CALL that is the whole statement)");
        } else {
            self.expect(&TokenKind::LParen, "`(` opening procedure arguments")?;
            if !matches!(self.peek(), TokenKind::RParen) {
                loop {
                    args.push(self.expr()?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
            }
            self.expect(&TokenKind::RParen, "`)` closing procedure arguments")?;
        }
        let mut yields = Vec::new();
        if matches!(self.peek(), TokenKind::Keyword("YIELD")) && matches!(self.peek_at(1), TokenKind::Star) {
            // Every column the procedure declares, which is what a
            // standalone call answers with no YIELD at all.
            self.bump();
            self.bump();
            self.standalone = Some("a CALL that is the whole statement before YIELD * (name the columns elsewhere)");
        } else if self.eat_kw("YIELD") {
            loop {
                let field = self.variable_token("a YIELD field")?;
                let alias = if self.eat_kw("AS") {
                    Some(self.variable_token("an alias")?)
                } else {
                    None
                };
                yields.push((field, alias));
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        let where_ = if self.eat_kw("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };
        self.hold(STACK_PER_CLAUSE)?;
        if name.starts_with("apoc.") {
            let mut where_ = where_;
            return match crate::apoc::write::read(&name, &mut args, &yields, &mut where_) {
                Ok(Some(query)) => {
                    // A query of its own, of at most six clauses and one hop, made here and charged as one written.
                    let beside = self.mark();
                    self.hold(STACK_PER_CLAUSE.saturating_mul(7))?;
                    self.close_nested(beside)?;
                    Ok(Clause::CallSubquery {
                        query: Box::new(query),
                        batches: None,
                        imports: vec!["*".to_string()],
                        optional: false,
                    })
                }
                Ok(None) => Ok(Clause::CallProcedure { name, args, yields, where_ }),
                Err(takes) => self.refuse(takes),
            };
        }
        Ok(Clause::CallProcedure {
            name,
            args,
            yields,
            where_,
        })
    }

    /// `LOAD CSV [WITH HEADERS] FROM url AS row [FIELDTERMINATOR 'c']`: the call
    /// of `engram.load.csv` it is. No clause of its own: what asks a session's
    /// rights, holds it to its scope, tells what a statement reads and shows a
    /// plan knows a call at every nesting already.
    fn load_csv(&mut self) -> Result<Clause, ParseError> {
        self.bump();
        self.bump();
        let mut options = Vec::new();
        if self.eat_kw("WITH") {
            if !self.ident_is("HEADERS") {
                return self.refuse("HEADERS after LOAD CSV WITH");
            }
            self.bump();
            options.push(("headers".to_string(), Expr::Bool(true)));
        }
        if !self.ident_is("FROM") {
            return self.refuse("FROM and the file's URL after LOAD CSV");
        }
        self.bump();
        let url = self.expr()?;
        if !self.eat_kw("AS") {
            return self.refuse("AS after the file's URL");
        }
        let alias = self.variable_token("a variable after AS")?;
        if self.ident_is("FIELDTERMINATOR") {
            self.bump();
            let TokenKind::Str(c) = self.peek().clone() else {
                return self.refuse("a character in quotes after FIELDTERMINATOR");
            };
            self.bump();
            options.push(("fieldTerminator".to_string(), Expr::Str(c)));
        }
        // It reads and answers nothing, as UNWIND does.
        if matches!(
            self.peek(),
            TokenKind::Eof | TokenKind::Semicolon | TokenKind::RBrace | TokenKind::Keyword("UNION")
        ) {
            return self.refuse("a clause after LOAD CSV, which ends no query");
        }
        self.hold(STACK_PER_CLAUSE)?;
        Ok(Clause::CallProcedure {
            name: LOAD_CSV.to_string(),
            args: vec![url, Expr::Map(options)],
            yields: std::iter::once(("row".to_string(), Some(alias))).chain(self.csv_yields()).collect(),
            where_: None,
        })
    }

    /// `SKIP`, or `OFFSET`, Neo4j's other word for it (5.24). `OFFSET` is no
    /// reserved word: it is one here because nothing else can stand after a
    /// projection's items or its sort keys, and stays a name everywhere else.
    fn eat_skip(&mut self) -> bool {
        if self.ident_is("OFFSET") {
            self.bump();
            return true;
        }
        self.eat_kw("SKIP")
    }

    /// What may follow the braces of a CALL, for both its forms: `IN [[n] CONCURRENT]
    /// TRANSACTIONS [OF n ROWS] [ON ERROR ..] [REPORT STATUS AS s]`, the last two in either order.
    fn batches(&mut self) -> Result<Option<Box<Batches>>, ParseError> {
        if !matches!(self.peek(), TokenKind::Keyword("IN")) {
            return Ok(None);
        }
        // Its batches commit, and what the query around it wrote before
        // would commit with them (ledger L-2772): only where no query is
        // around it, as in Neo4j.
        if self.inner > 0 {
            return self.refuse(
                "a CALL { .. } IN TRANSACTIONS at the statement's own level (inside another subquery it is not \
                 supported)",
            );
        }
        self.bump();
        let transactions = |p: &Self| p.ident_is("TRANSACTIONS") || p.ident_is("TRANSACTION");
        let mut batches = Batches::default();
        if !transactions(self) {
            if !self.ident_is("CONCURRENT") {
                batches.at_once = Some(self.of_the_statement("the number of concurrent transactions")?);
            }
            if !self.ident_is("CONCURRENT") {
                return self.refuse("TRANSACTIONS, or CONCURRENT TRANSACTIONS, after a CALL's IN");
            }
            self.bump();
            batches.concurrent = true;
        }
        if !transactions(self) {
            return self.refuse("TRANSACTIONS after CONCURRENT");
        }
        self.bump();
        // `OF n ROWS`: the rows each transaction takes (ledger L-2211).
        if self.ident_is("OF") {
            self.bump();
            batches.rows = Some(self.of_the_statement("the batch size")?);
            if !self.ident_is("ROWS") && !self.ident_is("ROW") {
                return self.refuse("ROWS after the batch size");
            }
            self.bump();
        }
        self.on_error_and_status(&mut batches)?;
        if self.ident_is("DISJOINT") {
            return self.refuse("the end of CALL { .. } IN TRANSACTIONS (its DISJOINT BY is not supported)");
        }
        Ok(Some(Box::new(batches)))
    }

    /// `ON ERROR ..` and `REPORT STATUS AS s`, each once.
    fn on_error_and_status(&mut self, batches: &mut Batches) -> Result<(), ParseError> {
        let mut said = false;
        loop {
            if matches!(self.peek(), TokenKind::Keyword("ON")) || self.ident_is("ON") {
                if said {
                    return self.refuse("one ON ERROR behind CALL { .. } IN TRANSACTIONS");
                }
                self.bump();
                if !self.ident_is("ERROR") {
                    return self.refuse("ERROR after ON behind CALL { .. } IN TRANSACTIONS");
                }
                self.bump();
                if self.ident_is("RETRY") {
                    self.bump();
                    self.retry(batches)?;
                } else {
                    batches.on_error = self.once_it_failed("CONTINUE, BREAK or FAIL after ON ERROR, or RETRY")?;
                }
                said = true;
            } else if self.ident_is("REPORT") {
                if batches.status.is_some() {
                    return self.refuse("one REPORT STATUS behind CALL { .. } IN TRANSACTIONS");
                }
                self.bump();
                if !self.ident_is("STATUS") {
                    return self.refuse("STATUS after REPORT");
                }
                self.bump();
                if !self.eat_kw("AS") {
                    return self.refuse("AS after REPORT STATUS");
                }
                batches.status = Some(self.variable_token("a variable after REPORT STATUS AS")?);
            } else {
                break;
            }
        }
        // A status tells of the batches a statement goes on past.
        if batches.status.is_some() && batches.on_error == OnError::Fail {
            return self.refuse("ON ERROR CONTINUE or ON ERROR BREAK beside REPORT STATUS, which can only be used with one of them");
        }
        Ok(())
    }

    /// `[FOR] [n SEC | SECOND | SECONDS] [THEN CONTINUE | BREAK | FAIL]`, behind RETRY. Behind
    /// `FOR` the seconds are any expression; without it one that begins as no clause can, for
    /// `RETRY` may end the CALL and a clause may follow.
    fn retry(&mut self, batches: &mut Batches) -> Result<(), ParseError> {
        batches.retries = true;
        let begins = matches!(
            self.peek(),
            TokenKind::Int(_) | TokenKind::Float(_) | TokenKind::Param(_) | TokenKind::LParen | TokenKind::Minus | TokenKind::Plus
        );
        if self.eat_kw("FOR") || begins {
            batches.retry_for = Some(self.of_the_statement("the time to retry for")?);
            if !["SEC", "SECOND", "SECONDS"].iter().any(|w| self.ident_is(w)) {
                return self.refuse("SECONDS after the time to retry for");
            }
            self.bump();
        }
        if self.eat_kw("THEN") {
            batches.on_error = self.once_it_failed("CONTINUE, BREAK or FAIL after RETRY's THEN")?;
        }
        Ok(())
    }

    /// What becomes of the statement once a batch failed for good.
    fn once_it_failed(&mut self, wanted: &str) -> Result<OnError, ParseError> {
        let mode = if self.ident_is("CONTINUE") {
            OnError::Continue
        } else if self.ident_is("BREAK") {
            OnError::Break
        } else if self.ident_is("FAIL") {
            OnError::Fail
        } else {
            return self.refuse(wanted);
        };
        self.bump();
        Ok(mode)
    }

    /// An expression that says something of the whole statement, `what`: none that reads the
    /// graph. What a session may see is decided for the clauses, row by row; a number that sizes
    /// them, or its refusal, would tell of what it may not.
    fn of_the_statement(&mut self, what: &str) -> Result<Expr, ParseError> {
        let e = self.expr()?;
        if e.has_subquery() {
            return self.refuse(&format!("{what} as a value that reads nothing of the graph (no subquery and no pattern in it)"));
        }
        Ok(e)
    }

    fn ident_is(&self, word: &str) -> bool {
        matches!(self.peek(), TokenKind::Ident(s) if s.eq_ignore_ascii_case(word))
    }

    fn ident_ahead(&self, n: usize, word: &str) -> bool {
        matches!(self.peek_at(n), TokenKind::Ident(s) if s.eq_ignore_ascii_case(word))
    }

    fn match_body(&mut self, optional: bool) -> Result<Clause, ParseError> {
        if self.repeats_or_chooses() {
            return self.paths_body(optional);
        }
        // The clause's own tallest expression, apart from the statement's so
        // far: what the interpreter conjoins from the pattern's property maps
        // stands on top of THIS clause's expressions, not of another's.
        let beside = std::mem::take(&mut self.tall);
        let from = self.lifted.len();
        let pattern = self.pattern()?;
        // Conditions the pattern itself holds, asked with the WHERE's.
        let lifted = self.lifted.split_off(from);
        let conditions = lifted.len();
        self.hold_matched(&pattern)?;
        // Planner hints, where Neo4j reads them: after the pattern, before
        // WHERE. A hint names how to find the rows, never which rows, so the
        // answer is the same without it, and Engram's planner chooses its own
        // seeks (the book's `USING` hints). Refused as an unknown clause,
        // every statement that carried one — an application's index-hinted
        // reads — failed. An index hint is kept beside the statement
        // ([`crate::index_hints`]): one naming an index its graph does not
        // hold is refused by name, as Neo4j refuses it (ledger L-2124).
        let hinted_from = self.hints.len();
        while self.eat_kw("USING") {
            self.hint(&pattern)?;
            counted!("cypher.planner hints read and set aside");
        }
        let hinted_to = self.hints.len();
        let where_ = if self.eat_kw("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };
        let where_ = Expr::join(lifted.into_iter().chain(where_), Expr::And);
        // This MATCH's own hints, and not those of a subquery its WHERE
        // holds, which were read after them with their own MATCH's.
        if let Some(w) = where_.as_ref() {
            self.hints_labelled_by_where(hinted_from..hinted_to, &pattern, w);
        }
        let terms = crate::stack::conjoined_terms(&pattern.paths) + conditions;
        if matches!(self.peek(), TokenKind::Ident(w) if w.eq_ignore_ascii_case("SEARCH")) {
            let types: usize = pattern.paths.iter().flat_map(|p| &p.hops).map(|(rel, _)| rel.types.len()).sum();
            let search = self.search_body(optional, pattern, where_)?;
            // The post-filter the parser itself conjoins: the label test, the
            // map's equalities and both WHEREs. A relationship's types are an
            // OR under it, whose levels stand on top of the conjunction's.
            let terms = (terms.max(1) + 2).next_power_of_two().saturating_mul(types.next_power_of_two());
            self.conjoined(terms, beside)?;
            return Ok(search);
        }
        self.conjoined(terms, beside)?;
        Ok(Clause::Match {
            optional,
            pattern,
            where_,
        })
    }

    /// One planner hint after `USING`, in Neo4j 5's forms:
    /// `[RANGE|TEXT|POINT|BTREE] INDEX [SEEK] v:Label(p, …)` (a relationship's
    /// `r:TYPE(p)` alike), `SCAN v:Label`, and `JOIN ON v, …`. An index hint
    /// is recorded ([`Parser::hints`]), with whether `pattern`, its MATCH's,
    /// gives its variable its label or type; its MATCH's WHERE may give it
    /// after ([`Parser::hints_labelled_by_where`]).
    fn hint(&mut self, pattern: &crate::stmt::Pattern) -> Result<(), ParseError> {
        if self.ident_is("SCAN") {
            self.bump();
            self.variable_token("the variable a SCAN hint names")?;
            self.expect(&TokenKind::Colon, "`:` before the label a SCAN hint names")?;
            self.name_token("the label a SCAN hint names")?;
            return Ok(());
        }
        if self.ident_is("JOIN") {
            self.bump();
            if !self.eat_kw("ON") {
                return self.refuse("ON after USING JOIN");
            }
            self.variable_token("a variable a JOIN hint names")?;
            while self.eat(&TokenKind::Comma) {
                self.variable_token("a variable a JOIN hint names")?;
            }
            return Ok(());
        }
        let mut kind = crate::stmt::IndexHintKind::Any;
        for (word, k) in [
            ("RANGE", crate::stmt::IndexHintKind::Range),
            ("BTREE", crate::stmt::IndexHintKind::Range),
            ("TEXT", crate::stmt::IndexHintKind::Text),
            ("POINT", crate::stmt::IndexHintKind::Point),
        ] {
            if self.ident_is(word) && matches!(self.peek_at(1), TokenKind::Keyword("INDEX")) {
                self.bump();
                kind = k;
                break;
            }
        }
        if !self.eat_kw("INDEX") {
            return self.refuse("INDEX, SCAN or JOIN ON after USING");
        }
        if self.ident_is("SEEK") {
            self.bump();
        }
        let var = self.variable_token("the variable an index hint names")?;
        self.expect(&TokenKind::Colon, "`:` before the label or type an index hint names")?;
        let label = self.name_token("the label or type an index hint names")?;
        self.expect(&TokenKind::LParen, "`(` before the properties an index hint names")?;
        let mut props = vec![self.name_token("a property an index hint names")?];
        while self.eat(&TokenKind::Comma) {
            props.push(self.name_token("a property an index hint names")?);
        }
        self.expect(&TokenKind::RParen, "`)` after the properties an index hint names")?;
        let on_node = pattern.paths.iter().any(|path| {
            std::iter::once(&path.start)
                .chain(path.hops.iter().map(|(_, n)| n))
                .any(|n| n.var.as_deref() == Some(var.as_str()) && n.labels.contains(&label))
        });
        // A relationship's hint is judged against relationship indexes and
        // the scope's types alone, a node's against node indexes and its
        // labels (ledger L-2124): judged in both, a scope hiding a label but
        // not a type of that name answered a hint on the hidden label.
        let on_relationships = !on_node
            && pattern.paths.iter().any(|path| {
                path.hops
                    .iter()
                    .any(|(r, _)| r.var.as_deref() == Some(var.as_str()) && r.types.contains(&label))
            });
        self.hints.push(crate::stmt::IndexHint {
            kind,
            var,
            label,
            props,
            on_pattern: on_node || on_relationships,
            on_relationships,
            namespace: self.use_namespace,
        });
        Ok(())
    }

    /// Give each hint of `hints`, its MATCH's, whose pattern does not give
    /// its variable its label or type, the label its MATCH's WHERE gives it,
    /// as Neo4j reads a hint (ledger L-2144): a label predicate on the
    /// variable (`v:Label`) conjoined at the WHERE's top. The variable must be
    /// one the pattern binds, a node's or a relationship's, and the hint is
    /// judged in that population. A predicate under `OR`, `NOT` or any other
    /// expression says only that the variable may carry the label, so it
    /// gives none, and such a hint is refused by name as before.
    fn hints_labelled_by_where(&mut self, hints: std::ops::Range<usize>, pattern: &crate::stmt::Pattern, where_: &Expr) {
        if !self.hints[hints.clone()].iter().any(|h| !h.on_pattern) {
            return;
        }
        // The labels the WHERE's top conjunction gives each variable. A walk
        // of `AND`s alone, on a stack of its own: a WHERE's height is bounded
        // by the statement's stack budget, and this holds none of it.
        let mut given: Vec<(&str, &[String])> = Vec::new();
        let mut open = vec![where_];
        while let Some(e) = open.pop() {
            match e {
                Expr::And(a, b) => {
                    open.push(a);
                    open.push(b);
                }
                Expr::HasLabels { of, labels } => {
                    if let Expr::Var(v) = &**of {
                        given.push((v.as_str(), labels.as_slice()));
                    }
                }
                _ => {}
            }
        }
        for h in &mut self.hints[hints] {
            if h.on_pattern || !given.iter().any(|(v, labels)| *v == h.var && labels.contains(&h.label)) {
                continue;
            }
            let on_node = pattern.paths.iter().any(|path| {
                std::iter::once(&path.start)
                    .chain(path.hops.iter().map(|(_, n)| n))
                    .any(|n| n.var.as_deref() == Some(h.var.as_str()))
            });
            let on_relationships = !on_node
                && pattern
                    .paths
                    .iter()
                    .any(|path| path.hops.iter().any(|(r, _)| r.var.as_deref() == Some(h.var.as_str())));
            if on_node || on_relationships {
                h.on_pattern = true;
                h.on_relationships = on_relationships;
                counted!("cypher.planner hints given their label by their MATCH's WHERE");
            }
        }
    }

    /// Cypher 25's SEARCH clause, as Neo4j defines it — see
    /// [`crate::stmt::Search`] for what the clause means.
    ///
    /// The parser holds the in-index WHERE to Neo4j's grammar: predicates on
    /// the binding variable's properties with `=`, `<`, `>`, `<=`, `>=` or
    /// `IN`, joined by AND, whose other side does not mention the binding
    /// variable (a reversed comparison is flipped). SKIP is a fulltext
    /// search's only; a query-time analyzer is refused, as is a WHERE inside
    /// a fulltext search or one over relationships.
    fn search_body(
        &mut self,
        optional: bool,
        pattern: Pattern,
        pre_where: Option<Expr>,
    ) -> Result<Clause, ParseError> {
        self.bump(); // SEARCH
        // One node or one relationship: the pattern names what the index
        // answers.
        let searched = match search_rel::Searched::of(&pattern) {
            Ok(searched) => searched,
            Err(expected) => return self.refuse(expected),
        };
        let var = self.variable_token("the SEARCH binding variable")?;
        if searched.var.as_deref() != Some(var.as_str()) {
            return self.refuse(&format!(
                "`{var}` to be the variable of the MATCH it searches (invalid search variable \
                 reference)"
            ));
        }
        if !self.eat_kw("IN") {
            return self.refuse("IN after the SEARCH binding variable");
        }
        self.expect(&TokenKind::LParen, "`(` opening the search")?;
        let kind = if self.eat_kw("VECTOR") {
            SearchKind::Vector
        } else if self.eat_kw("FULLTEXT") {
            SearchKind::Fulltext
        } else {
            return self.refuse("VECTOR INDEX or FULLTEXT INDEX");
        };
        if !self.eat_kw("INDEX") {
            return self.refuse("INDEX");
        }
        let index = self.name_token("an index name")?;
        if !self.eat_kw("FOR") {
            return self.refuse("FOR");
        }
        let query = self.expr()?;
        if mentions_var(&query, &var) {
            return self.refuse(&format!(
                "a FOR expression that does not use `{var}`, the variable it binds"
            ));
        }
        if matches!(self.peek(), TokenKind::Keyword("WITH")) {
            return self.refuse("no query-time analyzer (every fulltext index here has one)");
        }
        let mut filters = Vec::new();
        if self.eat_kw("WHERE") {
            if kind == SearchKind::Fulltext {
                return self.refuse("no WHERE inside a FULLTEXT search");
            }
            if searched.on_relationships {
                return self.refuse(
                    "no WHERE inside a SEARCH over relationships (a relationship vector index has no additional \
                     properties)",
                );
            }
            let filter = self.expr()?;
            self.search_filters(filter, &var, &mut filters)?;
        }
        let skip_word = self.eat_skip();
        let skip = if skip_word {
            if kind == SearchKind::Vector {
                return self.refuse("LIMIT (SKIP and OFFSET are for FULLTEXT searches)");
            }
            Some(self.expr()?)
        } else {
            None
        };
        if !self.eat_kw("LIMIT") {
            return self.refuse("LIMIT (a search names how many results it wants)");
        }
        let limit = self.expr()?;
        self.expect(&TokenKind::RParen, "`)` closing the search")?;
        let score = if matches!(self.peek(), TokenKind::Ident(w) if w.eq_ignore_ascii_case("SCORE")) {
            self.bump();
            if !self.eat_kw("AS") {
                return self.refuse("AS after SCORE");
            }
            Some(self.variable_token("a score variable")?)
        } else {
            None
        };
        let post_where = if self.eat_kw("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };

        // The post-filter: the pattern's labels and properties, then both
        // WHERE clauses, in source order.
        let mut post: Vec<Expr> = Vec::new();
        post.extend(searched.named(&var));
        match &searched.props {
            None => {}
            Some(Expr::Map(items)) => {
                for (k, v) in items {
                    post.push(Expr::Bin(
                        BinOp::Eq,
                        Box::new(Expr::Prop(Box::new(Expr::Var(var.clone())), k.clone())),
                        Box::new(v.clone()),
                    ));
                }
            }
            Some(_) => {
                return self.refuse(
                    "a property map literal on a SEARCH pattern (or the test written in WHERE)",
                );
            }
        }
        post.extend(pre_where);
        post.extend(post_where);
        // One conjunct per label test, per property of the map and per WHERE:
        // as many as the map has keys, which the stack budget does not count
        // (a map literal is one level however wide), so they are joined as a
        // chain of that length is — shallow.
        let post = Expr::join(post, Expr::And);
        counted!("cypher.search clauses parsed");
        Ok(Clause::Search(Box::new(Search {
            optional,
            on_relationships: searched.on_relationships,
            var,
            kind,
            index,
            query,
            filters,
            skip,
            limit,
            score,
            post,
        })))
    }

    /// The WHERE inside a vector SEARCH, one [`SearchFilter`] per conjunct.
    fn search_filters(
        &self,
        e: Expr,
        var: &str,
        out: &mut Vec<SearchFilter>,
    ) -> Result<(), ParseError> {
        let prop_of = |e: &Expr| match e {
            Expr::Prop(of, key) => match of.as_ref() {
                Expr::Var(v) => Some((v.clone(), key.clone())),
                _ => None,
            },
            _ => None,
        };
        let (prop, op, operand) = match e {
            Expr::And(a, b) => {
                self.search_filters(*a, var, out)?;
                return self.search_filters(*b, var, out);
            }
            Expr::Bin(op @ (BinOp::Eq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge), l, r) => {
                let (l_prop, r_prop) = (prop_of(&l), prop_of(&r));
                let on_var =
                    |p: &Option<(String, String)>| p.as_ref().is_some_and(|(v, _)| v == var);
                // `date('2010') > m.released` is `m.released < date('2010')`.
                let (key, flipped, operand) = if on_var(&l_prop) {
                    (l_prop.expect("checked").1, false, *r)
                } else if on_var(&r_prop) {
                    (r_prop.expect("checked").1, true, *l)
                } else {
                    return self.search_filter_refused(l_prop.or(r_prop), var);
                };
                let op = match (op, flipped) {
                    (BinOp::Eq, _) => FilterOp::Eq,
                    (BinOp::Lt, false) | (BinOp::Gt, true) => FilterOp::Lt,
                    (BinOp::Le, false) | (BinOp::Ge, true) => FilterOp::Le,
                    (BinOp::Gt, false) | (BinOp::Lt, true) => FilterOp::Gt,
                    _ => FilterOp::Ge,
                };
                (key, op, operand)
            }
            Expr::In(l, r) => match prop_of(&l) {
                Some((v, key)) if v == var => (key, FilterOp::In, *r),
                other => return self.search_filter_refused(other, var),
            },
            _ => {
                return self.refuse(
                    "a SEARCH filter of `=`, `<`, `>`, `<=`, `>=` or `IN` on the binding \
                     variable's properties, joined by AND",
                );
            }
        };
        if mentions_var(&operand, var) {
            return self.refuse(&format!(
                "a SEARCH filter operand that does not use `{var}`, the variable being searched"
            ));
        }
        out.push(SearchFilter { prop, op, operand });
        Ok(())
    }

    fn search_filter_refused<T>(
        &self,
        found: Option<(String, String)>,
        var: &str,
    ) -> Result<T, ParseError> {
        match found {
            Some((other, _)) => self.refuse(&format!(
                "a filter on `{var}` (wrong variable for vector search with filters. The variable \
                 `{other}` in a vector search filter property predicate must be the same as the \
                 search clause binding variable `{var}`.)"
            )),
            None => self.refuse(&format!(
                "a property of `{var}` on one side of each SEARCH filter"
            )),
        }
    }

    fn delete_body(&mut self, detach: bool) -> Result<Clause, ParseError> {
        let mut exprs = vec![self.expr()?];
        while self.eat(&TokenKind::Comma) {
            exprs.push(self.expr()?);
        }
        Ok(Clause::Delete { detach, exprs })
    }

    // ── Projections ─────────────────────────────────────────────────────

    fn projection(&mut self) -> Result<Projection, ParseError> {
        let distinct = self.eat_kw("DISTINCT");
        let mut star = false;
        let mut items = Vec::new();
        if self.eat(&TokenKind::Star) {
            star = true;
            if self.eat(&TokenKind::Comma) {
                self.proj_items(&mut items)?;
            }
        } else {
            self.proj_items(&mut items)?;
        }
        let (order, skip, limit) = self.order_skip_limit()?;
        Ok(Projection {
            distinct,
            star,
            items,
            order,
            skip,
            limit,
        })
    }

    /// The `[ORDER BY …] [SKIP …] [LIMIT …]` tail of a projection. Shared by
    /// `projection()` and by the WITH form that puts them after WHERE.
    fn order_skip_limit(&mut self) -> Result<ProjectionTail, ParseError> {
        let mut order = Vec::new();
        if self.eat_kw("ORDER") {
            if !self.eat_kw("BY") {
                return self.refuse("BY after ORDER");
            }
            loop {
                let expr = self.value_expr()?;
                let desc = if self.eat_kw("DESC") || self.eat_kw("DESCENDING") {
                    true
                } else {
                    let _ = self.eat_kw("ASC") || self.eat_kw("ASCENDING");
                    false
                };
                order.push(OrderItem { expr, desc });
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        let skip = if self.eat_skip() {
            Some(self.expr()?)
        } else {
            None
        };
        let limit = if self.eat_kw("LIMIT") {
            Some(self.expr()?)
        } else {
            None
        };
        Ok((order, skip, limit))
    }

    fn proj_items(&mut self, items: &mut Vec<ProjItem>) -> Result<(), ParseError> {
        loop {
            // Capture the expression's verbatim source, from its first token's
            // start to its last token's end, so an unaliased column keeps its
            // exact text. Cut at the NEXT token's start, it took in a comment
            // written after the expression (`WITH p // why`), and the column
            // was named `p // why`: every later reference to `p` was then out
            // of scope.
            let start = self.pos();
            let expr = self.value_expr()?;
            let end = self.prev_end().max(start);
            let text = Some(self.src[start..end].to_string());
            let alias = if self.eat_kw("AS") {
                Some(self.variable_token("an alias")?)
            } else {
                None
            };
            items.push(ProjItem { expr, alias, text });
            if !self.eat(&TokenKind::Comma) {
                return Ok(());
            }
        }
    }

    // ── SET / REMOVE items ──────────────────────────────────────────────

    /// The items of a SET, after those `items` holds already (a MERGE may have
    /// its ON CREATE twice). `of`: which list of its clause they are.
    fn set_items_into(&mut self, items: &mut Vec<SetItem>, of: SetOf) -> Result<(), ParseError> {
        loop {
            let item = self.set_item(of, items.len())?;
            items.push(item);
            if !self.eat(&TokenKind::Comma) {
                return Ok(());
            }
        }
    }

    fn set_item(&mut self, of: SetOf, item: usize) -> Result<SetItem, ParseError> {
        // A parenthesized base selects the entity by expression: `SET (n).name = …`
        // (openCypher's "simple expression" target). At least one `.prop` follows.
        if matches!(self.peek(), TokenKind::LParen) {
            self.bump();
            // The base's own estimate, apart from the clause's so far: the
            // property chain below is built on top of THIS expression.
            let beside = std::mem::take(&mut self.tall);
            let inner = self.expr()?;
            let inner_tall = std::mem::replace(&mut self.tall, beside);
            self.expect(&TokenKind::RParen, "`)` after the SET target expression")?;
            let mut keys = Vec::new();
            while self.eat(&TokenKind::Dot) {
                keys.push(self.name_token("a property name")?);
            }
            if keys.is_empty() {
                return self.refuse("`.prop` after `(…)` in SET");
            }
            self.property_chain(inner_tall, keys.len())?;
            self.expect(&TokenKind::Eq, "`=` after the property")?;
            let value = self.value_expr()?;
            let key = keys.pop().expect("nonempty");
            let base = keys
                .into_iter()
                .fold(inner, |b, k| Expr::Prop(Box::new(b), k));
            return Ok(SetItem::Prop { base, key, value });
        }
        let var = self.variable_token("a variable")?;
        if matches!(self.peek(), TokenKind::Colon) {
            let labels = self.label_list(NameAt::SetLabel(of, item))?;
            return Ok(SetItem::Labels { var, labels });
        }
        if matches!(self.peek(), TokenKind::LBracket) {
            self.property_named(NameAt::SetKey(of, item))?;
            self.expect(&TokenKind::Eq, "`=` after the property")?;
            let value = self.value_expr()?;
            return Ok(SetItem::Prop { base: Expr::Var(var), key: String::new(), value });
        }
        // A property chain?
        let mut keys = Vec::new();
        while self.eat(&TokenKind::Dot) {
            keys.push(self.name_token("a property name")?);
        }
        if keys.is_empty() {
            if self.eat(&TokenKind::PlusEq) {
                return Ok(SetItem::Merge {
                    var,
                    value: self.value_expr()?,
                });
            }
            self.expect(&TokenKind::Eq, "`=`, `+=` or `:` after the SET variable")?;
            return Ok(SetItem::Replace {
                var,
                value: self.value_expr()?,
            });
        }
        self.property_chain(STACK_PER_EXPR_LEVEL, keys.len())?;
        self.expect(&TokenKind::Eq, "`=` after the property")?;
        let value = self.value_expr()?;
        let key = keys.pop().expect("nonempty");
        let base = keys
            .into_iter()
            .fold(Expr::Var(var), |b, k| Expr::Prop(Box::new(b), k));
        Ok(SetItem::Prop { base, key, value })
    }

    fn remove_item(&mut self, item: usize) -> Result<RemoveItem, ParseError> {
        let var = self.variable_token("a variable")?;
        if matches!(self.peek(), TokenKind::Colon) {
            let labels = self.label_list(NameAt::RemoveLabel(item))?;
            return Ok(RemoveItem::Labels { var, labels });
        }
        if matches!(self.peek(), TokenKind::LBracket) {
            self.property_named(NameAt::RemoveKey(item))?;
            return Ok(RemoveItem::Prop { base: Expr::Var(var), key: String::new() });
        }
        let mut keys = Vec::new();
        while self.eat(&TokenKind::Dot) {
            keys.push(self.name_token("a property name")?);
        }
        if keys.is_empty() {
            return self.refuse("`.prop` or `:Label` after the REMOVE variable");
        }
        self.property_chain(STACK_PER_EXPR_LEVEL, keys.len())?;
        let key = keys.pop().expect("nonempty");
        let base = keys
            .into_iter()
            .fold(Expr::Var(var), |b, k| Expr::Prop(Box::new(b), k));
        Ok(RemoveItem::Prop { base, key })
    }

    /// Charge the property chain a SET or REMOVE target is: `keys` property
    /// names over a base estimated at `base` — `n.a.b.c` is `Prop(Prop(n, a),
    /// b)` with `c` named beside it, a level of tree per name.
    ///
    /// These chains are built here, by a fold over the names, and not by the
    /// expression ladder — so the ladder's accounting never saw them, and
    /// `SET n.a.a.a.… = 1` built a tree as deep as it was long. Charged BEFORE
    /// the tree is built: a chain past the budget is refused as a list of
    /// names, which drops without recursing.
    fn property_chain(&mut self, base: u32, keys: usize) -> Result<(), ParseError> {
        let levels = u32::try_from(keys).unwrap_or(u32::MAX);
        let chain = base.saturating_add(levels.saturating_mul(STACK_PER_EXPR_LEVEL));
        self.tall = self.tall.max(chain);
        self.within_stack()
    }

    /// Charge a pattern that is MATCHED — a `MATCH` clause's, or the bare
    /// pattern of an `EXISTS { (a)-->(b) }`.
    ///
    /// Each comma-separated path costs what a `MATCH` clause costs — the paths
    /// of one clause are expanded one inside another exactly as successive
    /// clauses are — and each hop costs an expansion frame, with everything
    /// after the pattern run inside the last (see [`crate::stack`] for the
    /// measurements). A pattern that is CREATED is not charged: `CREATE` and
    /// `MERGE` walk their paths in a loop, and 2,900 hops in one were measured
    /// to run on the declared stack.
    ///
    /// Relationships in DIFFERENT paths of one clause must differ, and the
    /// interpreter states that as a predicate per pair, conjoined — a tree it
    /// builds itself and then clones. So the pairs are charged too
    /// ([`STACK_PER_REL_PAIR`]).
    ///
    /// What the interpreter conjoins from the pattern's PROPERTY MAPS — an
    /// equality per key — is charged by the caller, once the clause's WHERE
    /// has been read ([`Parser::conjoined`]).
    pub(crate) fn hold_matched(&mut self, pattern: &Pattern) -> Result<(), ParseError> {
        let (mut hops, mut squares) = (0u64, 0u64);
        for path in &pattern.paths {
            let h = path.hops.len() as u64;
            hops += h;
            squares += h * h;
        }
        // Pairs of hops in different paths: (Σh)² = Σh² + 2·pairs.
        let pairs = (hops * hops - squares) / 2;
        let bytes = (pattern.paths.len() as u64)
            .saturating_mul(u64::from(STACK_PER_MATCH))
            .saturating_add(hops.saturating_mul(u64::from(STACK_PER_HOP)))
            .saturating_add(pairs.saturating_mul(u64::from(STACK_PER_REL_PAIR)));
        self.hold(u32::try_from(bytes).unwrap_or(u32::MAX))
    }

    /// The labels a SET gives or a REMOVE takes away. `at`: where one chosen
    /// by an expression goes.
    fn label_list(&mut self, at: NameAt) -> Result<Vec<String>, ParseError> {
        let mut labels = Vec::new();
        while self.eat(&TokenKind::Colon) {
            if self.name_is_chosen() {
                self.chosen_name(Some(at), false)?;
            } else {
                labels.push(self.name_token("a label")?);
            }
        }
        Ok(labels)
    }

    // ── Patterns ────────────────────────────────────────────────────────

    pub(crate) fn pattern(&mut self) -> Result<Pattern, ParseError> {
        self.pattern_of(PatternUse::Match)
    }

    fn pattern_of(&mut self, used: PatternUse) -> Result<Pattern, ParseError> {
        let mut paths = Vec::new();
        loop {
            self.name_at = Some(NameAt::Label { path: paths.len(), node: 0 });
            paths.push(self.path_pattern_of(used)?);
            if !self.eat(&TokenKind::Comma) {
                return Ok(Pattern { paths });
            }
        }
    }

    pub(crate) fn path_pattern(&mut self) -> Result<PathPattern, ParseError> {
        self.path_pattern_of(PatternUse::Expression)
    }

    /// A path pattern of a clause that uses it as `used` says.
    fn path_pattern_of(&mut self, used: PatternUse) -> Result<PathPattern, ParseError> {
        // The path's number in its clause, where its names may be chosen.
        let numbered = match self.name_at.take() {
            Some(NameAt::Label { path, .. }) => Some(path),
            _ => None,
        };
        // `p = …`
        let var = if self.a_variable_is_at(0)
            && matches!(self.peek_at(1), TokenKind::Eq)
        {
            let v = self.variable_token("a path variable")?;
            self.bump(); // =
            Some(v)
        } else {
            None
        };
        let shortest = match self.peek() {
            TokenKind::Keyword("SHORTESTPATH") => {
                self.bump();
                self.expect(&TokenKind::LParen, "`(` after shortestPath")?;
                Some(Shortest::One)
            }
            TokenKind::Keyword("ALLSHORTESTPATHS") => {
                self.bump();
                self.expect(&TokenKind::LParen, "`(` after allShortestPaths")?;
                Some(Shortest::All)
            }
            _ => None,
        };
        self.name_at = numbered.map(|path| NameAt::Label { path, node: 0 });
        let start = self.node_pattern(used)?;
        let mut hops: Vec<(RelPattern, NodePattern)> = Vec::new();
        while matches!(self.peek(), TokenKind::Minus | TokenKind::ArrowLeft) {
            let (before, place) = (self.lifted.len(), self.at);
            // The hop's own estimate, apart from the path's so far: a
            // quantifier builds a condition on top of the hop's.
            let beside = std::mem::take(&mut self.tall);
            self.name_at = numbered.map(|path| NameAt::Type { path, hop: hops.len() });
            let mut rel = self.rel_pattern(used)?;
            if let Some(length) = self.quantifier(used)? {
                if !used.finds() {
                    return self.refuse("no quantifier on a relationship of CREATE or MERGE");
                }
                if shortest.is_some() {
                    return self.refuse(
                        "no quantifier inside shortestPath (write `-[:R*1..3]->` for `-[:R]->{1,3}`)",
                    );
                }
                if rel.length.is_some() {
                    return self.refuse("a quantifier after the relationship or a `*` inside it, not both");
                }
                rel.length = Some(length);
                self.of_each(&mut rel, before, place)?;
            }
            self.tall = self.tall.max(beside);
            // A condition on the walk decides which path is shortest; lifted
            // to the WHERE it would only judge the one that was.
            if shortest.is_some() && self.lifted.len() > before {
                return self.refuse(
                    "a relationship of plain types in shortestPath (a condition inside it is not supported: write \
                     it in WHERE, over the path's relationships)",
                );
            }
            self.name_at = numbered.map(|path| NameAt::Label { path, node: hops.len() + 1 });
            let node = self.node_pattern(used)?;
            hops.push((rel, node));
        }
        if let Some(kind) = shortest {
            self.expect(
                &TokenKind::RParen,
                match kind {
                    Shortest::One => "`)` closing shortestPath",
                    Shortest::All => "`)` closing allShortestPaths",
                },
            )?;
        }
        Ok(PathPattern {
            var,
            shortest,
            start,
            hops,
        })
    }

    fn node_pattern(&mut self, used: PatternUse) -> Result<NodePattern, ParseError> {
        let name_at = self.name_at.take();
        self.expect(&TokenKind::LParen, "`(` opening a node pattern")?;
        if !used.finds() && matches!(self.peek(), TokenKind::LParen) {
            return self.refuse("a node in a CREATE or MERGE, which make no part of a path repeated in brackets");
        }
        let place = self.at;
        // Of the words of the language, those that nothing else in brackets
        // can begin with (`parser::words`): not `(TRUE)`.
        let mut var = if self.a_variable_is_at(0) { Some(self.variable_token("a variable")?) } else { None };
        let mut labels = Vec::new();
        self.chosen_labels(name_at, used, &mut labels)?;
        if matches!(self.peek(), TokenKind::Colon) && labels.is_empty() && !self.a_name_was_chosen_at(name_at) {
            // Labels all required are the pattern's own, which the planner
            // reads. Whatever else is asked of them is a condition on the node.
            for part in self.label_expression(true, false)?.required() {
                match part {
                    Labels::Name(name) => labels.push(name),
                    _ if !used.finds() => {
                        return self.refuse("labels to give, joined by `&` or `:`, in a CREATE or MERGE");
                    }
                    other => {
                        let named = Self::named(&mut var, place);
                        let beside = std::mem::take(&mut self.tall);
                        let test = self.label_test(&named, &other, false)?;
                        let levels = other.levels().saturating_add(2);
                        self.tall = beside.max(self.tall).max(levels.saturating_mul(STACK_PER_EXPR_LEVEL));
                        self.within_stack()?;
                        self.lifted.push(test);
                    }
                }
            }
        }
        // Written labels first, and then one chosen: `(n:Item:$(kind))`.
        self.chosen_labels(name_at, used, &mut labels)?;
        let props = self.pattern_props(used == PatternUse::Merge)?;
        self.pattern_where(used, None)?;
        self.no_word_for_a_name(place, "`)` closing a node pattern")?;
        self.expect(&TokenKind::RParen, "`)` closing a node pattern")?;
        Ok(NodePattern { var, labels, props })
    }

    /// A word of the language at `place`, where a node or a relationship has its
    /// name, `(order:Item)`: refused as it was, with what to write for it.
    fn no_word_for_a_name(&self, place: usize, closing: &str) -> Result<(), ParseError> {
        let TokenKind::Keyword(word) = self.peek() else {
            return Ok(());
        };
        if self.at != place {
            return Ok(());
        }
        let written = &self.src[self.pos()..self.pos() + word.len()];
        self.refuse(&format!(
            "{closing} ({word} is a word of the language: to name a variable so, write it in backticks, `{written}`)"
        ))
    }

    /// A node's or relationship's properties, read where a `{` or a
    /// parameter comes next. In a `MERGE` (`merge`) only a map literal: a
    /// parameter there, or any other expression the grammar reads, is
    /// refused as Neo4j refuses it at compile time, whatever it holds
    /// ([`ParseError::MergeParameterMap`], ledger L-2528).
    fn pattern_props(&mut self, merge: bool) -> Result<Option<Expr>, ParseError> {
        if !matches!(self.peek(), TokenKind::LBrace | TokenKind::Param(_)) {
            return Ok(None);
        }
        let at = self.pos();
        let props = self.expr()?;
        if merge && !matches!(props, Expr::Map(_)) {
            return Err(ParseError::MergeParameterMap { at });
        }
        Ok(Some(props))
    }

    fn rel_pattern(&mut self, used: PatternUse) -> Result<RelPattern, ParseError> {
        let name_at = self.name_at.take();
        let left_arrow = if self.eat(&TokenKind::ArrowLeft) {
            true
        } else {
            self.expect(&TokenKind::Minus, "`-` or `<-` starting a relationship")?;
            false
        };
        let (mut var, mut types, mut length, mut props) = (None, Vec::new(), None, None);
        if self.eat(&TokenKind::LBracket) {
            let place = self.at;
            let mut asked = None;
            if self.a_variable_is_at(0) {
                var = Some(self.variable_token("a relationship variable")?);
            }
            if matches!(self.peek(), TokenKind::Colon) && self.name_is_chosen_at(1) {
                self.bump();
                self.chosen_name(name_at, used.finds())?;
            } else if matches!(self.peek(), TokenKind::Colon) {
                match self.label_expression(true, true)?.any_of() {
                    // Types any of which will do are the pattern's own.
                    Ok(names) => types = names,
                    Err(_) if !used.finds() => {
                        return self.refuse("one relationship type, in a CREATE or MERGE");
                    }
                    // Every relationship has a type.
                    Err(Labels::Any) => {}
                    Err(other) => asked = Some(other),
                }
            }
            if self.eat(&TokenKind::Star) {
                let min = match self.peek() {
                    TokenKind::Int(v) => {
                        let v = *v;
                        self.bump();
                        Some(self.non_negative(v)?)
                    }
                    _ => None,
                };
                if self.eat(&TokenKind::DotDot) {
                    let max = match self.peek() {
                        TokenKind::Int(v) => {
                            let v = *v;
                            self.bump();
                            Some(self.non_negative(v)?)
                        }
                        _ => None,
                    };
                    length = Some(VarLength { min, max });
                } else {
                    // `*2` is EXACTLY two; bare `*` is unbounded.
                    length = Some(VarLength { min, max: min });
                }
            }
            props = self.pattern_props(used == PatternUse::Merge)?;
            if let Some(asked) = asked {
                if length.is_some() {
                    return self.refuse(
                        "types joined by `|` beside a `*` (with `!`, `&` or `%`, write the length after the \
                         relationship: `-[:!R]->{1,3}`)",
                    );
                }
                let named = Self::named(&mut var, place);
                let beside = std::mem::take(&mut self.tall);
                let test = self.label_test(&named, &asked, true)?;
                let levels = asked.levels().saturating_add(2);
                self.tall = beside.max(self.tall).max(levels.saturating_mul(STACK_PER_EXPR_LEVEL));
                self.within_stack()?;
                self.lifted.push(test);
            }
            self.pattern_where(used, length.as_ref())?;
            self.no_word_for_a_name(place, "`]` closing a relationship")?;
            self.expect(&TokenKind::RBracket, "`]` closing a relationship")?;
        }
        let dir = if self.eat(&TokenKind::ArrowRight) {
            if left_arrow {
                // Arrowheads on BOTH ends (`<-[…]->`, `<-->`) are openCypher
                // UNDIRECTED — a redundant-but-legal spelling that matches an
                // edge in either direction, NOT a syntax error.
                RelDir::Undirected
            } else {
                RelDir::Out
            }
        } else {
            self.expect(&TokenKind::Minus, "`-` or `->` closing a relationship")?;
            if left_arrow {
                RelDir::In
            } else {
                RelDir::Undirected
            }
        };
        Ok(RelPattern {
            var,
            types,
            dir,
            props,
            length,
            // never written in source; the interpreter lifts it from WHERE
            each: None,
        })
    }

    /// The quantifier after a relationship, if there is one: `{n}`, `{m,n}`,
    /// `{m,}`, `{,n}`, `{,}`, `+` or `*`. Both bounds are given as the
    /// quantifier means them, since the older `*` inside the brackets has
    /// another lower bound: `*` here is `{0,}`, and a bare `*` there `*1..`.
    ///
    /// In an expression `(a)--+(b)` is arithmetic, `a - (-(+b))`, and stays
    /// that: a `+` is read there only after an arrow's head. `--{1,}` says it.
    fn quantifier(&mut self, used: PatternUse) -> Result<Option<VarLength>, ParseError> {
        let (min, max) = match self.peek() {
            TokenKind::Plus
                if used == PatternUse::Expression
                    && matches!(self.tokens[self.at - 1].kind, TokenKind::Minus) =>
            {
                return Ok(None);
            }
            TokenKind::Plus => {
                self.bump();
                (1, None)
            }
            TokenKind::Star => {
                self.bump();
                (0, None)
            }
            TokenKind::LBrace => {
                self.bump();
                let min = self.quantifier_bound()?;
                let bounds = if self.eat(&TokenKind::Comma) {
                    (min.unwrap_or(0), self.quantifier_bound()?)
                } else {
                    let Some(exactly) = min else {
                        return self.refuse("a quantifier: `{n}`, `{m,n}`, `{m,}`, `{,n}` or `{,}`");
                    };
                    (exactly, min)
                };
                if bounds.1.is_some_and(|max| max < bounds.0) {
                    return self.refuse("a quantifier whose upper bound is no less than its lower");
                }
                self.expect(&TokenKind::RBrace, "`}` closing a quantifier")?;
                bounds
            }
            _ => return Ok(None),
        };
        Ok(Some(VarLength { min: Some(min), max }))
    }

    /// A bound of a quantifier, where one is written.
    fn quantifier_bound(&mut self) -> Result<Option<u64>, ParseError> {
        let TokenKind::Int(v) = self.peek() else {
            return Ok(None);
        };
        let v = *v;
        self.bump();
        Ok(Some(self.non_negative(v)?))
    }

    /// The conditions a quantified relationship was written with, those lifted
    /// since `before`, are asked of EACH relationship: one
    /// `all(r IN r WHERE …)`. The inner `r` hides the list of that name, so
    /// they stay as they were written. The walk prunes by it, as by any such
    /// condition in a WHERE.
    fn of_each(&mut self, rel: &mut RelPattern, before: usize, place: usize) -> Result<(), ParseError> {
        let asked = self.lifted.split_off(before);
        let Some(filter) = Expr::join(asked, Expr::And) else {
            return Ok(());
        };
        let source = Self::named(&mut rel.var, place);
        let Some(var) = rel.var.clone() else {
            return self.refuse("a relationship that has a name");
        };
        // The AND over a type's test and a WHERE, and the `all` itself.
        self.tall = self.tall.saturating_add(2 * STACK_PER_EXPR_LEVEL);
        self.within_stack()?;
        self.lifted.push(Expr::ListPredicate {
            kind: crate::ast::ListPredicateKind::All,
            var,
            source: Box::new(source),
            filter: Box::new(filter),
        });
        Ok(())
    }

    /// The variable of a node or relationship whose pattern began at token
    /// `place`, given a hidden one if it has none: a name beginning with NUL is
    /// left out of `*`, and a statement that writes a variable so is refused
    /// ([`Parser::expect_eof`]), so this one is no other's.
    fn named(var: &mut Option<String>, place: usize) -> Expr {
        let name = var.get_or_insert_with(|| format!("\u{0}at{place}"));
        Expr::Var(name.clone())
    }

    /// A pattern's own `WHERE`, before the bracket that closes it: lifted to
    /// the clause's, which asks it of the same bindings. Not in a pattern that
    /// is created, and not in a variable-length relationship, where it would be
    /// asked of the list.
    fn pattern_where(&mut self, used: PatternUse, length: Option<&VarLength>) -> Result<(), ParseError> {
        if !matches!(self.peek(), TokenKind::Keyword("WHERE")) {
            return Ok(());
        }
        if !used.finds() {
            return self.refuse("no WHERE inside a pattern of CREATE or MERGE");
        }
        if length.is_some() {
            return self.refuse("no WHERE beside a `*` (write the length after the relationship: `-[r:R WHERE …]->{1,3}`)");
        }
        self.bump();
        let beside = std::mem::take(&mut self.tall);
        let condition = self.expr()?;
        self.tall = self.tall.max(beside);
        self.lifted.push(condition);
        Ok(())
    }

    /// A label expression from its `:`. `bar`: whether `|` is one of its
    /// operators here. `types`: of a relationship, whose `|` may be followed
    /// by a second colon, an older form.
    ///
    /// Neo4j's operators, `!` before `&` before `|`, `%` for any label at all,
    /// and parentheses. The older `:A:B` means `A&B` and mixes with none of
    /// them.
    pub(crate) fn label_expression(&mut self, bar: bool, types: bool) -> Result<Labels, ParseError> {
        self.expect(&TokenKind::Colon, "`:` before a label")?;
        let first = self.label_or(bar, types)?;
        let another = |p: &Self| {
            !types
                && matches!(p.peek(), TokenKind::Colon)
                && matches!(p.peek_at(1), TokenKind::Ident(_) | TokenKind::Keyword(_))
        };
        if !another(self) {
            return Ok(first);
        }
        if !matches!(first, Labels::Name(_)) {
            return self.refuse("`&` between labels (a `:` between them mixes with no other operator)");
        }
        let mut all = vec![first];
        while another(self) {
            self.bump();
            all.push(Labels::Name(self.name_token("a label")?));
        }
        if matches!(self.peek(), TokenKind::Amp) || (bar && matches!(self.peek(), TokenKind::Pipe)) {
            return self.refuse("`:` between labels, or `&` and `|` between them all (the two forms do not mix)");
        }
        Ok(Labels::All(all))
    }

    fn label_or(&mut self, bar: bool, types: bool) -> Result<Labels, ParseError> {
        let first = self.label_and()?;
        if !bar || !matches!(self.peek(), TokenKind::Pipe) {
            return Ok(first);
        }
        let mut any = vec![first];
        while self.eat(&TokenKind::Pipe) {
            if types {
                let _ = self.eat(&TokenKind::Colon); // `|:T` and `|T` both occur
            }
            any.push(self.label_and()?);
        }
        Ok(Labels::AnyOf(any))
    }

    fn label_and(&mut self) -> Result<Labels, ParseError> {
        let first = self.label_atom()?;
        if !matches!(self.peek(), TokenKind::Amp) {
            return Ok(first);
        }
        let mut all = vec![first];
        while self.eat(&TokenKind::Amp) {
            all.push(self.label_atom()?);
        }
        Ok(Labels::All(all))
    }

    /// A label, `%`, `!` over one of these, or an expression in parentheses:
    /// the two that nest are held to the nesting limit.
    fn label_atom(&mut self) -> Result<Labels, ParseError> {
        if self.eat(&TokenKind::Bang) {
            return Ok(Labels::Not(Box::new(self.descend(Self::label_atom)?)));
        }
        if self.eat(&TokenKind::Percent) {
            return Ok(Labels::Any);
        }
        if self.eat(&TokenKind::LParen) {
            let inner = self.descend(|p| p.label_or(true, false))?;
            self.expect(&TokenKind::RParen, "`)` closing a label expression")?;
            return Ok(inner);
        }
        Ok(Labels::Name(self.name_token("a label or a type")?))
    }

    /// `labels` as a condition on `of`, a node or a relationship. Its height
    /// over `of` is [`Labels::levels`], which the caller charges. `types`: `of`
    /// is known for a relationship, which always has a type, so `%` holds.
    pub(crate) fn label_test(&mut self, of: &Expr, labels: &Labels, types: bool) -> Result<Expr, ParseError> {
        Ok(match labels {
            Labels::Name(name) => Expr::HasLabels {
                of: Box::new(self.copy_of(of)?),
                labels: vec![name.clone()],
            },
            Labels::Any if types => Expr::Bool(true),
            // `size(labels(n)) > 0`.
            Labels::Any => {
                let call = |name: &str, arg: Expr| Expr::Call {
                    name: name.to_string(),
                    distinct: false,
                    args: vec![arg],
                    star: false,
                };
                let labels = call("labels", self.copy_of(of)?);
                Expr::Bin(BinOp::Gt, Box::new(call("size", labels)), Box::new(Expr::Int(0)))
            }
            Labels::Not(inner) => Expr::Not(Box::new(self.label_test(of, inner, types)?)),
            Labels::All(parts) | Labels::AnyOf(parts) => {
                let node = if matches!(labels, Labels::All(_)) { Expr::And } else { Expr::Or };
                let mut tests = Vec::with_capacity(parts.len());
                for part in parts {
                    tests.push(self.label_test(of, part, types)?);
                }
                Expr::join(tests, node).expect("an operator has operands")
            }
        })
    }

    fn non_negative(&self, v: i64) -> Result<u64, ParseError> {
        u64::try_from(v).map_err(|_| ParseError::Unexpected {
            expected: "a non-negative length".to_string(),
            found: v.to_string(),
            at: self.pos(),
        })
    }

    // ── Subquery-expression bodies (EXISTS { … } / COUNT { … }) ─────────

    /// The bodies of an `EXISTS { … }` or `COUNT { … }`: one, or the arms of a
    /// `UNION`, with whether it is `UNION ALL`. The arms run one after another,
    /// so together they are estimated at the hungriest of them, as
    /// [`Parser::query`]'s are.
    pub(crate) fn subquery_bodies(&mut self) -> Result<(Vec<SubqueryBody>, bool), ParseError> {
        let mut bodies = vec![self.subquery_body()?];
        let mut all = None;
        if !matches!(self.peek(), TokenKind::Keyword("UNION")) {
            return Ok((bodies, false));
        }
        let mut hungriest = self.take_estimate();
        while self.eat_kw("UNION") {
            let this_all = self.eat_kw("ALL");
            if all.is_some_and(|a| a != this_all) {
                return self.refuse("consistent UNION / UNION ALL (mixing them is invalid)");
            }
            all = Some(this_all);
            if !starts_clause(self.peek()) && !self.gql_clause_ahead(0) {
                return self.refuse("a query on each side of UNION");
            }
            bodies.push(self.subquery_body()?);
            hungriest = hungriest.max(self.take_estimate());
        }
        self.tall = hungriest;
        // The columns of every arm, by name, as any union's.
        let columns = |b: &SubqueryBody| match b {
            SubqueryBody::Query(q) => match q.clauses.last() {
                Some(Clause::Return { proj }) if !proj.star => Some(
                    proj.items
                        .iter()
                        .map(|i| i.alias.clone().or_else(|| i.text.clone()))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            },
            SubqueryBody::Pattern { .. } => None,
        };
        let Some(first) = columns(&bodies[0]) else {
            return self.refuse("each side of UNION to end in a RETURN that names its columns");
        };
        if bodies.iter().any(|b| columns(b).as_ref() != Some(&first)) {
            return self.refuse("the same columns returned on each side of UNION");
        }
        Ok((bodies, all.unwrap_or(false)))
    }

    /// Whether `COLLECT { … }` begins here. `COLLECT` is no keyword, so
    /// `collect {.name}` is the projection of a variable of that name: a
    /// subquery begins with a clause's word, one that is no key and no variable
    /// of a projection (`collect {match: 1}`), or with a pattern, which is
    /// refused by name.
    pub(crate) fn begins_collect(&self) -> bool {
        self.ident_is("COLLECT")
            && matches!(self.peek_at(1), TokenKind::LBrace)
            && (matches!(self.peek_at(2), TokenKind::LParen)
                || (self.ident_ahead(2, "USE") && self.ident_ahead(3, "NAMESPACE"))
                || self.gql_clause_ahead(2)
                || (starts_clause(self.peek_at(2))
                    && !matches!(self.peek_at(3), TokenKind::Colon | TokenKind::Comma | TokenKind::RBrace)))
    }

    /// The body of a `COLLECT { … }`, after its brace: a query, or a union of
    /// some, that ends in a `RETURN` of one column.
    pub(crate) fn collect_body(&mut self) -> Result<Query, ParseError> {
        let (bodies, all) = self.subquery_bodies()?;
        for b in &bodies {
            let one = matches!(
                b,
                SubqueryBody::Query(q)
                    if matches!(q.clauses.last(), Some(Clause::Return { proj }) if !proj.star && proj.items.len() == 1)
            );
            if !one {
                return self.refuse("a query that ends in a RETURN of exactly one column inside COLLECT");
            }
        }
        self.gathered(bodies, all)
    }

    /// `bodies`, each a whole query, as one: a union of them where there are
    /// several.
    pub(crate) fn gathered(&mut self, bodies: Vec<SubqueryBody>, all: bool) -> Result<Query, ParseError> {
        let mut arms = Vec::with_capacity(bodies.len());
        for b in bodies {
            match b {
                SubqueryBody::Query(q) => arms.push(q),
                SubqueryBody::Pattern { .. } => return self.refuse("a query on each side of UNION"),
            }
        }
        Ok(match arms.pop() {
            Some(only) if arms.is_empty() => Query::Single(only),
            last => {
                arms.extend(last);
                Query::Union { all, arms }
            }
        })
    }

    pub(crate) fn subquery_body(&mut self) -> Result<SubqueryBody, ParseError> {
        if self.ident_is("USE") && self.ident_ahead(1, "NAMESPACE") {
            return self.refuse(
                "a pattern or a query of this namespace: USE NAMESPACE reads another only in a CALL \
                 subquery or a whole statement, never inside EXISTS, COUNT or COLLECT",
            );
        }
        if starts_clause(self.peek()) || self.gql_clause_ahead(0) {
            let q = self.single_query()?;
            // A run puts names into its clauses before it reads them, and
            // looks for them in clauses alone.
            // An answer may be kept for the rows alike, and a file is opened
            // and told for each.
            if q.effects().procedures.contains(LOAD_CSV) {
                return self.refuse("no LOAD CSV inside EXISTS, COUNT or COLLECT: read the file in a clause before it");
            }
            if crate::stmt::named::holds_an_open_name(&q.clauses) {
                return self.refuse(
                    "names written out inside EXISTS, COUNT or COLLECT (`$( … )` for a label, a type or a property name \
                     is not supported there)",
                );
            }
            // An EXISTS / COUNT subquery is a PREDICATE — read-only by the
            // language (Neo4j refuses an updating clause inside one too).
            // The refusal is also load-bearing here: the server decides
            // whether a statement runs inside a transaction from its syntax
            // (`Stmt::may_write`), which does not descend into expressions —
            // an update hidden in a predicate would write outside the
            // transaction the rest of the statement runs in.
            if q.may_write() {
                return self.refuse("an updating clause inside an EXISTS / COUNT / COLLECT subquery");
            }
            return Ok(SubqueryBody::Query(q));
        }
        let from = self.lifted.len();
        let chosen = self.open_names.len();
        // Braces around a pattern that repeats a part of itself hold a whole MATCH.
        if self.repeats_or_chooses() {
            let clauses = vec![self.paths_body(false)?];
            return Ok(SubqueryBody::Query(SingleQuery { clauses }));
        }
        let pattern = self.pattern()?;
        if self.open_names.len() > chosen {
            return self.refuse("names written out in the pattern of an EXISTS or a COUNT");
        }
        let lifted = self.lifted.split_off(from);
        let conditions = lifted.len();
        self.hold_matched(&pattern)?;
        let where_ = if self.eat_kw("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };
        let where_ = Expr::join(lifted.into_iter().chain(where_), Expr::And);
        // A body is estimated from nothing (`nested`), so its tallest
        // expression is its own.
        self.conjoined(crate::stack::conjoined_terms(&pattern.paths) + conditions, 0)?;
        Ok(SubqueryBody::Pattern {
            pattern,
            where_,
            bare: false,
        })
    }
}

// ─── DDL ────────────────────────────────────────────────────────────────────

use crate::stmt::{ConstraintKind, SchemaCmd, Stmt};

/// The planner hints naming an index that a query's MATCH clauses carry,
/// subqueries' included, in the order written (ledger L-2124): empty for a
/// text with none, or one that does not parse. The statement runs without
/// them; a server refuses by name one naming an index its graph does not
/// hold, as Neo4j does. A server reads them from its parse
/// ([`parse_any_hinted`], kept beside the statement in its cache), never by
/// parsing again.
pub fn index_hints(src: &str) -> Vec<crate::stmt::IndexHint> {
    parse_any_hinted(src).map(|(_, hints)| hints).unwrap_or_default()
}

/// Parse any statement — a query or a schema command.
pub fn parse_any(src: &str) -> Result<Stmt, ParseError> {
    parse_any_hinted(src).map(|(stmt, _)| stmt)
}

/// [`parse_any`], with the planner hints naming an index its MATCH clauses
/// carry ([`index_hints`]): read by the same parse, so a statement's hints
/// cost nothing more than the statement, and are kept beside it where it is
/// cached. None for a schema command or an administrative statement.
pub fn parse_any_hinted(src: &str) -> Result<(Stmt, Vec<crate::stmt::IndexHint>), ParseError> {
    let mut p = Parser::of_statement(src)?;
    // Administration is recognised HERE, at the start of a statement, and
    // nowhere else — so none can ride inside a subquery or a UNION.
    if crate::admin::starts_admin(&p) {
        let cmd = p.admin_cmd()?;
        let _ = p.eat(&TokenKind::Semicolon);
        p.expect_eof()?;
        counted!("cypher.statements parsed");
        return Ok((Stmt::Admin(cmd), Vec::new()));
    }
    if transactions::starts(&p) {
        let cmd = p.transactions_cmd()?;
        let _ = p.eat(&TokenKind::Semicolon);
        p.expect_eof()?;
        counted!("cypher.statements parsed");
        return Ok((Stmt::Schema(SchemaCmd::Transactions(Box::new(cmd))), Vec::new()));
    }
    if !opens_schema(&p) {
        let mut q = p.query()?;
        let _ = p.eat(&TokenKind::Semicolon);
        p.expect_eof()?;
        counted!("cypher.statements parsed");
        lasting::carry(&mut q)?;
        return Ok((Stmt::Query(q), std::mem::take(&mut p.hints)));
    }
    let cmd = p.schema_cmd()?;
    let _ = p.eat(&TokenKind::Semicolon);
    p.expect_eof()?;
    counted!("cypher.statements parsed");
    Ok((Stmt::Schema(cmd), Vec::new()))
}

/// What a statement's `EXPLAIN` or `PROFILE` prefix asks (ledger L-2195).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanMode {
    /// `EXPLAIN q`: q's plan, and q is not run.
    Explain,
    /// `PROFILE q`: q is run as it would be, and its plan carries what ran.
    Profile,
}

/// A statement's `EXPLAIN` or `PROFILE` prefix and the statement it
/// prefixes (ledger L-2195): `None` for text with neither. The word is read
/// as Neo4j reads it: case-insensitive, first in the text after whitespace
/// comments and `CYPHER`'s options, and a whole word, so `EXPLAINED` is not it. The statement
/// is the text after the word, parsed and cached as itself: an `EXPLAIN`
/// shares its statement's parse.
///
/// Read before the parse, as the trace marker is, so the statement after it
/// is whatever the server would run: a query or a schema command, refused
/// as it would be when it does not parse.
pub fn plan_prefix(src: &str) -> Option<(PlanMode, &str)> {
    // `CYPHER 5 EXPLAIN ..`: options that are refused are the parse's to refuse.
    let i = crate::options::past_space(src, crate::options::end(src).unwrap_or(0));
    let word_end = i + crate::options::word_at(src, i).len();
    let mode = match &src[i..word_end] {
        w if w.eq_ignore_ascii_case("EXPLAIN") => PlanMode::Explain,
        w if w.eq_ignore_ascii_case("PROFILE") => PlanMode::Profile,
        _ => return None,
    };
    Some((mode, &src[word_end..]))
}

/// Whether the statement `p` is at the start of opens as a schema command,
/// the test [`parse_any`] makes before it parses one.
///
/// `SPARSE` is Engram's, and `RANGE`, `TEXT`, `POINT` and `LOOKUP` are
/// Neo4j 5's index types: soft words, not reserved, so each is a schema
/// statement only when INDEX follows it. Left out here, `CREATE RANGE
/// INDEX …` was parsed as a query and refused as one.
fn opens_schema(p: &Parser<'_>) -> bool {
    matches!(p.peek(), TokenKind::Keyword("DROP" | "SHOW"))
        || (matches!(p.peek(), TokenKind::Keyword("CREATE"))
            && (matches!(
                p.peek_at(1),
                TokenKind::Keyword("CONSTRAINT" | "VECTOR" | "FULLTEXT" | "TRIGRAM" | "INDEX")
            ) || (matches!(p.peek_at(1), TokenKind::Ident(s) if is_soft_index_type(s))
                && matches!(p.peek_at(2), TokenKind::Keyword("INDEX")))))
}

/// Whether `src` is a query that writes and calls nothing, judged from its
/// clauses as one lex of it places them, with no parse (batch 3p, B): what a
/// server's connection reader may tell its lane, on a thread whose stack is
/// not the one a parse needs ([`crate::MIN_PARSER_STACK_BYTES`]). `false`
/// for an administrative statement, a schema command — a `CREATE INDEX` or
/// `CREATE CONSTRAINT` builds over a whole label — a statement with a `CALL`
/// clause anywhere (a procedure, or a subquery, which `IN TRANSACTIONS`
/// makes a batched load), text that does not lex, and a query with no
/// updating clause.
///
/// A word is a clause where a clause may begin: at the top of the statement
/// or of a subquery's braces, or past the `|` of a `FOREACH`; not inside a
/// pattern, a list or a map; not a property key (`n.set`), a label or a map
/// key (`:Set`, `{set: 1}`), a variable (`set.x`, `AS set`), or an operand
/// (`x = set`, `RETURN set`, `a, set`). The lexer reserves the word wherever
/// it stands, so `MATCH (n) WHERE n.delete = false RETURN n.set` holds the
/// keywords DELETE and SET and writes nothing. The scan keeps a stack of the
/// brackets open, no deeper than the text, and recurses nowhere.
pub fn writes_at_a_clause(src: &str) -> bool {
    what_its_clauses_do(src) == ClausesDo::Write
}

/// What a statement does, as its clauses tell it from one lex of its text
/// ([`what_its_clauses_do`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClausesDo {
    /// A query that writes and calls nothing: an updating clause, and no
    /// `CALL` ([`writes_at_a_clause`]).
    Write,
    /// A query that reads alone: no updating clause and no `CALL`.
    Read,
    /// An administrative statement, a schema command, a statement with a
    /// `CALL` clause anywhere, or text that does not lex: what the scan does
    /// not tell.
    Other,
}

/// What `src` does as one lex of it places its clauses, with no parse
/// (batch 3p, B's second re-review): [`writes_at_a_clause`]'s scan, which
/// tells a query that writes from one that reads alone, and both from what
/// it does not tell. A server's connection reader classes a transaction's
/// `COMMIT` by it: the `COMMIT` of a transaction that only read publishes
/// nothing, and that of one that ran what the scan does not tell may
/// publish anything.
pub fn what_its_clauses_do(src: &str) -> ClausesDo {
    let Ok(p) = Parser::of_statement(src) else {
        return ClausesDo::Other;
    };
    if crate::admin::starts_admin(&p) || opens_schema(&p) {
        return ClausesDo::Other;
    }
    /// An open bracket: whether clauses begin inside it, and whether it is a
    /// `FOREACH`'s, whose clauses begin past its `|`.
    struct Open {
        clauses: bool,
        foreach: bool,
    }
    let tokens: Vec<&TokenKind> = p.tokens.onward(0).map(|t| &t.kind).collect();
    let mut open: Vec<Open> = Vec::new();
    let mut writes = false;
    for (i, &kind) in tokens.iter().enumerate() {
        let before = i.checked_sub(1).and_then(|b| tokens.get(b)).copied();
        let after = tokens.get(i + 1).copied();
        match kind {
            TokenKind::LParen => open.push(Open {
                clauses: false,
                foreach: matches!(before, Some(TokenKind::Keyword("FOREACH"))),
            }),
            TokenKind::LBracket => open.push(Open {
                clauses: false,
                foreach: false,
            }),
            // A subquery's braces hold clauses, a map's do not.
            TokenKind::LBrace => open.push(Open {
                clauses: matches!(before, Some(TokenKind::Keyword("CALL" | "EXISTS" | "COUNT")))
                    || matches!(before, Some(TokenKind::Ident(w)) if w.eq_ignore_ascii_case("COLLECT")),
                foreach: false,
            }),
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                open.pop();
            }
            TokenKind::Pipe => {
                if let Some(o) = open.last_mut().filter(|o| o.foreach) {
                    o.clauses = true;
                }
            }
            // A CALL wherever it stands, a clause or not.
            TokenKind::Keyword("CALL") if at_a_clause(before, after) => return ClausesDo::Other,
            TokenKind::Keyword("CREATE" | "MERGE" | "SET" | "DELETE" | "DETACH" | "REMOVE" | "FOREACH")
                if open.last().is_none_or(|o| o.clauses) && at_a_clause(before, after) =>
            {
                writes = true;
            }
            // INSERT is no reserved word: it is a clause where a pattern follows.
            TokenKind::Ident(w)
                if w.eq_ignore_ascii_case("INSERT")
                    && open.last().is_none_or(|o| o.clauses)
                    && at_a_clause(before, after)
                    && after.zip(tokens.get(i + 2)).is_some_and(|(a, b)| gql::inserts(a, b)) =>
            {
                writes = true;
            }
            _ => {}
        }
    }
    if writes { ClausesDo::Write } else { ClausesDo::Read }
}

/// Whether a reserved word between `before` and `after`, where a clause may
/// begin, is one: not a property key, a label, a map key, a variable or an
/// operand.
fn at_a_clause(before: Option<&TokenKind>, after: Option<&TokenKind>) -> bool {
    let operand = matches!(
        before,
        Some(
            TokenKind::Dot
                | TokenKind::Colon
                | TokenKind::Comma
                | TokenKind::Eq
                | TokenKind::Neq
                | TokenKind::Lt
                | TokenKind::Gt
                | TokenKind::Le
                | TokenKind::Ge
                | TokenKind::Plus
                | TokenKind::Minus
                | TokenKind::Slash
                | TokenKind::Percent
                | TokenKind::Caret
                | TokenKind::RegexMatch
                | TokenKind::PlusEq
                | TokenKind::Keyword(
                    "AS" | "RETURN"
                        | "WITH"
                        | "WHERE"
                        | "AND"
                        | "OR"
                        | "XOR"
                        | "NOT"
                        | "IN"
                        | "IS"
                        | "BY"
                        | "SKIP"
                        | "LIMIT"
                        | "DISTINCT"
                        | "CASE"
                        | "WHEN"
                        | "THEN"
                        | "ELSE"
                        | "UNWIND"
                        | "YIELD"
                )
        )
    );
    // `LET set = 1` gives a variable of that name.
    !operand && !matches!(after, Some(TokenKind::Colon | TokenKind::Dot | TokenKind::Eq))
}

/// Whether `word` names an index type that is not a reserved word, so is
/// one only before INDEX: Engram's `SPARSE`, and Neo4j 5's `RANGE`, `TEXT`,
/// `POINT` and `LOOKUP`.
fn is_soft_index_type(word: &str) -> bool {
    ["SPARSE", "RANGE", "TEXT", "POINT", "LOOKUP"]
        .iter()
        .any(|t| word.eq_ignore_ascii_case(t))
}

impl Parser<'_> {
    /// Whether the cursor is at `word INDEX`, `word` a soft index type.
    fn at_soft_index(&self, word: &str) -> bool {
        matches!(self.peek(), TokenKind::Ident(s) if s.eq_ignore_ascii_case(word))
            && matches!(self.peek_at(1), TokenKind::Keyword("INDEX"))
    }

    fn if_not_exists(&mut self) -> Result<bool, ParseError> {
        if self.eat_kw("IF") {
            if !(self.eat_kw("NOT") && self.eat_kw("EXISTS")) {
                return self.refuse("NOT EXISTS after IF");
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// `FOR (n:Label)` — ONE label; the two-label form is the measured
    /// silent-failure defect and refuses with its shape named.
    fn for_single_label(&mut self) -> Result<(String, String), ParseError> {
        if !self.eat_kw("FOR") {
            return self.refuse("FOR");
        }
        self.expect(&TokenKind::LParen, "`(` after FOR")?;
        let var = self.variable_token("a variable")?;
        self.expect(&TokenKind::Colon, "`:` before the label")?;
        let label = self.name_token("a label")?;
        if matches!(self.peek(), TokenKind::Colon) {
            return self.refuse(
                "`)` — a two-label FOR clause is a Cypher syntax error (one label per index/constraint)",
            );
        }
        self.expect(&TokenKind::RParen, "`)` closing FOR")?;
        Ok((var, label))
    }

    /// `FOR (n:Label) ON (n.prop) [OPTIONS {…}]` of a `CREATE POINT INDEX`.
    fn point_index(&mut self, name: Option<String>, if_not_exists: bool) -> Result<SchemaCmd, ParseError> {
        let (var, label) = self.for_single_label()?;
        if !self.eat_kw("ON") {
            return self.refuse("ON");
        }
        self.expect(&TokenKind::LParen, "`(` after ON")?;
        let prop = self.prop_ref(&var)?;
        self.expect(&TokenKind::RParen, "`)` closing ON — a point index covers one property")?;
        let options = if self.eat_kw("OPTIONS") { Some(self.expr()?) } else { None };
        Ok(SchemaCmd::CreatePointIndex { name, if_not_exists, label, prop, options })
    }

    /// `FOR (n:A|B|…)`: one label, or a disjunction — a vector index covers a
    /// node carrying ANY of them (Neo4j 2026). A conjunction `(n:A:B)` is
    /// refused, as for every other index.
    fn for_label_disjunction(&mut self) -> Result<(String, Vec<String>), ParseError> {
        if !self.eat_kw("FOR") {
            return self.refuse("FOR");
        }
        self.expect(&TokenKind::LParen, "`(` after FOR")?;
        let var = self.variable_token("a variable")?;
        self.expect(&TokenKind::Colon, "`:` before the label")?;
        let mut labels = vec![self.name_token("a label")?];
        while self.eat(&TokenKind::Pipe) {
            labels.push(self.name_token("a label")?);
        }
        if matches!(self.peek(), TokenKind::Colon) {
            return self.refuse(
                "`)` or `|` — a two-label FOR clause (`:A:B`) is a Cypher syntax error; `:A|B` names either",
            );
        }
        self.expect(&TokenKind::RParen, "`)` closing FOR")?;
        let mut seen = std::collections::BTreeSet::new();
        if let Some(dup) = labels.iter().find(|l| !seen.insert(l.as_str())) {
            return self.refuse(&format!("each label once (`{dup}` is listed twice)"));
        }
        Ok((var, labels))
    }

    /// A vector index's `FOR` target: `(n:A|B)` over nodes, or the
    /// relationship form `()-[r:T|U]-()` (Neo4j's relationship vector
    /// index). Returns the variable, the labels or types, and whether it was
    /// the relationship form.
    fn for_vector_target(&mut self) -> Result<(String, Vec<String>, bool), ParseError> {
        // `FOR ()`: an empty node opens the relationship form.
        if matches!(self.peek(), TokenKind::Keyword("FOR"))
            && matches!(self.peek_at(1), TokenKind::LParen)
            && matches!(self.peek_at(2), TokenKind::RParen)
        {
            self.bump(); // FOR
            self.bump(); // (
            self.bump(); // )
            self.expect(&TokenKind::Minus, "`-` starting the relationship")?;
            self.expect(&TokenKind::LBracket, "`[`")?;
            let var = self.variable_token("a relationship variable")?;
            self.expect(&TokenKind::Colon, "`:` before the relationship type")?;
            let mut types = vec![self.name_token("a relationship type")?];
            while self.eat(&TokenKind::Pipe) {
                types.push(self.name_token("a relationship type")?);
            }
            self.expect(&TokenKind::RBracket, "`]`")?;
            self.expect(&TokenKind::Minus, "`-` after the relationship")?;
            self.expect(&TokenKind::LParen, "`(`")?;
            self.expect(&TokenKind::RParen, "`)` closing the relationship pattern")?;
            let mut seen = std::collections::BTreeSet::new();
            if let Some(dup) = types.iter().find(|t| !seen.insert(t.as_str())) {
                return self.refuse(&format!("each relationship type once (`{dup}` is listed twice)"));
            }
            return Ok((var, types, true));
        }
        let (var, labels) = self.for_label_disjunction()?;
        Ok((var, labels, false))
    }

    /// A full-text index's `FOR` target: `(n:A|B)` over nodes, or the
    /// relationship form a vector index takes, `()-[r:T|U]-()`. Returns what
    /// [`Parser::for_vector_target`] returns.
    fn for_fulltext_target(&mut self) -> Result<(String, Vec<String>, bool), ParseError> {
        if matches!(self.peek_at(1), TokenKind::LParen) && matches!(self.peek_at(2), TokenKind::RParen) {
            return self.for_vector_target();
        }
        if !self.eat_kw("FOR") {
            return self.refuse("FOR");
        }
        self.expect(&TokenKind::LParen, "`(` after FOR")?;
        let var = self.variable_token("a variable")?;
        self.expect(&TokenKind::Colon, "`:` before the label")?;
        let mut labels = vec![self.name_token("a label")?];
        while self.eat(&TokenKind::Pipe) {
            labels.push(self.name_token("a label")?);
        }
        self.expect(&TokenKind::RParen, "`)` closing FOR")?;
        Ok((var, labels, false))
    }

    /// The `FOR` target of a constraint: the node form `(n:Label)` or the
    /// relationship form `()-[r:TYPE]-()`. Returns the pattern variable, the
    /// label (node) or type (rel), and whether it was the relationship form.
    fn for_node_or_rel(&mut self) -> Result<(String, String, bool), ParseError> {
        if !self.eat_kw("FOR") {
            return self.refuse("FOR");
        }
        self.expect(&TokenKind::LParen, "`(` after FOR")?;
        // The relationship form opens with an EMPTY node `()`; the node form's
        // first token inside the paren is the variable.
        if self.eat(&TokenKind::RParen) {
            self.expect(&TokenKind::Minus, "`-` starting the relationship")?;
            self.expect(&TokenKind::LBracket, "`[`")?;
            let var = self.variable_token("a relationship variable")?;
            self.expect(&TokenKind::Colon, "`:` before the relationship type")?;
            let rel_type = self.name_token("a relationship type")?;
            self.expect(&TokenKind::RBracket, "`]`")?;
            self.expect(&TokenKind::Minus, "`-` after the relationship")?;
            self.expect(&TokenKind::LParen, "`(`")?;
            self.expect(&TokenKind::RParen, "`)` closing the relationship pattern")?;
            return Ok((var, rel_type, true));
        }
        let var = self.variable_token("a variable")?;
        self.expect(&TokenKind::Colon, "`:` before the label")?;
        let label = self.name_token("a label")?;
        if matches!(self.peek(), TokenKind::Colon) {
            return self.refuse(
                "`)` — a two-label FOR clause is a Cypher syntax error (one label per index/constraint)",
            );
        }
        self.expect(&TokenKind::RParen, "`)` closing FOR")?;
        Ok((var, label, false))
    }

    /// A SHOW listing's tail: `YIELD … [ORDER BY …] [SKIP …] [LIMIT …]
    /// [WHERE …] [clauses]`, or a bare `WHERE …`. Must reach the end.
    pub(crate) fn show_tail(&mut self) -> Result<ShowTail, ParseError> {
        let mut t = ShowTail::default();
        if self.eat_kw("YIELD") {
            if !self.eat(&TokenKind::Star) {
                let mut items = Vec::new();
                loop {
                    let col = self.variable_token("a SHOW column")?;
                    let alias = if self.eat_kw("AS") {
                        Some(self.variable_token("an alias")?)
                    } else {
                        None
                    };
                    items.push((col, alias));
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                t.yields = Some(items);
            }
            let (order, skip, limit) = self.order_skip_limit()?;
            t.order = order;
            t.skip = skip;
            t.limit = limit;
            if self.eat_kw("WHERE") {
                t.where_ = Some(self.expr()?);
            }
            if !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
                t.rest = self.single_query()?.clauses;
            }
        } else if self.eat_kw("WHERE") {
            t.where_ = Some(self.expr()?);
        } else {
            return self.refuse("YIELD or WHERE after the SHOW subject");
        }
        if !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
            return self.refuse("the end of the SHOW command");
        }
        Ok(t)
    }

    fn prop_ref(&mut self, var: &str) -> Result<String, ParseError> {
        let v = self.variable_token("the bound variable")?;
        if v != var {
            return self.refuse("the FOR clause variable");
        }
        self.expect(&TokenKind::Dot, "`.` before the property")?;
        self.name_token("a property name")
    }

    fn schema_cmd(&mut self) -> Result<SchemaCmd, ParseError> {
        if self.eat_kw("SHOW") {
            // SHOW parses loosely where it cannot parse strictly — it is the
            // language, so a parse-rate measurement must not count an unknown
            // subject as a grammar gap. `SHOW [type] INDEXES` and `SHOW
            // CONSTRAINTS` parse their YIELD / WHERE / RETURN tail; any other
            // tail is swallowed and RECORDED, so the executor refuses rather
            // than pretend a projection ran.
            let mut subject = self.name_token("a SHOW subject")?;
            let mut kind = None;
            let up = subject.to_ascii_uppercase();
            let is_index_word = |t: &TokenKind| match t {
                TokenKind::Keyword(k) => *k == "INDEX",
                TokenKind::Ident(w) => w.eq_ignore_ascii_case("INDEXES"),
                _ => false,
            };
            if matches!(
                up.as_str(),
                "ALL" | "RANGE" | "FULLTEXT" | "VECTOR" | "TEXT" | "POINT" | "LOOKUP" | "TRIGRAM"
            ) && is_index_word(self.peek())
            {
                self.bump();
                if up == "TRIGRAM" {
                    // Engram's word for what Neo4j calls a text index.
                    kind = Some("TEXT".to_string());
                } else if up != "ALL" {
                    kind = Some(up);
                }
                subject = "INDEXES".to_string();
            }
            // A listing that answers a few of its columns without a YIELD.
            let catalogued = self.catalogued(&mut subject, &mut kind)?;
            let tail = !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon);
            let parsed = if tail {
                let saved = self.at;
                match self.show_tail() {
                    // A tail that parses but reaches past the listing is
                    // refused here, by its reason — not left to the executor's
                    // "not supported", which a tail that does not parse gets.
                    Ok(t) => match t.refusal() {
                        // Positioned at the tail's start: the end of the
                        // statement, where parsing stopped, read as a
                        // truncated statement (the review of rev 276).
                        Some(why) => {
                            self.at = saved;
                            return self.refuse(why);
                        }
                        None => Some(Box::new(t)),
                    },
                    Err(_) => {
                        self.at = saved;
                        None
                    }
                }
            } else {
                None
            };
            if parsed.is_none() {
                while !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
                    self.bump();
                }
            }
            if let Some(of) = catalogued {
                return Ok(Self::listing(of, subject, kind, tail && parsed.is_none(), parsed));
            }
            return Ok(SchemaCmd::Show {
                subject,
                kind,
                tail,
                then: parsed,
            });
        }
        if self.eat_kw("DROP") {
            let is_constraint = if self.eat_kw("CONSTRAINT") {
                true
            } else if self.eat_kw("INDEX") {
                false
            } else {
                return self.refuse("INDEX or CONSTRAINT after DROP");
            };
            let name = self.name_token("a name")?;
            let if_exists = if self.eat_kw("IF") {
                if !self.eat_kw("EXISTS") {
                    return self.refuse("EXISTS after IF");
                }
                true
            } else {
                false
            };
            return Ok(if is_constraint {
                SchemaCmd::DropConstraint { name, if_exists }
            } else {
                SchemaCmd::DropIndex { name, if_exists }
            });
        }
        if !self.eat_kw("CREATE") {
            return self.refuse("CREATE or DROP");
        }
        if self.eat_kw("CONSTRAINT") {
            let name = match self.peek() {
                TokenKind::Keyword("IF" | "FOR") => None,
                _ => Some(self.name_token("a constraint name")?),
            };
            let if_not_exists = self.if_not_exists()?;
            let (var, label, on_relationships) = self.for_node_or_rel()?;
            if !self.eat_kw("REQUIRE") {
                return self.refuse("REQUIRE");
            }
            // One property, or the composite `(n.a, n.b)` form.
            let props = if self.eat(&TokenKind::LParen) {
                let mut ps = vec![self.prop_ref(&var)?];
                while self.eat(&TokenKind::Comma) {
                    ps.push(self.prop_ref(&var)?);
                }
                self.expect(&TokenKind::RParen, "`)` closing the property list")?;
                ps
            } else {
                vec![self.prop_ref(&var)?]
            };
            let is = self.eat_kw("IS");
            let of_type = self.type_asked_of(&props, is, on_relationships)?;
            if !is && of_type.is_none() {
                return self.refuse("IS or `::` after the property");
            }
            let kind = if of_type.is_some() {
                ConstraintKind::Typed
            } else if self.eat_kw("UNIQUE") {
                ConstraintKind::Unique
            } else if self.eat_kw("NOT") {
                if !self.eat_kw("NULL") {
                    return self.refuse("NULL after IS NOT");
                }
                if props.len() > 1 {
                    return self.refuse("a single property (IS NOT NULL is per-property)");
                }
                ConstraintKind::NotNull
            } else if matches!(self.peek(), TokenKind::Ident(w)
                if w.eq_ignore_ascii_case("node")
                    || w.eq_ignore_ascii_case("relationship")
                    || w.eq_ignore_ascii_case("rel"))
            {
                // `IS NODE KEY` / `IS RELATIONSHIP KEY` — same kind (every
                // property required AND the tuple unique); the node-vs-rel
                // scope is carried by `on_relationships`, not by the kind.
                self.bump();
                match self.peek() {
                    TokenKind::Ident(w) if w.eq_ignore_ascii_case("key") => {
                        self.bump();
                        ConstraintKind::NodeKey
                    }
                    _ => return self.refuse("KEY after NODE/RELATIONSHIP"),
                }
            } else {
                return self.refuse("UNIQUE, NOT NULL, NODE/RELATIONSHIP KEY or a type (`:: INTEGER`)");
            };
            return Ok(SchemaCmd::CreateConstraint {
                name,
                if_not_exists,
                label,
                props,
                kind,
                of_type,
                on_relationships,
            });
        }
        if self.eat_kw("VECTOR") {
            if !self.eat_kw("INDEX") {
                return self.refuse("INDEX after VECTOR");
            }
            let name = self.name_token("an index name")?;
            let if_not_exists = self.if_not_exists()?;
            let (var, labels, on_relationships) = self.for_vector_target()?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            // Neo4j's documented form is `ON n.prop`; `ON (n.prop)`, the
            // range index's shape, is accepted too. Both name one property.
            let parenthesised = self.eat(&TokenKind::LParen);
            let prop = self.prop_ref(&var)?;
            if parenthesised {
                self.expect(&TokenKind::RParen, "`)` closing ON")?;
            }
            // `WITH [n.a, n.b]`: the additional properties a filtered search
            // tests inside the index.
            let mut with = Vec::new();
            if self.eat_kw("WITH") {
                self.expect(&TokenKind::LBracket, "`[` opening the WITH property list")?;
                with.push(self.prop_ref(&var)?);
                while self.eat(&TokenKind::Comma) {
                    with.push(self.prop_ref(&var)?);
                }
                self.expect(&TokenKind::RBracket, "`]` closing the WITH property list")?;
            }
            let options = if self.eat_kw("OPTIONS") {
                Some(self.expr()?)
            } else {
                None
            };
            return Ok(SchemaCmd::CreateVectorIndex {
                name,
                if_not_exists,
                labels,
                prop,
                with,
                options,
                on_relationships,
            });
        }
        if self.eat_kw("FULLTEXT") {
            if !self.eat_kw("INDEX") {
                return self.refuse("INDEX after FULLTEXT");
            }
            let name = self.name_token("an index name")?;
            let if_not_exists = self.if_not_exists()?;
            let (var, labels, on_relationships) = self.for_fulltext_target()?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            if !self.eat_kw("EACH") {
                return self.refuse("EACH after ON");
            }
            self.expect(&TokenKind::LBracket, "`[` opening the property list")?;
            let mut props = vec![self.prop_ref(&var)?];
            while self.eat(&TokenKind::Comma) {
                props.push(self.prop_ref(&var)?);
            }
            self.expect(&TokenKind::RBracket, "`]` closing the property list")?;
            let options = if self.eat_kw("OPTIONS") {
                Some(self.expr()?)
            } else {
                None
            };
            return Ok(SchemaCmd::CreateFulltextIndex {
                name,
                if_not_exists,
                labels,
                props,
                options,
                on_relationships,
            });
        }
        if matches!(self.peek(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("SPARSE"))
            && matches!(self.peek_at(1), TokenKind::Keyword("INDEX"))
        {
            self.bump(); // SPARSE
            self.bump(); // INDEX
            let name = self.name_token("an index name")?;
            let if_not_exists = self.if_not_exists()?;
            if !self.eat_kw("FOR") {
                return self.refuse("FOR");
            }
            self.expect(&TokenKind::LParen, "`(` after FOR")?;
            let var = self.variable_token("a variable")?;
            self.expect(&TokenKind::Colon, "`:` before the label")?;
            let label = self.name_token("a label")?;
            self.expect(&TokenKind::RParen, "`)` closing FOR")?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            self.expect(&TokenKind::LParen, "`(` after ON")?;
            let prop = self.prop_ref(&var)?;
            self.expect(&TokenKind::RParen, "`)` closing ON")?;
            // `WITH [n.a, n.b]`, as a vector index declares its additional
            // properties: what a search may filter on inside the index.
            let mut with = Vec::new();
            if self.eat_kw("WITH") {
                self.expect(&TokenKind::LBracket, "`[` opening the WITH property list")?;
                with.push(self.prop_ref(&var)?);
                while self.eat(&TokenKind::Comma) {
                    with.push(self.prop_ref(&var)?);
                }
                self.expect(&TokenKind::RBracket, "`]` closing the WITH property list")?;
            }
            let options = if self.eat_kw("OPTIONS") {
                Some(self.expr()?)
            } else {
                None
            };
            return Ok(SchemaCmd::CreateSparseIndex {
                name,
                if_not_exists,
                label,
                prop,
                with,
                options,
            });
        }
        // Neo4j 5's `CREATE TEXT INDEX`: an index for CONTAINS, ENDS WITH and
        // STARTS WITH over one string property, which is what Engram's
        // trigram index is, so it is declared as one. Its relationship form
        // has no trigram index to map to, and is refused by name when run.
        if self.at_soft_index("TEXT") {
            self.bump(); // TEXT
            self.bump(); // INDEX
            let name = match self.peek() {
                TokenKind::Keyword("IF" | "FOR") => None,
                _ => Some(self.name_token("an index name")?),
            };
            let if_not_exists = self.if_not_exists()?;
            if matches!(self.peek(), TokenKind::Keyword("FOR"))
                && matches!(self.peek_at(1), TokenKind::LParen)
                && matches!(self.peek_at(2), TokenKind::RParen)
            {
                self.rest_of_statement();
                return Ok(SchemaCmd::CreateUnsupportedIndex {
                    kind: "TEXT".into(),
                    name,
                    on_relationships: true,
                });
            }
            let (var, label) = self.for_single_label()?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            self.expect(&TokenKind::LParen, "`(` after ON")?;
            let prop = self.prop_ref(&var)?;
            self.expect(&TokenKind::RParen, "`)` closing ON — a text index covers one property")?;
            // `OPTIONS {indexProvider: 'text-2.0'}`, the one option Neo4j
            // gives a text index, names its implementation: read and set
            // aside, as a trigram index has one implementation.
            if self.eat_kw("OPTIONS") {
                self.expr()?;
            }
            let name = name.unwrap_or_else(|| format!("text_{label}_{prop}"));
            return Ok(SchemaCmd::CreateTrigramIndex {
                name,
                if_not_exists,
                label,
                prop,
            });
        }
        // `CREATE POINT INDEX` over nodes is Engram's own too. Over
        // relationships it is, as `CREATE LOOKUP INDEX` is, a Neo4j index type
        // Engram has nothing to build for: the statement is read to its end
        // and refused by name when it runs, with the reason, not as a syntax
        // error a client cannot tell from a typo.
        for kind in ["POINT", "LOOKUP"] {
            if self.at_soft_index(kind) {
                self.bump();
                self.bump(); // INDEX
                let name = match self.peek() {
                    TokenKind::Keyword("IF" | "FOR") => None,
                    _ => Some(self.name_token("an index name")?),
                };
                let if_not_exists = self.if_not_exists()?;
                let on_relationships = matches!(self.peek(), TokenKind::Keyword("FOR"))
                    && matches!(self.peek_at(1), TokenKind::LParen)
                    && matches!(self.peek_at(2), TokenKind::RParen);
                if kind == "POINT" && !on_relationships {
                    return self.point_index(name, if_not_exists);
                }
                self.rest_of_statement();
                return Ok(SchemaCmd::CreateUnsupportedIndex {
                    kind: kind.into(),
                    name,
                    on_relationships,
                });
            }
        }
        // `CREATE RANGE INDEX`: the range index `CREATE INDEX` declares.
        if self.at_soft_index("RANGE") {
            self.bump(); // RANGE, and INDEX is read below
        }
        if self.eat_kw("TRIGRAM") {
            if !self.eat_kw("INDEX") {
                return self.refuse("INDEX after TRIGRAM");
            }
            let name = self.name_token("an index name")?;
            let if_not_exists = self.if_not_exists()?;
            if !self.eat_kw("FOR") {
                return self.refuse("FOR");
            }
            self.expect(&TokenKind::LParen, "`(` after FOR")?;
            let var = self.variable_token("a variable")?;
            self.expect(&TokenKind::Colon, "`:` before the label")?;
            let label = self.name_token("a label")?;
            self.expect(&TokenKind::RParen, "`)` closing FOR")?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            // `ON (n.prop)`, the RANGE index's shape rather than the fulltext
            // form's `ON EACH [...]` — one property, so a list would only
            // invite a second one that this index does not support.
            self.expect(&TokenKind::LParen, "`(` after ON")?;
            let prop = self.prop_ref(&var)?;
            self.expect(&TokenKind::RParen, "`)` closing ON")?;
            return Ok(SchemaCmd::CreateTrigramIndex {
                name,
                if_not_exists,
                label,
                prop,
            });
        }
        if self.eat_kw("INDEX") {
            let name = match self.peek() {
                TokenKind::Keyword("IF" | "FOR") => None,
                _ => Some(self.name_token("an index name")?),
            };
            let if_not_exists = self.if_not_exists()?;
            // The relationship form: FOR ()-[r:TYPE]-().
            if matches!(self.peek(), TokenKind::Keyword("FOR"))
                && matches!(self.peek_at(1), TokenKind::LParen)
                && matches!(self.peek_at(2), TokenKind::RParen)
            {
                self.bump(); // FOR
                self.expect(&TokenKind::LParen, "`(`")?;
                self.expect(&TokenKind::RParen, "`)`")?;
                self.expect(&TokenKind::Minus, "`-`")?;
                self.expect(&TokenKind::LBracket, "`[`")?;
                let var = self.variable_token("a relationship variable")?;
                self.expect(&TokenKind::Colon, "`:`")?;
                let rel_type = self.name_token("a relationship type")?;
                self.expect(&TokenKind::RBracket, "`]`")?;
                self.expect(&TokenKind::Minus, "`-`")?;
                self.expect(&TokenKind::LParen, "`(`")?;
                self.expect(&TokenKind::RParen, "`)`")?;
                if !self.eat_kw("ON") {
                    return self.refuse("ON");
                }
                self.expect(&TokenKind::LParen, "`(` after ON")?;
                let mut props = vec![self.prop_ref(&var)?];
                while self.eat(&TokenKind::Comma) {
                    props.push(self.prop_ref(&var)?);
                }
                self.expect(&TokenKind::RParen, "`)` closing ON")?;
                return Ok(SchemaCmd::CreateRangeIndex {
                    name,
                    if_not_exists,
                    label: rel_type,
                    props,
                    on_relationships: true,
                });
            }
            let (var, label) = self.for_single_label()?;
            if !self.eat_kw("ON") {
                return self.refuse("ON");
            }
            self.expect(&TokenKind::LParen, "`(` after ON")?;
            let mut props = vec![self.prop_ref(&var)?];
            while self.eat(&TokenKind::Comma) {
                props.push(self.prop_ref(&var)?);
            }
            self.expect(&TokenKind::RParen, "`)` closing ON")?;
            return Ok(SchemaCmd::CreateRangeIndex {
                name,
                if_not_exists,
                label,
                props,
                on_relationships: false,
            });
        }
        self.refuse("CONSTRAINT, INDEX, VECTOR INDEX or FULLTEXT INDEX")
    }

    /// Take every token to the statement's end: what a statement refused by
    /// name when it runs leaves unread.
    fn rest_of_statement(&mut self) {
        while !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
            self.bump();
        }
    }
}

/// Whether `e` reads variable `v` anywhere. Exact for the scalar shapes; for
/// the graph-dependent ones (subqueries, pattern predicates) it answers from
/// the tree's text, which can only over-report, so a caller refusing on it
/// refuses too much rather than too little.
fn mentions_var(e: &Expr, v: &str) -> bool {
    let m = |e: &Expr| mentions_var(e, v);
    match e {
        Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Param(_) => {
            false
        }
        Expr::Var(name) => name == v,
        Expr::List(items) => items.iter().any(m),
        Expr::Map(items) => items.iter().any(|(_, e)| m(e)),
        Expr::Prop(of, _) | Expr::Not(of) | Expr::Neg(of) => m(of),
        Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => m(of),
        Expr::Index(a, b)
        | Expr::Bin(_, a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::In(a, b) => m(a) || m(b),
        Expr::Slice { of, from, to } => {
            m(of) || from.as_deref().is_some_and(m) || to.as_deref().is_some_and(m)
        }
        Expr::Call { args, .. } => args.iter().any(m),
        Expr::Case {
            subject,
            arms,
            otherwise,
        } => {
            subject.as_deref().is_some_and(m)
                || arms.iter().any(|(a, b)| m(a) || m(b))
                || otherwise.as_deref().is_some_and(m)
        }
        // A comprehension's own variable shadows `v` inside it.
        Expr::ListComp {
            var,
            source,
            filter,
            map,
        } => {
            m(source)
                || (var != v && (filter.as_deref().is_some_and(m) || map.as_deref().is_some_and(m)))
        }
        Expr::Reduce {
            acc,
            init,
            var,
            source,
            step,
        } => m(init) || m(source) || (acc != v && var != v && m(step)),
        Expr::ListPredicate {
            var, source, filter, ..
        } => m(source) || (var != v && m(filter)),
        Expr::MapProjection { of, items } => {
            m(of)
                || items.iter().any(|i| match i {
                    MapProjectionItem::Entry(_, e) => m(e),
                    MapProjectionItem::Variable(name) => name == v,
                    MapProjectionItem::Property(_) | MapProjectionItem::AllProperties => false,
                })
        }
        Expr::PatternPredicate(_)
        | Expr::ExistsSub(_)
        | Expr::CountSub(_)
        | Expr::RowsSub(_)
        | Expr::PatternComp { .. } => {
            format!("{e:?}").contains(v)
        }
    }
}
