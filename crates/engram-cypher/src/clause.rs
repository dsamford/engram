//! The clause parser — MATCH through CALL, on top of the expression parser.
//!
//! The parser is deliberately permissive about clause ORDER (a RETURN in the
//! middle parses); ordering is a semantic rule the binder owns, where it can
//! be stated once with a good message rather than encoded in a grammar that
//! produces "expected end of input".

use engram_observe::counted;

use crate::ast::{BinOp, Expr, MapProjectionItem};
use crate::parser::{ParseError, Parser};
use crate::stack::{
    STACK_PER_CLAUSE, STACK_PER_EXPR_LEVEL, STACK_PER_HOP, STACK_PER_MATCH, STACK_PER_REL_PAIR,
};
use crate::stmt::{
    Clause, FilterOp, NodePattern, OrderItem, PathPattern, Pattern, ProjItem, Projection, Query,
    RelDir, RelPattern, RemoveItem, Search, SearchFilter, SearchKind, SetItem, Shortest,
    ShowTail, SingleQuery, SubqueryBody, VarLength,
};
use crate::token::TokenKind;

/// Parse a whole statement (one query, optional trailing `;`).
pub fn parse_statement(src: &str) -> Result<Query, ParseError> {
    let mut p = Parser::new(src)?;
    let q = p.query()?;
    let _ = p.eat(&TokenKind::Semicolon);
    p.expect_eof()?;
    counted!("cypher.statements parsed");
    Ok(q)
}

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
        let first = self.single_query()?;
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
            arms.push(self.single_query()?);
            hungriest = hungriest.max(self.take_estimate());
        }
        self.tall = hungriest;
        Ok(Query::Union {
            all: all.expect("at least one UNION"),
            arms,
        })
    }

    /// One query of a statement, a union's arm or a subquery's body, read
    /// in the namespace the query around it reads unless its own `USE
    /// NAMESPACE` names another ([`Parser::use_namespace`]): what its index
    /// hints are recorded with. An arm of a union reads what the query
    /// around the union reads, never what an arm before it named.
    fn single_query(&mut self) -> Result<SingleQuery, ParseError> {
        let around = self.use_namespace;
        let q = self.single_query_in();
        self.use_namespace = around;
        q
    }

    fn single_query_in(&mut self) -> Result<SingleQuery, ParseError> {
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
                _ => self.clause_into(&mut clauses)?,
            }
        }
        if clauses.is_empty() {
            return self.refuse("a clause");
        }
        Ok(SingleQuery { clauses })
    }

    /// Parse one clause into `out` -- one AST clause, or the two a desugared
    /// form produces (see `Parser::pending`).
    fn clause_into(&mut self, out: &mut Vec<Clause>) -> Result<(), ParseError> {
        let first = self.clause()?;
        out.push(first);
        if let Some(second) = self.pending.take() {
            out.push(second);
        }
        Ok(())
    }

    fn clause(&mut self) -> Result<Clause, ParseError> {
        if self.ident_is("USE") && self.ident_ahead(1, "NAMESPACE") {
            return self.refuse(
                "a clause: USE NAMESPACE begins a query or a CALL subquery, and is never later in one",
            );
        }
        if self.eat_kw("OPTIONAL") {
            if !self.eat_kw("MATCH") {
                return self.refuse("MATCH after OPTIONAL");
            }
            return self.match_body(true);
        }
        if self.eat_kw("MATCH") {
            return self.match_body(false);
        }
        if self.eat_kw("UNWIND") {
            let expr = self.expr()?;
            if !self.eat_kw("AS") {
                return self.refuse("AS after the UNWIND expression");
            }
            let alias = self.name_token("a variable after AS")?;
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
                && matches!(self.peek(), TokenKind::Keyword("ORDER" | "SKIP" | "LIMIT"))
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
                pattern: self.pattern()?,
            });
        }
        if self.eat_kw("MERGE") {
            let path = self.path_pattern_of(true)?;
            let (mut on_create, mut on_match) = (Vec::new(), Vec::new());
            while self.eat_kw("ON") {
                if self.eat_kw("CREATE") {
                    if !self.eat_kw("SET") {
                        return self.refuse("SET after ON CREATE");
                    }
                    on_create.extend(self.set_items()?);
                } else if self.eat_kw("MATCH") {
                    if !self.eat_kw("SET") {
                        return self.refuse("SET after ON MATCH");
                    }
                    on_match.extend(self.set_items()?);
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
            return Ok(Clause::Set {
                items: self.set_items()?,
            });
        }
        if self.eat_kw("REMOVE") {
            let mut items = vec![self.remove_item()?];
            while self.eat(&TokenKind::Comma) {
                items.push(self.remove_item()?);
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
            let var = self.name_token("the FOREACH variable")?;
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
            // The Cypher-5 scoped form: CALL (a, b) { … } / CALL (*) { … }.
            if matches!(self.peek(), TokenKind::LParen) {
                self.bump();
                let mut imports = Vec::new();
                if self.eat(&TokenKind::Star) {
                    imports.push("*".to_string());
                } else if !matches!(self.peek(), TokenKind::RParen) {
                    loop {
                        imports.push(self.name_token("an imported variable")?);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RParen, "`)` closing the import list")?;
                self.expect(&TokenKind::LBrace, "`{` opening the subquery")?;
                let query = self.nested(Self::query)?;
                self.expect(&TokenKind::RBrace, "`}` closing the subquery")?;
                self.hold(STACK_PER_CLAUSE)?;
                return Ok(Clause::CallSubquery {
                    query: Box::new(query),
                    in_transactions: false,
                    rows_per_transaction: None,
                    imports,
                });
            }
            if self.eat(&TokenKind::LBrace) {
                // A subquery re-entered the grammar at `query()` with no bound:
                // `CALL { CALL { CALL { …` recursed in the PARSER until the
                // process died — 177 levels on the declared stack, before
                // anything ran. See `Parser::nested`.
                let query = self.nested(Self::query)?;
                self.expect(&TokenKind::RBrace, "`}` closing the subquery")?;
                self.hold(STACK_PER_CLAUSE)?;
                let mut in_transactions = false;
                let mut rows_per_transaction = None;
                if matches!(self.peek(), TokenKind::Keyword("IN"))
                    && self.ident_ahead(1, "TRANSACTIONS")
                {
                    self.bump();
                    self.bump();
                    in_transactions = true;
                    // `OF n ROWS`: the rows each transaction takes (ledger
                    // L-2211).
                    if self.ident_is("OF") {
                        self.bump();
                        rows_per_transaction = Some(self.expr()?);
                        if self.ident_is("ROWS") || self.ident_is("ROW") {
                            self.bump();
                        } else {
                            return self.refuse("ROWS after the batch size");
                        }
                    }
                    // What a batch does on an error, and the status it
                    // reports, are not modelled: refused by name rather than
                    // taken for something else.
                    if matches!(self.peek(), TokenKind::Keyword("ON")) || self.ident_is("ON") || self.ident_is("REPORT") {
                        return self.refuse(
                            "the end of CALL { .. } IN TRANSACTIONS (its ON ERROR and REPORT STATUS are not supported)",
                        );
                    }
                }
                return Ok(Clause::CallSubquery {
                    query: Box::new(query),
                    in_transactions,
                    rows_per_transaction,
                    imports: Vec::new(),
                });
            }
            // A procedure call: dotted name, args, YIELD.
            let mut parts = vec![self.name_token("a procedure name")?];
            while self.eat(&TokenKind::Dot) {
                parts.push(self.name_token("a procedure name segment")?);
            }
            let name = parts.join(".").to_lowercase();
            let mut args = Vec::new();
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
            let mut yields = Vec::new();
            if self.eat_kw("YIELD") {
                loop {
                    let field = self.name_token("a YIELD field")?;
                    let alias = if self.eat_kw("AS") {
                        Some(self.name_token("an alias")?)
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
            return Ok(Clause::CallProcedure {
                name,
                args,
                yields,
                where_,
            });
        }
        self.refuse("a clause (MATCH, RETURN, WITH, CREATE, MERGE, …)")
    }

    fn ident_is(&self, word: &str) -> bool {
        matches!(self.peek(), TokenKind::Ident(s) if s.eq_ignore_ascii_case(word))
    }

    fn ident_ahead(&self, n: usize, word: &str) -> bool {
        matches!(self.peek_at(n), TokenKind::Ident(s) if s.eq_ignore_ascii_case(word))
    }

    fn match_body(&mut self, optional: bool) -> Result<Clause, ParseError> {
        // The clause's own tallest expression, apart from the statement's so
        // far: what the interpreter conjoins from the pattern's property maps
        // stands on top of THIS clause's expressions, not of another's.
        let beside = std::mem::take(&mut self.tall);
        let pattern = self.pattern()?;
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
        // This MATCH's own hints, and not those of a subquery its WHERE
        // holds, which were read after them with their own MATCH's.
        if let Some(w) = where_.as_ref() {
            self.hints_labelled_by_where(hinted_from..hinted_to, &pattern, w);
        }
        let terms = crate::stack::conjoined_terms(&pattern.paths);
        if matches!(self.peek(), TokenKind::Ident(w) if w.eq_ignore_ascii_case("SEARCH")) {
            let search = self.search_body(optional, pattern, where_)?;
            // The post-filter the parser itself conjoins: the label test, the
            // map's equalities and both WHEREs.
            self.conjoined(terms.max(1) + 2, beside)?;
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
            self.name_token("the variable a SCAN hint names")?;
            self.expect(&TokenKind::Colon, "`:` before the label a SCAN hint names")?;
            self.name_token("the label a SCAN hint names")?;
            return Ok(());
        }
        if self.ident_is("JOIN") {
            self.bump();
            if !self.eat_kw("ON") {
                return self.refuse("ON after USING JOIN");
            }
            self.name_token("a variable a JOIN hint names")?;
            while self.eat(&TokenKind::Comma) {
                self.name_token("a variable a JOIN hint names")?;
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
        let var = self.name_token("the variable an index hint names")?;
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
    /// a fulltext search.
    fn search_body(
        &mut self,
        optional: bool,
        pattern: Pattern,
        pre_where: Option<Expr>,
    ) -> Result<Clause, ParseError> {
        self.bump(); // SEARCH
        // One node, no hops: the pattern names what the index answers.
        let node = match pattern.paths.as_slice() {
            [path] if path.var.is_none() && path.shortest.is_none() && path.hops.is_empty() => {
                path.start.clone()
            }
            _ => return self.refuse("a single node pattern before SEARCH"),
        };
        let var = self.name_token("the SEARCH binding variable")?;
        if node.var.as_deref() != Some(var.as_str()) {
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
            let filter = self.expr()?;
            self.search_filters(filter, &var, &mut filters)?;
        }
        let skip_word = self.eat_kw("SKIP")
            || (matches!(self.peek(), TokenKind::Ident(w) if w.eq_ignore_ascii_case("OFFSET"))
                && {
                    self.bump();
                    true
                });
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
            Some(self.name_token("a score variable")?)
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
        if !node.labels.is_empty() {
            post.push(Expr::HasLabels {
                of: Box::new(Expr::Var(var.clone())),
                labels: node.labels.clone(),
            });
        }
        match &node.props {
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
        let skip = if self.eat_kw("SKIP") {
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
                Some(self.name_token("an alias")?)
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

    fn set_items(&mut self) -> Result<Vec<SetItem>, ParseError> {
        let mut items = vec![self.set_item()?];
        while self.eat(&TokenKind::Comma) {
            items.push(self.set_item()?);
        }
        Ok(items)
    }

    fn set_item(&mut self) -> Result<SetItem, ParseError> {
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
        let var = self.name_token("a variable")?;
        if matches!(self.peek(), TokenKind::Colon) {
            let labels = self.label_list()?;
            return Ok(SetItem::Labels { var, labels });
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

    fn remove_item(&mut self) -> Result<RemoveItem, ParseError> {
        let var = self.name_token("a variable")?;
        if matches!(self.peek(), TokenKind::Colon) {
            let labels = self.label_list()?;
            return Ok(RemoveItem::Labels { var, labels });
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

    fn label_list(&mut self) -> Result<Vec<String>, ParseError> {
        let mut labels = Vec::new();
        while self.eat(&TokenKind::Colon) {
            labels.push(self.name_token("a label")?);
        }
        Ok(labels)
    }

    // ── Patterns ────────────────────────────────────────────────────────

    pub(crate) fn pattern(&mut self) -> Result<Pattern, ParseError> {
        let mut paths = vec![self.path_pattern()?];
        while self.eat(&TokenKind::Comma) {
            paths.push(self.path_pattern()?);
        }
        Ok(Pattern { paths })
    }

    pub(crate) fn path_pattern(&mut self) -> Result<PathPattern, ParseError> {
        self.path_pattern_of(false)
    }

    /// A path pattern; `merge` where it is a `MERGE`'s, whose nodes and
    /// relationships take their properties from a map literal only
    /// ([`Parser::pattern_props`]).
    fn path_pattern_of(&mut self, merge: bool) -> Result<PathPattern, ParseError> {
        // `p = …`
        let var = if matches!(self.peek(), TokenKind::Ident(_))
            && matches!(self.peek_at(1), TokenKind::Eq)
        {
            let v = self.name_token("a path variable")?;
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
        let start = self.node_pattern(merge)?;
        let mut hops = Vec::new();
        while matches!(self.peek(), TokenKind::Minus | TokenKind::ArrowLeft) {
            let rel = self.rel_pattern(merge)?;
            let node = self.node_pattern(merge)?;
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

    fn node_pattern(&mut self, merge: bool) -> Result<NodePattern, ParseError> {
        self.expect(&TokenKind::LParen, "`(` opening a node pattern")?;
        let var = match self.peek() {
            TokenKind::Ident(_) => Some(self.name_token("a variable")?),
            // A keyword can name a node variable too (`(count)`), but only
            // when something node-ish follows; leave that rarity unsupported
            // rather than mis-parse `(TRUE)`.
            _ => None,
        };
        let labels = self.label_list()?;
        let props = self.pattern_props(merge)?;
        self.expect(&TokenKind::RParen, "`)` closing a node pattern")?;
        Ok(NodePattern { var, labels, props })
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

    fn rel_pattern(&mut self, merge: bool) -> Result<RelPattern, ParseError> {
        let left_arrow = if self.eat(&TokenKind::ArrowLeft) {
            true
        } else {
            self.expect(&TokenKind::Minus, "`-` or `<-` starting a relationship")?;
            false
        };
        let (mut var, mut types, mut length, mut props) = (None, Vec::new(), None, None);
        if self.eat(&TokenKind::LBracket) {
            if matches!(self.peek(), TokenKind::Ident(_)) {
                var = Some(self.name_token("a relationship variable")?);
            }
            if matches!(self.peek(), TokenKind::Colon) {
                self.bump();
                types.push(self.name_token("a relationship type")?);
                while self.eat(&TokenKind::Pipe) {
                    let _ = self.eat(&TokenKind::Colon); // `|:T` and `|T` both occur
                    types.push(self.name_token("a relationship type")?);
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
            props = self.pattern_props(merge)?;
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

    fn non_negative(&self, v: i64) -> Result<u64, ParseError> {
        u64::try_from(v).map_err(|_| ParseError::Unexpected {
            expected: "a non-negative length".to_string(),
            found: v.to_string(),
            at: self.pos(),
        })
    }

    // ── Subquery-expression bodies (EXISTS { … } / COUNT { … }) ─────────

    pub(crate) fn subquery_body(&mut self) -> Result<SubqueryBody, ParseError> {
        if self.ident_is("USE") && self.ident_ahead(1, "NAMESPACE") {
            return self.refuse(
                "a pattern or a query of this namespace: USE NAMESPACE reads another only in a CALL \
                 subquery or a whole statement, never inside EXISTS or COUNT",
            );
        }
        if starts_clause(self.peek()) {
            let q = self.single_query()?;
            // An EXISTS / COUNT subquery is a PREDICATE — read-only by the
            // language (Neo4j refuses an updating clause inside one too).
            // The refusal is also load-bearing here: the server decides
            // whether a statement runs inside a transaction from its syntax
            // (`Stmt::may_write`), which does not descend into expressions —
            // an update hidden in a predicate would write outside the
            // transaction the rest of the statement runs in.
            if q.may_write() {
                return self.refuse("an updating clause inside an EXISTS / COUNT subquery");
            }
            return Ok(SubqueryBody::Query(q));
        }
        let pattern = self.pattern()?;
        self.hold_matched(&pattern)?;
        let where_ = if self.eat_kw("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };
        // A body is estimated from nothing (`nested`), so its tallest
        // expression is its own.
        self.conjoined(crate::stack::conjoined_terms(&pattern.paths), 0)?;
        Ok(SubqueryBody::Pattern { pattern, where_ })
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
    let mut p = Parser::new(src)?;
    // Administration is recognised HERE, at the start of a statement, and
    // nowhere else — so none can ride inside a subquery or a UNION.
    if crate::admin::starts_admin(&p) {
        let cmd = p.admin_cmd()?;
        let _ = p.eat(&TokenKind::Semicolon);
        p.expect_eof()?;
        counted!("cypher.statements parsed");
        return Ok((Stmt::Admin(cmd), Vec::new()));
    }
    if !opens_schema(&p) {
        let q = p.query()?;
        let _ = p.eat(&TokenKind::Semicolon);
        p.expect_eof()?;
        counted!("cypher.statements parsed");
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
/// and comments, and a whole word, so `EXPLAINED` is not it. The statement
/// is the text after the word, parsed and cached as itself: an `EXPLAIN`
/// shares its statement's parse.
///
/// Read before the parse, as the trace marker is, so the statement after it
/// is whatever the server would run: a query or a schema command, refused
/// as it would be when it does not parse.
pub fn plan_prefix(src: &str) -> Option<(PlanMode, &str)> {
    let b = src.as_bytes();
    let mut i = 0usize;
    loop {
        match b.get(i)? {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while b.get(i).is_some_and(|&c| c != b'\n') {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                // An unterminated comment is the parse's to refuse.
                i += 2 + src.get(i + 2..)?.find("*/")? + 2;
            }
            _ => break,
        }
    }
    let word_end = b[i..]
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80))
        .map_or(b.len(), |n| i + n);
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
    let Ok(p) = Parser::new(src) else {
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
    let tokens: Vec<&TokenKind> = p.tokens.iter().map(|t| &t.kind).collect();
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
    !operand && !matches!(after, Some(TokenKind::Colon | TokenKind::Dot))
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
        let var = self.name_token("a variable")?;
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

    /// `FOR (n:A|B|…)`: one label, or a disjunction — a vector index covers a
    /// node carrying ANY of them (Neo4j 2026). A conjunction `(n:A:B)` is
    /// refused, as for every other index.
    fn for_label_disjunction(&mut self) -> Result<(String, Vec<String>), ParseError> {
        if !self.eat_kw("FOR") {
            return self.refuse("FOR");
        }
        self.expect(&TokenKind::LParen, "`(` after FOR")?;
        let var = self.name_token("a variable")?;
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
            let var = self.name_token("a relationship variable")?;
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
            let var = self.name_token("a relationship variable")?;
            self.expect(&TokenKind::Colon, "`:` before the relationship type")?;
            let rel_type = self.name_token("a relationship type")?;
            self.expect(&TokenKind::RBracket, "`]`")?;
            self.expect(&TokenKind::Minus, "`-` after the relationship")?;
            self.expect(&TokenKind::LParen, "`(`")?;
            self.expect(&TokenKind::RParen, "`)` closing the relationship pattern")?;
            return Ok((var, rel_type, true));
        }
        let var = self.name_token("a variable")?;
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
    fn show_tail(&mut self) -> Result<ShowTail, ParseError> {
        let mut t = ShowTail::default();
        if self.eat_kw("YIELD") {
            if !self.eat(&TokenKind::Star) {
                let mut items = Vec::new();
                loop {
                    let col = self.name_token("a SHOW column")?;
                    let alias = if self.eat_kw("AS") {
                        Some(self.name_token("an alias")?)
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
        let v = self.name_token("the bound variable")?;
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
                if up != "ALL" {
                    kind = Some(up);
                }
                subject = "INDEXES".to_string();
            }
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
            if !self.eat_kw("IS") {
                return self.refuse("IS after the property");
            }
            let kind = if self.eat_kw("UNIQUE") {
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
                return self.refuse("UNIQUE, NOT NULL or NODE/RELATIONSHIP KEY");
            };
            return Ok(SchemaCmd::CreateConstraint {
                name,
                if_not_exists,
                label,
                props,
                kind,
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
            if !self.eat_kw("FOR") {
                return self.refuse("FOR");
            }
            self.expect(&TokenKind::LParen, "`(` after FOR")?;
            let var = self.name_token("a variable")?;
            self.expect(&TokenKind::Colon, "`:` before the label")?;
            let mut labels = vec![self.name_token("a label")?];
            while self.eat(&TokenKind::Pipe) {
                labels.push(self.name_token("a label")?);
            }
            self.expect(&TokenKind::RParen, "`)` closing FOR")?;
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
            let var = self.name_token("a variable")?;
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
        // `CREATE POINT INDEX` and `CREATE LOOKUP INDEX`: Neo4j index types
        // Engram has nothing to build for. The statement is read to its end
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
                let _ = self.if_not_exists()?;
                let on_relationships = matches!(self.peek(), TokenKind::Keyword("FOR"))
                    && matches!(self.peek_at(1), TokenKind::LParen)
                    && matches!(self.peek_at(2), TokenKind::RParen);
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
            let var = self.name_token("a variable")?;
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
                let var = self.name_token("a relationship variable")?;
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
                let name = name.unwrap_or_else(|| format!("rel_range_{rel_type}"));
                return Ok(SchemaCmd::CreateRangeIndex {
                    name: Some(name),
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
        Expr::PatternPredicate(_) | Expr::ExistsSub(_) | Expr::CountSub(_) | Expr::PatternComp { .. } => {
            format!("{e:?}").contains(v)
        }
    }
}
