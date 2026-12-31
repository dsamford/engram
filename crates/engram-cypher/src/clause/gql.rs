//! `INSERT`, `LET` and `FILTER`, three words of GQL that Neo4j reads beside
//! Cypher's own. Each is made here into the clause that means the same, so
//! nothing after the parser knows of them:
//!
//! - `INSERT` is a `CREATE`, whose pattern is written by GQL's narrower rules;
//! - `LET x = e, y = f` is `WITH *, e AS x, f AS y`;
//! - `FILTER [WHERE] p` is `WITH * WHERE p`, or the `WHERE` of the `MATCH` right
//!   before it where that has none and looks for no shortest path.
//!
//! What a `WITH` allows and a `LET` or a `FILTER` does not is refused here too,
//! in the word that was written.
//!
//! None of the three is a reserved word. Where a clause may begin no name can
//! stand, so there each is its clause; everywhere else it is a name.

use std::collections::BTreeSet;

use super::*;
use crate::stack::conjoined_terms;

/// What the query being read is the body of: which names it has before its
/// first clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Body {
    /// A statement, or an arm of its union: none.
    Whole,
    /// Of an EXISTS, a COUNT or a COLLECT: those of the row around it. The
    /// clause around it is not read yet, so a LET in it is held to them once
    /// that clause is ([`Parser::lets_inside`]).
    Expression,
    /// Of a `CALL (a, b) { … }`: these, which stay whatever a WITH in it passes
    /// on. Of a `CALL (*) { … }`, `*` alone: all of the row around it, which is
    /// not read yet, as an expression's is not.
    Scoped(Vec<String>),
    /// Of a `CALL { … }` that lists none: none, but for what a `WITH` that
    /// begins it takes in.
    Unlisted,
}

impl Body {
    /// Whether it has every name of the row around it, which only the clause
    /// that holds it can tell.
    fn sees_all_around(&self) -> bool {
        match self {
            Body::Expression => true,
            Body::Scoped(imports) => imports.iter().any(|name| name == "*"),
            Body::Whole | Body::Unlisted => false,
        }
    }
}

/// A clause of GQL's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Word {
    Insert,
    Let,
    Filter,
}

/// What [`outside_subqueries`] tells of.
pub(super) enum Told<'e> {
    /// A variable read, and not one the expression binds itself.
    Name(&'e str),
    /// A function called.
    Function(&'e str),
}

impl Parser<'_> {
    /// The word at the cursor, where a clause begins.
    fn gql_word(&self) -> Option<Word> {
        if self.ident_is("INSERT") {
            Some(Word::Insert)
        } else if self.ident_is("LET") {
            Some(Word::Let)
        } else if self.ident_is("FILTER") {
            Some(Word::Filter)
        } else {
            None
        }
    }

    /// Whether one of the three clauses begins `n` tokens on, where a pattern or
    /// a map projection could begin as well: `EXISTS { let = (a)-->(b) }` names a
    /// path, and `collect {filter, .name}` takes a variable.
    pub(super) fn gql_clause_ahead(&self, n: usize) -> bool {
        let (next, after) = (self.peek_at(n + 1), self.peek_at(n + 2));
        if self.ident_ahead(n, "INSERT") {
            inserts(next, after)
        } else if self.ident_ahead(n, "LET") {
            matches!(next, TokenKind::Ident(_) | TokenKind::Keyword(_)) && matches!(after, TokenKind::Eq)
        } else {
            self.ident_ahead(n, "FILTER")
                && !matches!(next, TokenKind::Eq | TokenKind::Colon | TokenKind::Comma | TokenKind::RBrace)
        }
    }

    /// Read an `INSERT`, a `LET` or a `FILTER` into `out`, the clauses before it
    /// in its query. `false`, with nothing read, where none of them is next.
    pub(super) fn gql_clause_into(&mut self, out: &mut Vec<Clause>) -> Result<bool, ParseError> {
        let Some(word) = self.gql_word() else {
            return Ok(false);
        };
        match word {
            Word::Insert => {
                self.bump();
                let clause = self.insert_body()?;
                out.push(clause);
            }
            Word::Let => {
                let clause = self.let_clause(out)?;
                out.push(clause);
            }
            Word::Filter => self.filter_into(out)?,
        }
        Ok(true)
    }

    /// Refuses a clause that reads where only updates may stand, in the body of
    /// a FOREACH.
    pub(super) fn updates_only(&self) -> Result<(), ParseError> {
        match self.gql_word() {
            Some(Word::Let) => self.refuse("an update in FOREACH, which LET is not"),
            Some(Word::Filter) => self.refuse("an update in FOREACH, which FILTER is not"),
            Some(Word::Insert) | None => Ok(()),
        }
    }

    /// A query that is the body of a CALL, which lists `imports`.
    pub(super) fn called(&mut self, imports: &[String]) -> Result<Query, ParseError> {
        let body = if imports.is_empty() { Body::Unlisted } else { Body::Scoped(imports.to_vec()) };
        let around = std::mem::replace(&mut self.next_body, body);
        let query = self.nested(Self::query);
        self.next_body = around;
        query
    }

    /// Whether the query ends here, which no clause that only reads may do.
    fn ends_the_query(&self) -> bool {
        matches!(
            self.peek(),
            TokenKind::Eof | TokenKind::Semicolon | TokenKind::RBrace | TokenKind::Keyword("UNION")
        )
    }

    /// Whether a clause after `out` would be the first of a CALL's body that
    /// lists nothing it takes in. A WITH there is what takes names in from
    /// around the CALL, which a LET and a FILTER do not.
    fn begins_an_unlisted_call(&self, out: &[Clause]) -> bool {
        self.body == Body::Unlisted && out.iter().all(|c| matches!(c, Clause::Use { .. }))
    }

    /// `LET x = e [, y = f …]`.
    fn let_clause(&mut self, out: &[Clause]) -> Result<Clause, ParseError> {
        self.bump();
        let declared = self.declared(out);
        let begins_a_call = self.begins_an_unlisted_call(out);
        let mut items: Vec<ProjItem> = Vec::new();
        // Where each expression stands, for what is known of it once all are read.
        let mut places = Vec::new();
        loop {
            let at = self.pos();
            let name = self.variable_token("a variable after LET")?;
            if declared.contains(&name) || items.iter().any(|i| i.alias.as_ref() == Some(&name)) {
                return Err(already_declared(&name, at));
            }
            if self.body.sees_all_around() {
                self.inner_lets.push((name.clone(), at));
            }
            self.expect(&TokenKind::Eq, "`=` after the variable of a LET")?;
            let start = self.pos();
            let expr = self.value_expr()?;
            let text = Some(self.src[start..self.prev_end().max(start)].to_string());
            if let Some(name) = aggregate_in(&expr) {
                return Err(ParseError::Unexpected {
                    expected: "an expression over one row in LET, which gathers nothing over rows (WITH does)".into(),
                    found: format!("the aggregate {name}()"),
                    at: start,
                });
            }
            places.push(start);
            items.push(ProjItem { expr, alias: Some(name), text });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        for (item, &at) in items.iter().zip(&places) {
            let mut read: Option<&str> = None;
            outside_subqueries(&item.expr, &mut Vec::new(), &mut |told| {
                if let Told::Name(name) = told {
                    if begins_a_call || items.iter().any(|i| i.alias.as_deref() == Some(name)) {
                        read.get_or_insert(name);
                    }
                }
            });
            if let Some(name) = read {
                let expected = if begins_a_call {
                    "a LET that begins a CALL { … } to read no variable (list what the CALL takes in: CALL (x) { … })"
                } else {
                    "a LET whose expressions read none of the variables it gives (give them in a LET before it)"
                };
                return Err(ParseError::Unexpected { expected: expected.into(), found: format!("`{name}`"), at });
            }
            if begins_a_call && item.expr.has_subquery() {
                return Err(ParseError::Unexpected {
                    expected: "a LET that begins a CALL { … } to hold no subquery and no pattern (begin the body with \
                               another clause)"
                        .into(),
                    found: "one".into(),
                    at,
                });
            }
        }
        if self.ends_the_query() {
            return self.refuse("a clause after LET, which ends no query");
        }
        self.hold(STACK_PER_CLAUSE)?;
        Ok(Clause::With { proj: passing_on(!begins_a_call, items), where_: None })
    }

    /// `FILTER [WHERE] p`.
    fn filter_into(&mut self, out: &mut Vec<Clause>) -> Result<(), ParseError> {
        if self.begins_an_unlisted_call(out) {
            return self.refuse(
                "a clause before FILTER in a CALL { … } that lists nothing it takes in (there is nothing to filter)",
            );
        }
        self.bump();
        let _ = self.eat_kw("WHERE");
        // Apart from the statement's so far, as a MATCH's WHERE is.
        let beside = std::mem::take(&mut self.tall);
        let start = self.pos();
        let predicate = self.expr()?;
        if let Some(name) = aggregate_in(&predicate) {
            return Err(ParseError::Unexpected {
                expected: "a predicate over one row in FILTER (gather in a WITH before it)".into(),
                found: format!("the aggregate {name}()"),
                at: start,
            });
        }
        if self.ends_the_query() {
            return self.refuse("a clause after FILTER, which ends no query");
        }
        // The rows a MATCH finds, filtered, are those it finds with that WHERE,
        // which the planner reads for where to begin. Two WHEREs ask another
        // question: an OPTIONAL MATCH's gives a row of nulls where none is left,
        // and a shortest path's decides which paths are looked at, where a
        // FILTER judges the shortest of them all.
        let shortest = matches!(
            out.last(),
            Some(Clause::Match { pattern, .. }) if pattern.paths.iter().any(|p| p.shortest.is_some())
        );
        if shortest {
            self.tall = self.tall.max(beside);
            return self.filtered(predicate, out);
        }
        if let Some(Clause::Match { optional: false, pattern, where_: where_ @ None }) = out.last_mut() {
            let terms = conjoined_terms(&pattern.paths);
            *where_ = Some(predicate);
            return self.conjoined(terms, beside);
        }
        self.tall = self.tall.max(beside);
        self.filtered(predicate, out)
    }

    /// `WITH * WHERE predicate`, after `out`.
    fn filtered(&mut self, predicate: Expr, out: &mut Vec<Clause>) -> Result<(), ParseError> {
        self.hold(STACK_PER_CLAUSE)?;
        out.push(Clause::With { proj: passing_on(true, Vec::new()), where_: Some(predicate) });
        Ok(())
    }

    // ── Names already given ─────────────────────────────────────────────

    /// The variables of the query being read after its clauses `out`, as far as
    /// the text of the query tells.
    fn declared(&self, out: &[Clause]) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        out.iter().for_each(|c| declare(c, &mut names));
        // Added last: no WITH of the body lets go of what its CALL lists.
        if let Body::Scoped(imports) = &self.body {
            names.extend(imports.iter().cloned());
        }
        names
    }

    /// Holds the LETs inside the expressions of a clause just read, those told
    /// since `told`, to the names around them: a subquery gives none of those
    /// another value. `began`: how many clauses stood in `out` before it. The
    /// names a pattern binds are there in its own WHERE; what a projection names
    /// is not there in its own expressions.
    pub(super) fn lets_inside(&mut self, out: &[Clause], began: usize, told: usize) -> Result<(), ParseError> {
        if self.inner_lets.len() <= told {
            return Ok(());
        }
        let binds = matches!(
            out.get(began),
            Some(Clause::Match { .. } | Clause::MatchPaths(_) | Clause::Search(_) | Clause::Named(_))
        );
        let around = if binds { out.len() } else { began };
        let declared = self.declared(&out[..around.min(out.len())]);
        if let Some((name, at)) = self.inner_lets[told..].iter().find(|(name, _)| declared.contains(name)) {
            return Err(already_declared(name, *at));
        }
        // A subquery inside a subquery has the names around both.
        if !self.body.sees_all_around() {
            self.inner_lets.truncate(told);
        }
        Ok(())
    }

    // ── INSERT's pattern ────────────────────────────────────────────────

    /// The paths of an INSERT, after its word.
    fn insert_body(&mut self) -> Result<Clause, ParseError> {
        let mut paths = Vec::new();
        loop {
            paths.push(self.insert_path()?);
            if !self.eat(&TokenKind::Comma) {
                return Ok(Clause::Create { pattern: Pattern { paths } });
            }
        }
    }

    fn insert_path(&mut self) -> Result<PathPattern, ParseError> {
        let var = if self.a_variable_is_at(0) && matches!(self.peek_at(1), TokenKind::Eq) {
            let name = self.variable_token("a path variable")?;
            self.bump();
            Some(name)
        } else {
            None
        };
        let start = self.insert_node()?;
        let mut hops = Vec::new();
        while matches!(self.peek(), TokenKind::Minus | TokenKind::ArrowLeft) {
            let rel = self.insert_relationship()?;
            hops.push((rel, self.insert_node()?));
        }
        Ok(PathPattern { var, shortest: None, start, hops })
    }

    /// `(n:A&B {k: v})`, each part of it left out or not; `IS` is another way to
    /// write the colon.
    fn insert_node(&mut self) -> Result<NodePattern, ParseError> {
        self.expect(&TokenKind::LParen, "`(` opening a node of INSERT")?;
        let place = self.at;
        let var = self.insert_variable()?;
        let mut labels = Vec::new();
        if self.eat(&TokenKind::Colon) || self.eat_kw("IS") {
            labels.push(self.insert_name("a label")?);
            while self.eat(&TokenKind::Amp) {
                labels.push(self.insert_name("a label")?);
            }
            if matches!(self.peek(), TokenKind::Colon | TokenKind::Pipe) {
                return self.refuse("`&` between the labels of INSERT, `(:A&B)` (CREATE reads a `:` between them)");
            }
        }
        let props = self.insert_props()?;
        self.no_word_for_a_name(place, "`)` closing a node of INSERT")?;
        self.expect(&TokenKind::RParen, "`)` closing a node of INSERT")?;
        Ok(NodePattern { var, labels, props })
    }

    /// `-[r:T {k: v}]->`, or its mirror: in brackets, with one type and one
    /// direction.
    fn insert_relationship(&mut self) -> Result<RelPattern, ParseError> {
        let from_the_right = self.eat(&TokenKind::ArrowLeft);
        if !from_the_right {
            self.expect(&TokenKind::Minus, "`-` or `<-` starting a relationship of INSERT")?;
        }
        self.expect(&TokenKind::LBracket, "`[`, then the type: INSERT names each relationship's")?;
        let var = self.insert_variable()?;
        if !(self.eat(&TokenKind::Colon) || self.eat_kw("IS")) {
            return self.refuse("`:` and the relationship's type in INSERT");
        }
        let types = vec![self.insert_name("a relationship type")?];
        if matches!(self.peek(), TokenKind::Pipe | TokenKind::Amp | TokenKind::Colon | TokenKind::Star) {
            return self.refuse("one type and no length on a relationship of INSERT");
        }
        let props = self.insert_props()?;
        self.expect(&TokenKind::RBracket, "`]` closing a relationship of INSERT")?;
        let to_the_right = self.eat(&TokenKind::ArrowRight);
        if from_the_right == to_the_right {
            return self.refuse("a relationship of INSERT to have one direction, `-[:T]->` or `<-[:T]-`");
        }
        if !to_the_right {
            self.expect(&TokenKind::Minus, "`-` closing a relationship of INSERT")?;
        }
        let dir = if to_the_right { RelDir::Out } else { RelDir::In };
        Ok(RelPattern { var, types, dir, props, length: None, each: None })
    }

    fn insert_variable(&mut self) -> Result<Option<String>, ParseError> {
        if !self.a_variable_is_at(0) {
            return Ok(None);
        }
        self.variable_token("a variable").map(Some)
    }

    /// A label or a type of INSERT: written out, never chosen as it runs.
    fn insert_name(&mut self, expected: &str) -> Result<String, ParseError> {
        if self.name_is_chosen() {
            return self.refuse("a name written out in INSERT (CREATE reads one chosen by `$( … )`)");
        }
        self.name_token(expected)
    }

    /// The properties INSERT gives: a map written out, or none.
    fn insert_props(&mut self) -> Result<Option<Expr>, ParseError> {
        if matches!(self.peek(), TokenKind::Param(_)) {
            return self.refuse("properties written out in INSERT, `{k: $k}` (CREATE takes a parameter for them all)");
        }
        let at = self.pos();
        match self.pattern_props(false)? {
            None => Ok(None),
            Some(map @ Expr::Map(_)) => Ok(Some(map)),
            Some(_) => Err(ParseError::Unexpected {
                expected: "properties written out in INSERT, `{k: v}`".into(),
                found: "another expression".into(),
                at,
            }),
        }
    }
}

/// Whether an `INSERT` before `next` and `after` begins the clause: a node, or a
/// path with a name, follows it.
pub(super) fn inserts(next: &TokenKind, after: &TokenKind) -> bool {
    matches!(next, TokenKind::LParen)
        || (matches!(next, TokenKind::Ident(_) | TokenKind::Keyword(_)) && matches!(after, TokenKind::Eq))
}

/// The projection that passes on every variable, where `all`, and `items`.
fn passing_on(all: bool, items: Vec<ProjItem>) -> Projection {
    Projection { distinct: false, star: all, items, order: Vec::new(), skip: None, limit: None }
}

fn already_declared(name: &str, at: usize) -> ParseError {
    ParseError::Unexpected {
        expected: format!("a new variable after LET (Variable `{name}` already declared)"),
        found: format!("`{name}`"),
        at,
    }
}

/// The names `clause` leaves for the clause after it, of `names` before it.
pub(super) fn declare(clause: &Clause, names: &mut BTreeSet<String>) {
    fn path(p: &PathPattern, names: &mut BTreeSet<String>) {
        names.extend(p.var.iter().chain(&p.start.var).cloned());
        for (r, n) in &p.hops {
            names.extend(r.var.iter().chain(&n.var).cloned());
        }
    }
    /// The names a projection gives its columns, where they can be referred to.
    fn columns(p: &Projection) -> impl Iterator<Item = String> + '_ {
        p.items.iter().filter_map(|i| match (&i.alias, &i.expr) {
            (Some(alias), _) => Some(alias.clone()),
            (None, Expr::Var(name)) => Some(name.clone()),
            _ => None,
        })
    }
    match clause {
        Clause::Match { pattern, .. } | Clause::Create { pattern } => {
            pattern.paths.iter().for_each(|p| path(p, names));
        }
        Clause::Merge { path: p, .. } => path(p, names),
        Clause::MatchPaths(m) => names.extend(m.binds().cloned()),
        Clause::Search(s) => names.extend(s.binds().cloned()),
        Clause::Named(n) => declare(&n.clause, names),
        Clause::Unwind { alias, .. } => {
            names.insert(alias.clone());
        }
        Clause::With { proj, .. } | Clause::Return { proj } => {
            if !proj.star {
                names.clear();
            }
            names.extend(columns(proj));
        }
        Clause::CallProcedure { yields, .. } => {
            names.extend(yields.iter().map(|(column, alias)| alias.as_ref().unwrap_or(column).clone()));
        }
        Clause::CallSubquery { query, batches, .. } => {
            for arm in query.arms() {
                if let Some(Clause::Return { proj }) = arm.clauses.last() {
                    names.extend(columns(proj));
                }
            }
            names.extend(batches.iter().filter_map(|b| b.status.clone()));
        }
        Clause::Set { .. }
        | Clause::Remove { .. }
        | Clause::Delete { .. }
        | Clause::Foreach { .. }
        | Clause::Use { .. }
        | Clause::Finish => {}
    }
}

/// The first aggregate `e` calls outside a subquery, if it calls one.
pub(super) fn aggregate_in(e: &Expr) -> Option<&str> {
    let mut found = None;
    outside_subqueries(e, &mut Vec::new(), &mut |told| {
        if let Told::Function(name) = told {
            if crate::eval::is_aggregate_fn(name) {
                found.get_or_insert(name);
            }
        }
    });
    found
}

/// Tells `tell` of each variable `e` reads and each function it calls. Not
/// those of a subquery or a pattern in it, which has names and rows of its own.
/// `own`: the variables the forms around `e` bind. It recurses as `e` nests,
/// which the parser's stack budget bounds.
pub(super) fn outside_subqueries<'e>(e: &'e Expr, own: &mut Vec<&'e str>, tell: &mut dyn FnMut(Told<'e>)) {
    match e {
        Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Param(_) => {}
        Expr::Var(name) => {
            if !own.contains(&name.as_str()) {
                tell(Told::Name(name));
            }
        }
        Expr::List(items) => items.iter().for_each(|x| outside_subqueries(x, own, tell)),
        Expr::Map(entries) => entries.iter().for_each(|(_, x)| outside_subqueries(x, own, tell)),
        Expr::Call { name, args, .. } => {
            tell(Told::Function(name));
            args.iter().for_each(|x| outside_subqueries(x, own, tell));
        }
        Expr::Prop(a, _) | Expr::Not(a) | Expr::Neg(a) => outside_subqueries(a, own, tell),
        Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => outside_subqueries(of, own, tell),
        Expr::Index(a, b)
        | Expr::Bin(_, a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::In(a, b) => {
            outside_subqueries(a, own, tell);
            outside_subqueries(b, own, tell);
        }
        Expr::Slice { of, from, to } => {
            outside_subqueries(of, own, tell);
            from.iter().chain(to).for_each(|x| outside_subqueries(x, own, tell));
        }
        Expr::Case { subject, arms, otherwise } => {
            subject.iter().chain(otherwise).for_each(|x| outside_subqueries(x, own, tell));
            for (when, then) in arms {
                outside_subqueries(when, own, tell);
                outside_subqueries(then, own, tell);
            }
        }
        Expr::ListComp { var, source, filter, map } => {
            outside_subqueries(source, own, tell);
            own.push(var);
            filter.iter().chain(map).for_each(|x| outside_subqueries(x, own, tell));
            own.pop();
        }
        Expr::ListPredicate { var, source, filter, .. } => {
            outside_subqueries(source, own, tell);
            own.push(var);
            outside_subqueries(filter, own, tell);
            own.pop();
        }
        Expr::Reduce { acc, init, var, source, step } => {
            outside_subqueries(init, own, tell);
            outside_subqueries(source, own, tell);
            own.push(acc);
            own.push(var);
            outside_subqueries(step, own, tell);
            own.pop();
            own.pop();
        }
        Expr::MapProjection { of, items } => {
            outside_subqueries(of, own, tell);
            for item in items {
                match item {
                    MapProjectionItem::Entry(_, x) => outside_subqueries(x, own, tell),
                    MapProjectionItem::Variable(name) => {
                        if !own.contains(&name.as_str()) {
                            tell(Told::Name(name));
                        }
                    }
                    MapProjectionItem::Property(_) | MapProjectionItem::AllProperties => {}
                }
            }
        }
        Expr::PatternPredicate(_)
        | Expr::PatternComp { .. }
        | Expr::ExistsSub(_)
        | Expr::CountSub(_)
        | Expr::RowsSub(_) => {}
    }
}
