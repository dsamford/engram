//! What a part of a statement reads from outside its text, and how many
//! patterns it holds (ledger L-2428).
//!
//! The engine keeps memos per site of a statement: an EXISTS body, a
//! comprehension, a pattern and the WHERE asked over it. A site is what it
//! says, and what it says can name parameters: equal text under other
//! parameter values is another question. The engine also builds parameters
//! of its own inside one statement (an aggregate's value per group, a
//! filter's row invariants per row) and rewrites content to read them, so
//! the values a site reads are part of what it is. [`Reads`] names them.
//!
//! It also counts the path patterns it passes, which bounds how many sites
//! one statement can hold.
//!
//! Every node is matched whole, with no wildcard and no `..`, as
//! `cache/held.rs` matches them: a variant or a field added to the syntax
//! tree fails to build until it is read here. The walk recurses as the
//! statement nests, so the parser's stack budget bounds it as it bounds
//! every walk of what it accepts.

use std::collections::BTreeSet;

use crate::ast::{Expr, MapProjectionItem};
use crate::stmt::{
    Clause, MatchPaths, NamePlace, NamedClause, NodePattern, OrderItem, PathGroup, PathMatch, PathPattern, PathSelector, PathSight, PathStep,
    Pattern, ProjItem, Projection, Query, RelPattern, RemoveItem, RowsBody, Search, SearchFilter, SetItem,
    SingleQuery, SubqueryBody,
};

/// The parameters a part of a statement names, and the path patterns it
/// holds, gathered by walking each part given to it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reads {
    /// Every parameter named, by its name.
    pub params: BTreeSet<String>,
    /// Every path pattern passed: a MATCH's, a CREATE's, a MERGE's, a
    /// pattern predicate's, a comprehension's and a subquery's.
    pub paths: usize,
    /// Float literals that `==` cannot tell from another: a negative zero
    /// (equal to a zero) and a NaN (equal to nothing). The parser makes
    /// neither (a minus is [`Expr::Neg`], and digits never read as a NaN);
    /// a part of a statement compared by `==` must hold none.
    pub unequal_floats: usize,
}

impl Reads {
    /// What `q` reads.
    pub fn of_query(q: &Query) -> Reads {
        let mut r = Reads::default();
        r.query(q);
        r
    }

    /// Adds what a query reads.
    pub fn query(&mut self, q: &Query) {
        match q {
            Query::Single(s) => self.single(s),
            Query::Union { all: _, arms } => arms.iter().for_each(|a| self.single(a)),
        }
    }

    /// Adds what a single query reads.
    pub fn single(&mut self, q: &SingleQuery) {
        let SingleQuery { clauses } = q;
        clauses.iter().for_each(|c| self.clause(c));
    }

    /// Adds what a clause reads.
    pub fn clause(&mut self, c: &Clause) {
        match c {
            Clause::Match {
                optional: _,
                pattern,
                where_,
            } => {
                self.pattern(pattern);
                self.opt(where_.as_ref());
            }
            Clause::Unwind { expr, alias: _ } => self.expr(expr),
            Clause::With { proj, where_ } => {
                self.projection(proj);
                self.opt(where_.as_ref());
            }
            Clause::Return { proj } => self.projection(proj),
            Clause::Create { pattern } => self.pattern(pattern),
            Clause::Merge {
                path,
                on_create,
                on_match,
            } => {
                self.path(path);
                on_create.iter().chain(on_match).for_each(|i| self.set_item(i));
            }
            Clause::Set { items } => items.iter().for_each(|i| self.set_item(i)),
            Clause::Remove { items } => items.iter().for_each(|i| self.remove_item(i)),
            Clause::Delete { detach: _, exprs } => exprs.iter().for_each(|e| self.expr(e)),
            Clause::Foreach { var: _, source, updates } => {
                self.expr(source);
                updates.iter().for_each(|u| self.clause(u));
            }
            Clause::Use { namespace: _ } | Clause::Finish => {}
            Clause::CallSubquery {
                query,
                batches,
                imports: _,
                optional: _,
            } => {
                self.query(query);
                batches.iter().flat_map(|b| b.exprs()).for_each(|e| self.expr(e));
            }
            Clause::Search(s) => self.search(s),
            Clause::MatchPaths(m) => self.match_paths(m),
            Clause::Named(n) => {
                let NamedClause { clause, places, called: _ } = &**n;
                for NamePlace { at: _, which: _, name, nth: _ } in places {
                    self.expr(name);
                }
                self.clause(clause);
            }
            Clause::CallProcedure {
                name: _,
                args,
                yields: _,
                where_,
            } => {
                args.iter().for_each(|a| self.expr(a));
                self.opt(where_.as_ref());
            }
        }
    }

    fn search(&mut self, s: &Search) {
        let Search {
            optional: _,
            on_relationships: _,
            var: _,
            kind: _,
            index: _,
            query,
            filters,
            skip,
            limit,
            score: _,
            post,
        } = s;
        self.expr(query);
        for f in filters {
            let SearchFilter { prop: _, op: _, operand } = f;
            self.expr(operand);
        }
        self.opt(skip.as_ref());
        self.expr(limit);
        self.opt(post.as_ref());
    }

    fn set_item(&mut self, s: &SetItem) {
        match s {
            SetItem::Prop { base, key: _, value } => {
                self.expr(base);
                self.expr(value);
            }
            SetItem::Replace { var: _, value } | SetItem::Merge { var: _, value } => self.expr(value),
            SetItem::Labels { var: _, labels: _ } => {}
        }
    }

    fn remove_item(&mut self, r: &RemoveItem) {
        match r {
            RemoveItem::Prop { base, key: _ } => self.expr(base),
            RemoveItem::Labels { var: _, labels: _ } => {}
        }
    }

    fn projection(&mut self, p: &Projection) {
        let Projection {
            distinct: _,
            star: _,
            items,
            order,
            skip,
            limit,
        } = p;
        for i in items {
            let ProjItem { expr, alias: _, text: _ } = i;
            self.expr(expr);
        }
        for o in order {
            let OrderItem { expr, desc: _ } = o;
            self.expr(expr);
        }
        self.opt(skip.as_ref());
        self.opt(limit.as_ref());
    }

    /// Adds what a pattern reads.
    pub fn pattern(&mut self, p: &Pattern) {
        let Pattern { paths } = p;
        paths.iter().for_each(|x| self.path(x));
    }

    /// Adds what a path pattern reads, and counts it.
    pub fn path(&mut self, p: &PathPattern) {
        let PathPattern {
            var: _,
            shortest: _,
            start,
            hops,
        } = p;
        self.paths += 1;
        self.node(start);
        for (r, n) in hops {
            self.rel(r);
            self.node(n);
        }
    }

    fn match_paths(&mut self, m: &MatchPaths) {
        let MatchPaths {
            optional: _,
            paths,
            where_,
            seen,
        } = m;
        paths.iter().for_each(|p| self.path_match(p));
        self.opt(where_.as_ref());
        if let Some(PathSight { node, rel }) = seen {
            node.iter().chain(rel).for_each(|(_, e)| self.expr(e));
        }
    }

    fn path_match(&mut self, p: &PathMatch) {
        let PathMatch {
            var: _,
            selector,
            mode: _,
            start,
            steps,
            where_,
        } = p;
        self.paths += 1;
        match selector {
            Some(PathSelector::Paths(k) | PathSelector::Lengths(k)) => self.expr(k),
            None => {}
        }
        self.node(start);
        for (step, node) in steps {
            match step {
                PathStep::Hop(r) => self.rel(r),
                PathStep::Group(g) => self.path_group(g),
            }
            self.node(node);
        }
        self.opt(where_.as_ref());
    }

    fn path_group(&mut self, g: &PathGroup) {
        let PathGroup {
            start,
            hops,
            min: _,
            max: _,
            where_,
        } = g;
        self.node(start);
        for (r, n) in hops {
            self.rel(r);
            self.node(n);
        }
        self.opt(where_.as_ref());
    }

    fn node(&mut self, n: &NodePattern) {
        let NodePattern { var: _, labels: _, props } = n;
        self.opt(props.as_ref());
    }

    fn rel(&mut self, r: &RelPattern) {
        let RelPattern {
            var: _,
            types: _,
            dir: _,
            props,
            length: _,
            each,
        } = r;
        self.opt(props.as_ref());
        if let Some((_, e)) = each {
            self.expr(e);
        }
    }

    /// Adds what a subquery body reads.
    pub fn subquery(&mut self, b: &SubqueryBody) {
        match b {
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                self.pattern(pattern);
                self.opt(where_.as_ref());
            }
            SubqueryBody::Query(q) => self.single(q),
        }
    }

    /// Adds what an expression reads, if there is one.
    pub fn opt(&mut self, e: Option<&Expr>) {
        if let Some(e) = e {
            self.expr(e);
        }
    }

    /// Adds what an expression reads.
    pub fn expr(&mut self, e: &Expr) {
        match e {
            Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Str(_) | Expr::Var(_) => {}
            Expr::Float(f) => {
                if f.is_nan() || (*f == 0.0 && f.is_sign_negative()) {
                    self.unequal_floats += 1;
                }
            }
            Expr::Param(name) => {
                self.params.insert(name.clone());
            }
            Expr::List(items) => items.iter().for_each(|x| self.expr(x)),
            Expr::Map(entries) => entries.iter().for_each(|(_, x)| self.expr(x)),
            Expr::Prop(of, _) => self.expr(of),
            Expr::Index(a, b) | Expr::In(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Bin(_, a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Slice { of, from, to } => {
                self.expr(of);
                self.opt(from.as_deref());
                self.opt(to.as_deref());
            }
            Expr::Not(a) | Expr::Neg(a) => self.expr(a),
            Expr::IsNull { of, negated: _ } => self.expr(of),
            Expr::Call {
                name: _,
                distinct: _,
                args,
                star: _,
            } => args.iter().for_each(|x| self.expr(x)),
            Expr::Case {
                subject,
                arms,
                otherwise,
            } => {
                self.opt(subject.as_deref());
                for (w, t) in arms {
                    self.expr(w);
                    self.expr(t);
                }
                self.opt(otherwise.as_deref());
            }
            Expr::ListComp {
                var: _,
                source,
                filter,
                map,
            } => {
                self.expr(source);
                self.opt(filter.as_deref());
                self.opt(map.as_deref());
            }
            Expr::Reduce {
                acc: _,
                init,
                var: _,
                source,
                step,
            } => {
                self.expr(init);
                self.expr(source);
                self.expr(step);
            }
            Expr::HasLabels { of, labels: _ } => self.expr(of),
            Expr::PatternPredicate(p) => self.path(p),
            Expr::ListPredicate {
                kind: _,
                var: _,
                source,
                filter,
            } => {
                self.expr(source);
                self.expr(filter);
            }
            Expr::MapProjection { of, items } => {
                self.expr(of);
                for i in items {
                    match i {
                        MapProjectionItem::Property(_)
                        | MapProjectionItem::Variable(_)
                        | MapProjectionItem::AllProperties => {}
                        MapProjectionItem::Entry(_, v) => self.expr(v),
                    }
                }
            }
            Expr::ExistsSub(b) | Expr::CountSub(b) => self.subquery(b),
            Expr::RowsSub(b) => {
                let RowsBody { gives: _, query } = &**b;
                self.query(query);
            }
            Expr::PatternComp { path, filter, map } => {
                self.path(path);
                self.opt(filter.as_deref());
                self.expr(map);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Reads;
    use crate::ast::Expr;

    fn reads(text: &str) -> Reads {
        let q = crate::parse_statement(text).expect("parses");
        Reads::of_query(&q)
    }

    #[test]
    fn names_every_parameter_once_wherever_it_is_read() {
        let r = reads(
            "MATCH (a:Harbor {name: $h})-[:FERRY]->(b) WHERE b.k > $k AND EXISTS { (b)-->(:Isle {id: $i}) } \
             WITH a, [(a)-->(c) WHERE c.v = $v | c.w + $w] AS cs \
             CALL { WITH a MATCH (a)<--(d) WHERE d.k = $k RETURN d } \
             RETURN cs, d SKIP $s LIMIT $l",
        );
        let want: Vec<&str> = vec!["h", "i", "k", "l", "s", "v", "w"];
        assert_eq!(r.params.iter().map(String::as_str).collect::<Vec<_>>(), want);
    }

    #[test]
    fn counts_every_path_pattern_in_every_place_it_can_stand() {
        // the MATCH's two, the EXISTS body's, the predicate's, the
        // comprehension's, the CALL body's, the MERGE's and the UNION arm's
        let r = reads(
            "MATCH (a)-->(b), (c) WHERE EXISTS { (b)-->(:Isle) } AND (a)-->(c) \
             WITH a, [(a)-->(x) | x] AS xs \
             CALL { WITH a MATCH (a)<--(d) RETURN d } \
             MERGE (a)-[:SEEN]->(:Log) \
             RETURN 1 AS one \
             UNION MATCH (z) RETURN 2 AS one",
        );
        assert_eq!(r.paths, 8);
    }

    #[test]
    fn a_statement_with_no_pattern_and_no_parameter_reads_nothing() {
        assert_eq!(reads("RETURN 1 + 2 AS three"), Reads::default());
    }

    /// What `==` cannot tell apart is counted, and the parser writes none of
    /// it: a minus is a negation of a zero, and no digits read as a NaN or
    /// an infinity.
    #[test]
    fn counts_the_floats_equality_cannot_tell_apart_and_the_parser_writes_none() {
        assert_eq!(reads("RETURN -0.0 AS z, 0.0 AS o").unequal_floats, 0);
        assert!(crate::parse_statement("RETURN 1e999 AS big").is_err(), "an infinite literal parsed");
        let mut r = Reads::default();
        r.expr(&Expr::Float(-0.0));
        r.expr(&Expr::Float(f64::NAN));
        r.expr(&Expr::Float(0.0));
        assert_eq!(r.unequal_floats, 2);
    }
}
