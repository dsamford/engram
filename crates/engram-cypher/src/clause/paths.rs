//! Patterns that repeat a part of themselves in brackets, and patterns that choose
//! among their paths:
//!
//! ```cypher
//! MATCH (a) ((x)-[r:R]->(y) WHERE x.v < y.v){2,5} (b)
//! MATCH p = SHORTEST 2 (a)-[:R]->+(b)
//! MATCH p = ALL SHORTEST ((a)-[:R]->+(b) WHERE length(p) > 1)
//! ```
//!
//! and those that say what may recur in a path ([`super::path_modes`]).
//!
//! A `MATCH` that holds any of these is read here and nowhere else. Which one it is, is told
//! from its tokens before any of it is read ([`Parser::repeats_or_chooses`]), by marks
//! no other pattern has: a bracket where a node's name would stand, a word where a
//! pattern would begin. So every other `MATCH` is read as if this were not here.
//!
//! What needs no clause of its own gets none. `(()-[r:R]->()){2,4}` is
//! `-[r:R]->{2,4}`, a relationship of a length, and a `MATCH` left with nothing else is a
//! [`Clause::Match`].

use super::path_modes::Said;
use super::*;
use crate::stmt::{MatchPaths, PathGroup, PathMatch, PathMode, PathSelector, PathStep};

/// Words that begin a selector or say how relationships may repeat; none is reserved,
/// and each is a name wherever a name can stand.
const WORDS: [&str; 8] = ["SHORTEST", "ANY", "DIFFERENT", "REPEATABLE", "WALK", "TRAIL", "ACYCLIC", "SIMPLE"];

/// A node that says nothing: where a repeated part begins or ends a path, or meets
/// another.
fn nothing() -> NodePattern {
    NodePattern { var: None, labels: Vec::new(), props: None }
}

fn says_nothing(n: &NodePattern) -> bool {
    n.var.is_none() && n.labels.is_empty() && n.props.is_none()
}

impl Parser<'_> {
    /// Whether the pattern that begins here repeats a part in brackets, chooses among its
    /// paths, or says how its relationships may repeat.
    ///
    /// One walk over the pattern's own tokens, past everything in brackets, that ends
    /// where the pattern does.
    pub(super) fn repeats_or_chooses(&self) -> bool {
        let (mut at, mut depth) = (0usize, 0usize);
        loop {
            match self.peek_at(at) {
                TokenKind::Eof => return false,
                TokenKind::LParen if depth == 0 && self.opens_a_part(at) => return true,
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                _ if depth > 0 => {}
                // The path's name, which may be a word of the language: `end = SHORTEST 1 …`.
                _ if self.a_variable_is_at(at) && matches!(self.peek_at(at + 1), TokenKind::Eq) => {}
                // Its own brackets hold a node's.
                TokenKind::Keyword("SHORTESTPATH" | "ALLSHORTESTPATHS") => {
                    if matches!(self.peek_at(at + 1), TokenKind::LParen) {
                        at += 1;
                        depth += 1;
                    }
                }
                TokenKind::Keyword("ALL") => return true,
                TokenKind::Keyword(_) => return false,
                TokenKind::Ident(word) => return WORDS.iter().any(|w| word.eq_ignore_ascii_case(w)),
                _ => {}
            }
            at += 1;
        }
    }

    /// Whether the `(` that stands `n` tokens ahead opens a part of a path and not a node:
    /// a bracket is next, or a path's name.
    fn opens_a_part(&self, n: usize) -> bool {
        matches!(self.peek_at(n), TokenKind::LParen)
            && match self.peek_at(n + 1) {
                TokenKind::LParen => true,
                _ => self.a_variable_is_at(n + 1) && matches!(self.peek_at(n + 2), TokenKind::Eq),
            }
    }

    /// Whether the bracket that is next closes before a quantifier.
    fn is_repeated(&self) -> bool {
        let (mut at, mut depth) = (0usize, 0usize);
        loop {
            match self.peek_at(at) {
                TokenKind::Eof => return false,
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return matches!(self.peek_at(at + 1), TokenKind::Plus | TokenKind::Star | TokenKind::LBrace);
                    }
                }
                _ => {}
            }
            at += 1;
        }
    }

    /// The body of such a `MATCH`, after the word: its paths, its hints and its WHERE.
    pub(super) fn paths_body(&mut self, optional: bool) -> Result<Clause, ParseError> {
        let beside = std::mem::take(&mut self.tall);
        let mut said = self.how_relationships_repeat()?;
        let mut paths = vec![self.path_match(&mut said)?];
        while self.eat(&TokenKind::Comma) {
            paths.push(self.path_match(&mut said)?);
        }
        if paths.len() > 1 && paths.iter().any(|p| p.selector.is_some()) {
            return self.refuse("one path in a MATCH that chooses among paths (SHORTEST, ANY)");
        }
        let flat = flat(&paths);
        self.hold_matched(&flat)?;
        let hinted_from = self.hints.len();
        while self.eat_kw("USING") {
            self.hint(&flat)?;
        }
        let hinted_to = self.hints.len();
        let where_ = if self.eat_kw("WHERE") { Some(self.condition()?) } else { None };
        if let Some(w) = where_.as_ref() {
            self.hints_labelled_by_where(hinted_from..hinted_to, &flat, w);
        }
        let conditions = paths.iter().map(|p| usize::from(p.where_.is_some())).sum::<usize>();
        self.conjoined(crate::stack::conjoined_terms(&flat.paths) + conditions, beside)?;
        // A MATCH is taken everywhere for one whose relationships differ, so a path with
        // another rule is none.
        let as_ever = |p: &PathMatch| p.selector.is_none() && p.mode == PathMode::Trail;
        let plain = |p: &PathMatch| as_ever(p) && p.steps.iter().all(|(s, _)| matches!(s, PathStep::Hop(_)));
        if !paths.iter().all(plain) {
            return Ok(Clause::MatchPaths(Box::new(MatchPaths { optional, paths, where_, seen: None })));
        }
        // Nothing chooses, so a path's own condition is one of the clause's.
        let mut conditions = Vec::new();
        let mut pattern = Pattern { paths: Vec::with_capacity(paths.len()) };
        for p in paths {
            conditions.extend(p.where_);
            let hop = |(step, node): (PathStep, NodePattern)| match step {
                PathStep::Hop(rel) => Some((rel, node)),
                PathStep::Group(_) => None,
            };
            let hops = p.steps.into_iter().filter_map(hop).collect();
            pattern.paths.push(PathPattern { var: p.var, shortest: None, start: p.start, hops });
        }
        let where_ = Expr::join(conditions.into_iter().chain(where_), Expr::And);
        Ok(Clause::Match { optional, pattern, where_ })
    }

    pub(super) fn one_of(&mut self, words: &[&str]) -> bool {
        let is = words.iter().any(|w| self.ident_is(w));
        if is {
            self.bump();
        }
        is
    }

    /// A condition, its own estimate apart from what was read before it.
    fn condition(&mut self) -> Result<Expr, ParseError> {
        let beside = std::mem::take(&mut self.tall);
        let condition = self.expr()?;
        self.tall = self.tall.max(beside);
        Ok(condition)
    }

    /// `conditions` as one, the levels that join them reckoned over the tallest.
    fn joined(&mut self, conditions: Vec<Expr>) -> Result<Option<Expr>, ParseError> {
        let levels = conditions.len().next_power_of_two().trailing_zeros();
        self.tall = self.tall.saturating_add(levels.saturating_mul(STACK_PER_EXPR_LEVEL));
        self.within_stack()?;
        Ok(Expr::join(conditions, Expr::And))
    }

    /// `[p =] [selector] [mode] path`, the path in brackets of its own where it has a
    /// condition.
    fn path_match(&mut self, said: &mut Said) -> Result<PathMatch, ParseError> {
        let var = if self.a_variable_is_at(0) && matches!(self.peek_at(1), TokenKind::Eq) {
            let v = self.variable_token("a path variable")?;
            self.bump(); // =
            Some(v)
        } else {
            None
        };
        let (selector, word) = self.selector(said)?;
        let star = said.takes_a_star(word);
        let mut path = if self.opens_a_part(0) && !self.is_repeated() {
            self.bump(); // (
            self.no_name_in_brackets()?;
            let mut inner = self.path_steps(star)?;
            if self.eat_kw("WHERE") {
                let asked = self.condition()?;
                inner.where_ = Expr::join(inner.where_.take().into_iter().chain([asked]), Expr::And);
            }
            self.expect(&TokenKind::RParen, "`)` closing the brackets around a path")?;
            if matches!(self.peek(), TokenKind::LParen | TokenKind::Minus | TokenKind::ArrowLeft) {
                return self.refuse("a quantifier (`{2,5}`, `+` or `*`) after a part in brackets that a path goes on from");
            }
            inner
        } else {
            self.path_steps(star)?
        };
        path.var = var;
        path.selector = selector;
        path.mode = said.mode(word);
        self.has_an_end(&path)?;
        Ok(path)
    }

    fn no_name_in_brackets(&mut self) -> Result<(), ParseError> {
        if self.a_variable_is_at(0) && matches!(self.peek_at(1), TokenKind::Eq) {
            return self.refuse("a path's name before the whole of it (`MATCH p = …`), none inside its brackets");
        }
        Ok(())
    }

    /// `SHORTEST k [GROUPS]`, `ALL SHORTEST`, `ANY [SHORTEST | k]` or `ALL`, which takes
    /// every path as no selector does; and the path mode, after the count or alone. `PATH`,
    /// `PATHS` are filler words.
    fn selector(&mut self, said: &mut Said) -> Result<(Option<PathSelector>, Option<&'static str>), ParseError> {
        let one = || Expr::Int(1);
        let filler = |p: &mut Self| p.one_of(&["PATH", "PATHS"]);
        let word;
        let selector = if self.ident_is("SHORTEST") {
            self.bump();
            let count = self.path_count()?;
            word = self.path_mode(said)?;
            filler(self);
            match (self.one_of(&["GROUP", "GROUPS"]), count) {
                (true, count) => Some(PathSelector::Lengths(count.unwrap_or_else(one))),
                (false, Some(count)) => Some(PathSelector::Paths(count)),
                (false, None) => return self.refuse("how many paths after SHORTEST (`SHORTEST 1`, `SHORTEST $k`)"),
            }
        } else if self.eat_kw("ALL") {
            let shortest = self.one_of(&["SHORTEST"]);
            word = self.path_mode(said)?;
            filler(self);
            shortest.then(|| PathSelector::Lengths(one()))
        } else if self.ident_is("ANY") {
            self.bump();
            let count = if self.one_of(&["SHORTEST"]) { None } else { self.path_count()? };
            word = self.path_mode(said)?;
            filler(self);
            Some(PathSelector::Paths(count.unwrap_or_else(one)))
        } else {
            word = self.path_mode(said)?;
            if word.is_some() {
                filler(self);
            }
            None
        };
        Ok((selector, word))
    }

    /// How many: a number above 0, or a parameter, which is held to one as it runs.
    fn path_count(&mut self) -> Result<Option<Expr>, ParseError> {
        let count = match self.peek() {
            TokenKind::Int(0) => return self.refuse("a number of paths above 0"),
            TokenKind::Int(v) => Expr::Int(*v),
            TokenKind::Param(name) => Expr::Param(name.clone()),
            _ => return Ok(None),
        };
        self.bump();
        Ok(Some(count))
    }

    /// A node, then relationships and repeated parts, each to the node after it. Where a
    /// repeated part begins or ends the path, or meets another, no node is written, and one
    /// that says nothing stands there. `star`: a relationship may have a `*` inside it.
    fn path_steps(&mut self, star: bool) -> Result<PathMatch, ParseError> {
        if matches!(self.peek(), TokenKind::Keyword("SHORTESTPATH" | "ALLSHORTESTPATHS")) {
            return self.refuse(
                "no shortestPath() in a MATCH that repeats a part or chooses among paths (SHORTEST 1 and ALL SHORTEST say it)",
            );
        }
        const BETWEEN: &str = "a node between a relationship and a repeated part";
        let from = self.lifted.len();
        let begins_with_a_part = self.opens_a_part(0);
        let start = if begins_with_a_part { nothing() } else { self.node_pattern(PatternUse::Match)? };
        let mut steps: Vec<(PathStep, NodePattern)> = Vec::new();
        let mut on_a_node = !begins_with_a_part;
        loop {
            if self.opens_a_part(0) {
                let part = self.repeated_part()?;
                steps.push((part, nothing()));
                on_a_node = false;
            } else if matches!(self.peek(), TokenKind::Minus | TokenKind::ArrowLeft) {
                if !on_a_node {
                    return self.refuse(BETWEEN);
                }
                let step = self.path_hop(star)?;
                if self.opens_a_part(0) {
                    return self.refuse(BETWEEN);
                }
                steps.push((step, self.node_pattern(PatternUse::Match)?));
            } else if matches!(self.peek(), TokenKind::LParen) {
                if on_a_node {
                    return self.refuse("a relationship or a repeated part between two nodes");
                }
                let node = self.node_pattern(PatternUse::Match)?;
                if let Some((_, end)) = steps.last_mut() {
                    *end = node;
                }
                on_a_node = true;
            } else {
                break;
            }
        }
        // What its nodes and relationships ask of themselves decides which paths there are.
        let asked = self.lifted.split_off(from);
        let where_ = self.joined(asked)?;
        Ok(PathMatch { var: None, selector: None, mode: PathMode::Trail, start, steps, where_ })
    }

    /// A relationship outside a repeated part. One with a quantifier and a condition of its
    /// own is a part of that relationship alone, whose condition each is asked as it is
    /// walked.
    fn path_hop(&mut self, star: bool) -> Result<PathStep, ParseError> {
        let from = self.lifted.len();
        let beside = std::mem::take(&mut self.tall);
        let mut rel = self.rel_pattern(PatternUse::Match)?;
        if !star && rel.length.is_some() {
            return self.refuse(
                "a quantifier after the relationship (`-[:R]->{1,3}`), not a `*` inside it, beside a path mode or \
                 REPEATABLE ELEMENTS",
            );
        }
        let length = self.quantifier(PatternUse::Match)?;
        self.tall = self.tall.max(beside);
        let Some(length) = length else {
            return Ok(PathStep::Hop(rel));
        };
        if rel.length.is_some() {
            return self.refuse("a quantifier after the relationship or a `*` inside it, not both");
        }
        let asked = self.lifted.split_off(from);
        let Some(asked) = self.joined(asked)? else {
            rel.length = Some(length);
            return Ok(PathStep::Hop(rel));
        };
        Ok(PathStep::Group(Box::new(PathGroup {
            start: nothing(),
            hops: vec![(rel, nothing())],
            min: length.min.unwrap_or(0),
            max: length.max,
            where_: Some(asked),
        })))
    }

    /// `((x)-[r:R]->(y) WHERE …){2,5}`: one relationship at least, each of them once a
    /// repetition.
    fn repeated_part(&mut self) -> Result<PathStep, ParseError> {
        const IN_A_PART: &str = "no repeated part inside a repeated part";
        self.bump(); // (
        self.no_name_in_brackets()?;
        if self.opens_a_part(0) {
            return self.refuse(IN_A_PART);
        }
        let from = self.lifted.len();
        let start = self.node_pattern(PatternUse::Match)?;
        let mut hops: Vec<(RelPattern, NodePattern)> = Vec::new();
        while matches!(self.peek(), TokenKind::Minus | TokenKind::ArrowLeft) {
            let beside = std::mem::take(&mut self.tall);
            let rel = self.rel_pattern(PatternUse::Match)?;
            if rel.length.is_some() || self.quantifier(PatternUse::Match)?.is_some() {
                return self.refuse("relationships without a `*` or a quantifier of their own inside a repeated part");
            }
            self.tall = self.tall.max(beside);
            if self.opens_a_part(0) {
                return self.refuse(IN_A_PART);
            }
            hops.push((rel, self.node_pattern(PatternUse::Match)?));
        }
        if self.opens_a_part(0) {
            return self.refuse(IN_A_PART);
        }
        if matches!(self.peek(), TokenKind::LParen) {
            return self.refuse("a relationship between two nodes");
        }
        if hops.is_empty() {
            return self.refuse("a relationship inside a repeated part");
        }
        let asked = if self.eat_kw("WHERE") { Some(self.condition()?) } else { None };
        self.expect(&TokenKind::RParen, "`)` closing a repeated part")?;
        let Some(length) = self.quantifier(PatternUse::Match)? else {
            return self.refuse("a quantifier (`{2,5}`, `+` or `*`) after a part in brackets that a path goes on from");
        };
        let mut all = self.lifted.split_off(from);
        all.extend(asked);
        let where_ = self.joined(all)?;
        if where_.is_none() && says_nothing(&start) {
            if let [(rel, end)] = hops.as_slice() {
                if says_nothing(end) {
                    return Ok(PathStep::Hop(RelPattern { length: Some(length), ..rel.clone() }));
                }
            }
        }
        Ok(PathStep::Group(Box::new(PathGroup {
            start,
            hops,
            min: length.min.unwrap_or(0),
            max: length.max,
            where_,
        })))
    }
}

/// `paths` as patterns of nodes and relationships alone: what a hint may name in them, and
/// what the stack is reckoned by, a repeated part by its hops and one more at each end.
fn flat(paths: &[PathMatch]) -> Pattern {
    let bare = || RelPattern {
        var: None,
        types: Vec::new(),
        dir: RelDir::Undirected,
        props: None,
        length: None,
        each: None,
    };
    let one = |p: &PathMatch| {
        let mut hops: Vec<(RelPattern, NodePattern)> = Vec::new();
        for (step, node) in &p.steps {
            match step {
                PathStep::Hop(rel) => hops.push((rel.clone(), node.clone())),
                PathStep::Group(g) => {
                    hops.push((bare(), g.start.clone()));
                    hops.extend(g.hops.iter().cloned());
                    hops.push((bare(), node.clone()));
                }
            }
        }
        PathPattern { var: p.var.clone(), shortest: None, start: p.start.clone(), hops }
    };
    Pattern { paths: paths.iter().map(one).collect() }
}
