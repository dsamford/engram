//! `shortestPath(..)` and `allShortestPaths(..)` as an expression:
//!
//! ```cypher
//! RETURN shortestPath((a)-[:R*]->(b)) AS p
//! RETURN size(allShortestPaths((a)-[:R*..5]-(b))) AS ways
//! ```
//!
//! IT IS NO NODE OF ITS OWN. Between two nodes the row has bound, the paths a `MATCH` of the
//! same pattern finds are what a pattern comprehension over it gathers, so it is written as
//! one, `p` a name no statement can write:
//!
//! ```cypher
//! CASE WHEN a IS NULL OR b IS NULL THEN null ELSE head([p = shortestPath((a)-[:R*]->(b)) | p]) END
//! CASE WHEN a IS NULL OR b IS NULL THEN null ELSE [p = allShortestPaths((a)-[:R*]->(b)) | p] END
//! ```
//!
//! So whatever walks an expression knows it already: the check of what a session may see,
//! that of encrypted properties, what a commit is held to, the statement's memory and its
//! stop. The search is the `MATCH`'s, as it is for the comprehension.
//!
//! The test for null is also what names both ends as READS of the row. A pattern binds a
//! name it doesn't find; an end that nothing binds is refused by its name through the test,
//! as any variable is.

use super::*;

/// The name of the path, one no statement can write. It is the same wherever the expression
/// stands, so that one written twice is one expression: an ORDER BY that repeats a grouping
/// key is told from it by comparing the two.
const PATH: &str = "\u{0}shortest";

/// The end `n` of a path as its statement names it: not by a name the parser gave it.
fn written(n: &NodePattern) -> Option<&String> {
    n.var.as_ref().filter(|v| !v.starts_with('\u{0}'))
}

impl Parser<'_> {
    /// `shortestPath(..)` or `allShortestPaths(..)` where an expression stands, its word next.
    pub(crate) fn shortest_path_expression(&mut self) -> Result<Expr, ParseError> {
        let at = self.at;
        let trial = self.mark();
        let mut path = self.path_pattern()?;
        let lifted = self.lifted.split_off(trial.lifted);
        // What is refused from here on is refused at its word.
        let after = std::mem::replace(&mut self.at, at);
        let [(_, end)] = path.hops.as_slice() else {
            return self.refuse("one relationship, of a length or of none, in shortestPath() outside a MATCH");
        };
        let (Some(from), Some(to)) = (written(&path.start), written(end)) else {
            return self.refuse("two nodes bound before it, each by its name, in shortestPath() outside a MATCH");
        };
        let is_null = |v: &String| Expr::IsNull { of: Box::new(Expr::Var(v.clone())), negated: false };
        let no_end = Expr::Or(Box::new(is_null(from)), Box::new(is_null(to)));
        self.at = after;
        let one = path.shortest == Some(Shortest::One);
        path.var = Some(PATH.to_string());
        let map = Box::new(Expr::Var(PATH.to_string()));
        // The comprehension's account, as `Parser::pattern_comprehension` keeps it. Its map
        // is a level.
        self.tall = self.tall.max(STACK_PER_EXPR_LEVEL);
        self.hold_matched_path(&path)?;
        self.conjoined(crate::stack::conjoined_terms([&path]) + lifted.len(), 0)?;
        self.close_nested(trial)?;
        self.link(0)?;
        // What an end asks of itself, `(b:A|B)` or `(b WHERE b.x > 1)`. The ends are the
        // row's, so it chooses among no paths: it holds for all of them or for none.
        let filter = Expr::join(lifted, Expr::And).map(Box::new);
        let mut found = Expr::PatternComp { path: Box::new(path), filter, map };
        if one {
            self.link(0)?;
            found = Expr::Call { name: "head".to_string(), distinct: false, args: vec![found], star: false };
        }
        self.link(0)?;
        Ok(Expr::Case { subject: None, arms: vec![(no_end, Expr::Null)], otherwise: Some(Box::new(found)) })
    }
}

impl Expr {
    /// The path of a `shortestPath(..)` or an `allShortestPaths(..)` written as an expression,
    /// where this is the form the parser writes one in, for what shows it to a reader. The
    /// path has a name of the parser's. `None` where an end asks more of itself than its
    /// labels and its map, which the path does not hold.
    pub fn as_shortest_path(&self) -> Option<&PathPattern> {
        let Expr::Case { subject: None, otherwise: Some(found), .. } = self else {
            return None;
        };
        let list = match found.as_ref() {
            Expr::Call { name, args, .. } if name == "head" => args.first()?,
            other => other,
        };
        match list {
            Expr::PatternComp { path, filter: None, .. }
                if path.shortest.is_some() && path.var.as_deref() == Some(PATH) =>
            {
                Some(path)
            }
            _ => None,
        }
    }
}
