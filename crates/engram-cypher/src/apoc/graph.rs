//! APOC's functions that read the graph, each written as the Cypher it stands for: what asks a session's rights, holds
//! an encrypted property to its mode and registers a read for its commit knows that form already, and none of them has
//! a road of its own.
//!
//! | call | is read as |
//! |---|---|
//! | `apoc.node.degree(n)` | `COUNT { (n)--() }` |
//! | `apoc.node.degree(n, 'A>\|<B')` | `COUNT { (n)-[:A]->() } + COUNT { (n)<-[:B]-() }` |
//! | `apoc.node.degree.in(n, 'A')`, `.out` | `COUNT { (n)<-[:A]-() }`, `COUNT { (n)-[:A]->() }` |
//! | `apoc.any.properties(x)` | `properties(x)` |
//! | `apoc.any.properties(x, keys)` | its entries of those names ([`ONLY`]) |
//! | `apoc.label.exists(n, 'L')` | `n:L` |
//! | `apoc.label.exists(n, $l)` | `$l IN labels(n)` |

use crate::ast::Expr;
use crate::stmt::{NodePattern, PathPattern, RelDir, RelPattern};

/// The internal function `ONLY(map, keys)`: the entries of `map` whose names `keys` lists; all of them where `keys` is
/// null. A name the map doesn't have is left out.
pub(crate) const ONLY: &str = "__only_entries";

/// The most parts of a degree's pattern: each is a count of its own.
const PARTS_MAX: usize = 64;

/// What a call of one of these functions is read as.
pub(crate) enum Read {
    /// This expression.
    As(Expr),
    /// The sum of the counts of these paths, each from a node bound outside.
    Counts(Vec<PathPattern>),
}

fn node(var: Option<String>) -> NodePattern {
    NodePattern { var, labels: Vec::new(), props: None }
}

fn hop(from: &str, types: Vec<String>, dir: RelDir) -> PathPattern {
    let rel = RelPattern { var: None, types, dir, props: None, length: None, each: None };
    PathPattern { var: None, shortest: None, start: node(Some(from.to_string())), hops: vec![(rel, node(None))] }
}

/// The parts of APOC's pattern of types and directions, `[<]TYPE[>]|…`: a type with neither arrow, or with both, is
/// counted either way, and an arrow alone is any type.
fn parts(from: &str, pattern: &str) -> Result<Vec<PathPattern>, &'static str> {
    let parts: Vec<&str> = pattern.split('|').map(str::trim).filter(|p| !p.is_empty()).collect();
    if parts.len() > PARTS_MAX {
        return Err("at most 64 relationship types in apoc.node.degree");
    }
    if parts.is_empty() {
        return Ok(vec![hop(from, Vec::new(), RelDir::Undirected)]);
    }
    Ok(parts
        .into_iter()
        .map(|p| {
            let (inward, p) = p.strip_prefix('<').map_or((false, p), |rest| (true, rest));
            let (outward, p) = p.strip_suffix('>').map_or((false, p), |rest| (true, rest));
            let dir = match (inward, outward) {
                (true, false) => RelDir::In,
                (false, true) => RelDir::Out,
                _ => RelDir::Undirected,
            };
            let types = if p.is_empty() { Vec::new() } else { vec![p.to_string()] };
            hop(from, types, dir)
        })
        .collect())
}

/// `name(args)` as it is read; `None` for a call of another function; what it takes, for a refusal, where it is given
/// something else.
pub(crate) fn read(name: &str, args: &mut Vec<Expr>) -> Result<Option<Read>, &'static str> {
    let call = |name: &str, args: Vec<Expr>| Expr::Call { name: name.to_string(), distinct: false, args, star: false };
    Ok(Some(match name {
        "apoc.node.degree" | "apoc.node.degree.in" | "apoc.node.degree.out" => {
            let (Some(Expr::Var(from)), 1 | 2) = (args.first(), args.len()) else {
                return Err("a variable that holds a node, and a string of relationship types, in apoc.node.degree: count any other by COUNT { (n)-[:T]->() }");
            };
            let types = match args.get(1) {
                None | Some(Expr::Null) => "",
                Some(Expr::Str(types)) => types,
                Some(_) => {
                    return Err("the relationship types written out in apoc.node.degree: the type of a value is chosen in a MATCH, by [:$(…)]");
                }
            };
            Read::Counts(match name {
                "apoc.node.degree" => parts(from, types)?,
                // One type, and the direction is the name's.
                other => {
                    let dir = if other.ends_with(".in") { RelDir::In } else { RelDir::Out };
                    vec![hop(from, if types.is_empty() { Vec::new() } else { vec![types.to_string()] }, dir)]
                }
            })
        }
        "apoc.any.properties" => {
            let keys = if args.len() == 2 { args.pop() } else { None };
            if args.len() != 1 {
                return Err("a node, a relationship or a map, and a list of names, in apoc.any.properties");
            }
            let all = call("properties", std::mem::take(args));
            Read::As(match keys {
                None | Some(Expr::Null) => all,
                Some(keys) => call(ONLY, vec![all, keys]),
            })
        }
        "apoc.label.exists" => {
            if args.len() != 2 {
                return Err("a node and the name of a label in apoc.label.exists");
            }
            let (label, of) = (args.pop().expect("two arguments"), args.pop().expect("two arguments"));
            Read::As(match label {
                Expr::Str(l) if !l.is_empty() => Expr::HasLabels { of: Box::new(of), labels: vec![l] },
                label => Expr::In(Box::new(label), Box::new(call("labels", vec![of]))),
            })
        }
        _ => return Ok(None),
    }))
}
