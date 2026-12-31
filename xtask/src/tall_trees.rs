//! `cargo xtask hygiene`'s rule that no pass builds a tree as deep as a
//! statement is long.
//!
//! Whatever walks an expression goes a frame down for each level of it, and
//! the parser reckons a statement's height before it builds one. A pass has
//! no such account: one that takes a chain apart and folds its operands back
//! together makes a level for each, however shallow the tree was that it
//! took apart. `Expr::join` builds the same chain as shallow as its operands
//! can stand, so a pass joins through it. In the engine's and the parser's
//! sources this rule finds an `Expr::And`, `Expr::Or`, `Expr::Xor` or
//! `Expr::Bin` built over what was built before it:
//!
//! - in what is handed to `reduce`, `fold`, `rfold`, `try_reduce` or
//!   `try_fold`;
//! - assigned to a name that it reads, in a loop the name was bound before.
//!
//! [`CHARGED`] lists those that are charged a level each as they are built.
//! A chain grown by a function called in a loop, or by a call to itself, is
//! not found.
//!
//! And a reply's depth is a client's alone: `of_a_reply` is asked for only in
//! [`READS_REPLIES`], so what a client sends is read no deeper than it was.

use std::fs;
use std::path::Path;

/// Where statements are parsed, planned and run.
const DIRS: [&str; 2] = ["crates/engram-graph/src", "crates/engram-cypher/src"];

/// The folds that stay: the file, how many, and why.
const CHARGED: &[(&str, usize, &str)] = &[(
    "crates/engram-cypher/src/parser.rs",
    1,
    "`Parser::fold` keeps a short arithmetic chain as written, at most `CHAIN_SPINE_MAX` operators, each charged",
)];

/// What reads a server's replies as deep as they come: the driver. The embedded
/// library is sent none that is deep, and reads on its caller's stack.
const READS_REPLIES: [&str; 1] = ["crates/engram-bolt/src/client.rs"];

/// Where the decoder is, which defines it.
const DECODER: &str = "crates/engram-bolt/src/packstream.rs";

const FOLDS: [&str; 5] = ["reduce", "fold", "rfold", "try_reduce", "try_fold"];
const NODES: [&str; 4] = ["And", "Or", "Xor", "Bin"];

/// The rule over the tree at `root`: what it finds wrong goes to `findings`,
/// and what it read is said.
pub(crate) fn joined_shallow(root: &Path, findings: &mut Vec<String>) -> String {
    let found = left_folds(FIXTURE);
    if found != FOUND_IN_FIXTURE {
        findings.push(format!(
            "the tall-tree rule found {found:?} in its fixture, where chains are folded on lines {FOUND_IN_FIXTURE:?}: \
             it would certify nothing"
        ));
    }
    let (mut scanned, mut charged) = (0usize, 0usize);
    for dir in DIRS {
        for (rel, text) in sources(root, dir) {
            scanned += 1;
            let lines = left_folds(&text);
            let allowed = CHARGED.iter().find(|(file, ..)| *file == rel).map_or(0, |(_, n, _)| *n);
            if lines.len() > allowed {
                findings.push(format!(
                    "{rel} builds a chain of And, Or, Xor or Bin a level for each operand at line(s) {lines:?}, past \
                     the {allowed} it may: join the operands with `Expr::join`, which builds them shallow in the \
                     same order"
                ));
            }
            charged += lines.len().min(allowed);
        }
    }
    if scanned == 0 {
        findings.push(format!("{DIRS:?} hold no source the tall-tree rule reads: it is checking nothing"));
    }
    for (file, n, _) in CHARGED {
        let held = fs::read_to_string(root.join(file)).map_or(0, |t| left_folds(&t).len());
        if held < *n {
            findings
                .push(format!("{file} holds {held} of the {n} chains the tall-tree rule lets it: take the rest off"));
        }
    }
    let mut replies = 0usize;
    for (rel, text) in sources(root, "crates") {
        if rel == DECODER || !rel.contains("/src/") {
            continue;
        }
        let asks = crate::hygiene::code_tokens(&text).iter().filter(|(_, t)| t == "of_a_reply").count();
        if asks > 0 && !READS_REPLIES.contains(&rel.as_str()) {
            findings.push(format!(
                "{rel} reads to a reply's depth: only what a server answered is, in {READS_REPLIES:?}, and what a \
                 client sends is read to `MAX_DEPTH`"
            ));
        }
        replies += asks;
    }
    format!("tall trees: {scanned} source file(s), {charged} charged fold(s), {replies} reader(s) of replies")
}

/// Every Rust source under `dir`, by its path from `root`.
fn sources(root: &Path, dir: &str) -> Vec<(String, String)> {
    let mut files = Vec::new();
    crate::rust_files(&root.join(dir), &mut files);
    files
        .iter()
        .filter_map(|f| {
            let rel = f.strip_prefix(root).unwrap_or(f).to_string_lossy().replace('\\', "/");
            fs::read_to_string(f).ok().map(|text| (rel, text))
        })
        .collect()
}

/// The brackets of a source's tokens: the one each token stands in, and where
/// each closes.
struct Brackets {
    around: Vec<Option<usize>>,
    closes: Vec<usize>,
}

impl Brackets {
    fn of(tokens: &[(usize, String)]) -> Brackets {
        let mut open: Vec<usize> = Vec::new();
        let mut b = Brackets { around: vec![None; tokens.len()], closes: vec![tokens.len(); tokens.len()] };
        for (i, (_, t)) in tokens.iter().enumerate() {
            if matches!(t.as_str(), ")" | "]" | "}") {
                if let Some(o) = open.pop() {
                    b.closes[o] = i;
                }
            }
            b.around[i] = open.last().copied();
            if matches!(t.as_str(), "(" | "[" | "{") {
                open.push(i);
            }
        }
        b
    }

    /// The brackets `i` stands in, the innermost first.
    fn outward(&self, i: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(self.around[i], |o| self.around[*o])
    }
}

/// The lines of `text`, outside its tests, where a chain is built over what
/// was built before it.
fn left_folds(text: &str) -> Vec<usize> {
    let tokens = crate::hygiene::code_tokens(text);
    let at = |i: usize| tokens.get(i).map_or("", |(_, t)| t.as_str());
    let brackets = Brackets::of(&tokens);
    let mut out = Vec::new();
    for k in 0..tokens.len() {
        if at(k) != "Expr" || at(k + 1) != "::" || !NODES.contains(&at(k + 2)) || at(k + 3) != "(" {
            continue;
        }
        // A node that is built boxes its operands; a pattern names them.
        if !(k + 4..brackets.closes[k + 3]).any(|i| at(i) == "Box") {
            continue;
        }
        let folded =
            brackets.outward(k).any(|o| o >= 2 && at(o) == "(" && FOLDS.contains(&at(o - 1)) && at(o - 2) == ".");
        if folded || grows_in_a_loop(&tokens, &brackets, k) {
            out.push(tokens[k].0);
        }
    }
    out
}

/// Whether the node at `k` is assigned, in a loop, to a name it is built from
/// and that was bound before the loop.
fn grows_in_a_loop(tokens: &[(usize, String)], brackets: &Brackets, k: usize) -> bool {
    let at = |i: usize| tokens.get(i).map_or("", |(_, t)| t.as_str());
    let named = |t: &str| t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    let mut i = k;
    while i > 0 && at(i) != "fn" {
        i -= 1;
        let assigned = named(at(i))
            && at(i + 1) == "="
            && !matches!(at(i + 2), "=" | ">")
            && (i == 0 || matches!(at(i - 1), ";" | "{" | "}" | "*"));
        if !assigned {
            continue;
        }
        // To the end of the assignment, over every bracket it opens.
        let mut end = i + 2;
        while end < tokens.len() && !matches!(at(end), ";" | ")" | "]" | "}") {
            end = if matches!(at(end), "(" | "[" | "{") { brackets.closes[end] + 1 } else { end + 1 };
        }
        let name = at(i);
        if k >= end || !(i + 2..end).any(|j| at(j) == name) {
            continue;
        }
        for o in brackets.outward(i).filter(|o| at(*o) == "{") {
            let head = head_of(tokens, o);
            if head.contains(&"fn") {
                break;
            }
            let repeats = ["for", "while", "loop"].iter().any(|w| head.contains(w)) && !head.contains(&"impl");
            if repeats && bound_last_before(tokens, name, i).is_some_and(|l| l < o) {
                return true;
            }
        }
    }
    false
}

/// What stands before the brace at `open`, back to what ended the last
/// statement or block.
fn head_of(tokens: &[(usize, String)], open: usize) -> Vec<&str> {
    tokens[..open].iter().rev().map(|(_, t)| t.as_str()).take_while(|t| !matches!(*t, ";" | "{" | "}")).collect()
}

/// The last `let` before `i` that binds `name`, alone or in a pattern.
fn bound_last_before(tokens: &[(usize, String)], name: &str, i: usize) -> Option<usize> {
    (0..i).rev().find(|l| {
        tokens[*l].1 == "let"
            && tokens[l + 1..]
                .iter()
                .map(|(_, t)| t.as_str())
                .take_while(|t| !matches!(*t, "=" | ";"))
                .any(|t| t == name)
    })
}

/// A source with each kind of chain, and what is none.
const FIXTURE: &str = concat!(
    "fn a(own: Vec<Expr>) -> Option<Expr> {\n",
    "    own.into_iter().reduce(|p, c| Expr::And(Box::new(p), Box::new(c)))\n",
    "}\n",
    "fn b(own: Vec<Expr>, first: Expr) -> Expr {\n",
    "    own.into_iter().fold(first, |p, c| Expr::Bin(BinOp::Add, Box::new(p), Box::new(c)))\n",
    "}\n",
    "fn c(own: Vec<Expr>) -> Option<Expr> {\n",
    "    let mut all: Option<Expr> = None;\n",
    "    for c in own {\n",
    "        all = Some(match all {\n",
    "            Some(p) => Expr::Or(Box::new(p), Box::new(c)),\n",
    "            None => c,\n",
    "        });\n",
    "    }\n",
    "    all\n",
    "}\n",
    "fn d(clauses: &mut [Clause], more: Expr) {\n",
    "    let mut e = more;\n",
    "    while let Some(rhs) = next() {\n",
    "        e = Expr::Xor(Box::new(e), Box::new(rhs));\n",
    "    }\n",
    "    for Clause { where_, .. } in clauses {\n",
    "        *where_ = Some(match where_.take() {\n",
    "            Some(w) => Expr::And(Box::new(w), Box::new(e.clone())),\n",
    "            None => e.clone(),\n",
    "        });\n",
    "    }\n",
    "    let once = Expr::And(Box::new(e.clone()), Box::new(e));\n",
    "    // own.into_iter().reduce(|p, c| Expr::And(Box::new(p), Box::new(c)))\n",
    "    let joined = Expr::join(own, Expr::And);\n",
    "    let n = xs.fold(0, |n, x| match x { Expr::And(a, b) => n + 1, _ => n });\n",
    "}\n",
    "#[cfg(test)]\n",
    "mod tests {\n",
    "    fn t() { own.into_iter().reduce(|p, c| Expr::And(Box::new(p), Box::new(c))); }\n",
    "}\n",
);
const FOUND_IN_FIXTURE: [usize; 4] = [2, 5, 11, 20];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_is_found_by_each_way_it_is_folded_and_nothing_else_is() {
        assert_eq!(left_folds(FIXTURE), FOUND_IN_FIXTURE);
    }
}
