//! The expression AST.
//!
//! Expressions only, in this revision — patterns and clauses build on top.
//! The shape favours the EVALUATOR: operators that share null-propagation
//! rules share a node, and the ones with bespoke semantics (`AND`/`OR`'s
//! three-valued logic, `IN`'s null-element rule, `IS NULL`'s refusal to
//! propagate) get their own.

/// A binary operator with ordinary null propagation (null in → null out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    /// `+` — numbers, strings (concat), lists (concat).
    Add,
    /// `-`
    Sub,
    /// `*`
    Mul,
    /// `/` — integer division for two integers, float otherwise.
    Div,
    /// `%`
    Mod,
    /// `^` — always float.
    Pow,
    /// `=`
    Eq,
    /// `<>`
    Neq,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `STARTS WITH`
    StartsWith,
    /// `ENDS WITH`
    EndsWith,
    /// `CONTAINS`
    Contains,
    /// `=~` — regex match. Parsed; evaluation is deferred (no regex engine in
    /// the zero-dep core yet) and refuses with a named error, never a guess.
    Regex,
}

/// The expression tree.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// A literal `null`.
    Null,
    /// A boolean literal.
    Bool(bool),
    /// An integer literal.
    Int(i64),
    /// A float literal.
    Float(f64),
    /// A string literal.
    Str(String),
    /// A parameter reference.
    Param(String),
    /// A variable reference.
    Var(String),
    /// A list literal.
    List(Vec<Expr>),
    /// A map literal, in source order (duplicate keys are a parse refusal).
    Map(Vec<(String, Expr)>),
    /// Property access: `expr.key`.
    Prop(Box<Expr>, String),
    /// Index: `expr[e]`.
    Index(Box<Expr>, Box<Expr>),
    /// Slice: `expr[a..b]`, either end optional.
    Slice {
        /// The sliced expression.
        of: Box<Expr>,
        /// The start, if given.
        from: Option<Box<Expr>>,
        /// The end, if given.
        to: Option<Box<Expr>>,
    },
    /// A binary operation with ordinary null propagation.
    Bin(BinOp, Box<Expr>, Box<Expr>),
    /// `AND` — three-valued.
    And(Box<Expr>, Box<Expr>),
    /// `OR` — three-valued.
    Or(Box<Expr>, Box<Expr>),
    /// `XOR` — three-valued (null if either side is null).
    Xor(Box<Expr>, Box<Expr>),
    /// `NOT` — three-valued.
    Not(Box<Expr>),
    /// Unary minus.
    Neg(Box<Expr>),
    /// `IS NULL` / `IS NOT NULL` — the operators that do NOT propagate null.
    IsNull {
        /// The tested expression.
        of: Box<Expr>,
        /// True for `IS NOT NULL`.
        negated: bool,
    },
    /// `lhs IN list`.
    In(Box<Expr>, Box<Expr>),
    /// A function call, name kept as written (dotted namespaces joined).
    Call {
        /// Lower-cased, dot-joined name (`apoc.coll.min`).
        name: String,
        /// `DISTINCT` inside an aggregate call.
        distinct: bool,
        /// Arguments; `count(*)` is the empty-args `count` with `star: true`.
        args: Vec<Expr>,
        /// True for `count(*)`.
        star: bool,
    },
    /// `CASE` — both forms; the simple form carries the subject.
    Case {
        /// The subject of a simple CASE, absent for the searched form.
        subject: Option<Box<Expr>>,
        /// `WHEN … THEN …` arms, in order.
        arms: Vec<(Expr, Expr)>,
        /// The `ELSE`, if given (absent means null).
        otherwise: Option<Box<Expr>>,
    },
    /// A list comprehension: `[x IN xs WHERE p | e]`. Filter and map both
    /// optional (`[x IN xs]` copies).
    ListComp {
        /// The bound variable.
        var: String,
        /// The source list.
        source: Box<Expr>,
        /// The filter, if any.
        filter: Option<Box<Expr>>,
        /// The map expression, if any.
        map: Option<Box<Expr>>,
    },
    /// `reduce(acc = init, x IN xs | expr)`.
    Reduce {
        /// The accumulator variable.
        acc: String,
        /// Its initial value.
        init: Box<Expr>,
        /// The bound variable.
        var: String,
        /// The source list.
        source: Box<Expr>,
        /// The step expression.
        step: Box<Expr>,
    },
    /// A label predicate: `n:Label1:Label2` as a boolean expression —
    /// evaluable WITHOUT a graph (the bound node carries its labels).
    HasLabels {
        /// The tested expression (must bind to a node).
        of: Box<Expr>,
        /// The labels, all required (AND).
        labels: Vec<String>,
    },
    /// A bare pattern as a predicate: `WHERE (a)-[:R]->()`. Graph-dependent.
    PatternPredicate(Box<crate::stmt::PathPattern>),
    /// A list predicate: `any(x IN xs WHERE p)` / all / none / single.
    ListPredicate {
        /// Which quantifier.
        kind: ListPredicateKind,
        /// The bound variable.
        var: String,
        /// The list.
        source: Box<Expr>,
        /// The predicate.
        filter: Box<Expr>,
    },
    /// A map projection: `n {.a, .*, k: expr, var}`.
    MapProjection {
        /// The projected expression (node, relationship or map).
        of: Box<Expr>,
        /// The items, in order.
        items: Vec<MapProjectionItem>,
    },
    /// `EXISTS { … }` — a subquery predicate. Graph-dependent; the scalar
    /// evaluator refuses it by name, the clause interpreter will own it.
    ExistsSub(Box<crate::stmt::SubqueryBody>),
    /// `COUNT { … }`.
    CountSub(Box<crate::stmt::SubqueryBody>),
    /// `COLLECT { … }`, and a `COUNT { … UNION … }` whose arms' equal rows are
    /// one: a whole query whose rows are gathered. Graph-dependent.
    RowsSub(Box<crate::stmt::RowsBody>),
    /// A pattern comprehension: `[ (n)-[:T]->(m) WHERE p | expr ]`.
    PatternComp {
        /// The path (relationship required — that is what disambiguates it
        /// from a parenthesized expression in a list).
        path: Box<crate::stmt::PathPattern>,
        /// The filter.
        filter: Option<Box<Expr>>,
        /// The map expression (mandatory in this form).
        map: Box<Expr>,
    },
}

impl Expr {
    /// Join `terms` by one of the three associative connectives — pass
    /// `Expr::And`, `Expr::Or` or `Expr::Xor` as `node` — keeping them in
    /// order. `None` for no terms; the term itself for one.
    ///
    /// **Every pass that builds a connective chain from a list of operands
    /// must build it through this**, never by folding the list with
    /// `reduce`. A fold makes a LEFT-DEEP tree, one level per operand, and
    /// everything that walks an expression recurses once per level — the
    /// evaluator, the planner's passes, `Clone`, `Drop`. The parser builds a
    /// long chain balanced for exactly that reason (the `stack` module: 109
    /// operators in a row overflowed the declared 4 MiB stack unoptimised),
    /// and a pass that flattened a 5,000-term `WHERE`, dropped one constant
    /// conjunct and folded the rest back together rebuilt the 5,000 levels
    /// the parser had avoided: a statement that parsed, was estimated
    /// shallow, and killed the process.
    ///
    /// The tree is BALANCED at every length — `⌈log2 n⌉` levels for `n`
    /// operands, thirteen for 5,000 — built by the pairing the parser builds
    /// a long chain with (`Parser::join`), so it is the parser's own tree for
    /// any chain past its spine. It is not the left-deep tree the parser
    /// keeps for a SHORT chain, and on purpose: the parser charges that
    /// spine to the statement's stack budget a level per operator, and a pass
    /// has no budget to charge. What a pass builds must be as shallow as a
    /// tree of those operands can be, because nothing counted it — thirty-two
    /// levels for the thirty-three keys of a property map were thirty-two the
    /// budget never saw. (No recogniser reads the grouping: every one takes a
    /// chain apart through both operands, as [`Expr::conjuncts`] does.)
    ///
    /// Sound only for the three connectives: three-valued `AND`, `OR` and
    /// `XOR` are associative, the operands keep their left-to-right order,
    /// and the evaluator reads them in that order from either tree. Nothing
    /// that is not associative (arithmetic, string concatenation) may be
    /// joined this way.
    pub fn join(
        terms: impl IntoIterator<Item = Expr>,
        node: fn(Box<Expr>, Box<Expr>) -> Expr,
    ) -> Option<Expr> {
        crate::stack::join_chain(terms.into_iter().collect(), 0, |l, r| {
            node(Box::new(l), Box::new(r))
        })
    }

    /// The operands of the `AND` chain this expression is the root of, in
    /// order — the expression itself when it is not an `AND`. Chains nested
    /// in either operand are flattened into the one list, however they were
    /// grouped.
    ///
    /// Walked with a list of work, not by recursion: the chain may be as long
    /// as a statement is, and a left-deep one would otherwise cost a frame
    /// per operand.
    pub fn conjuncts(&self) -> Vec<&Expr> {
        self.operands(|e| match e {
            Expr::And(a, b) => Some((a, b)),
            _ => None,
        })
    }

    /// As [`Expr::conjuncts`], for an `OR` chain.
    pub fn disjuncts(&self) -> Vec<&Expr> {
        self.operands(|e| match e {
            Expr::Or(a, b) => Some((a, b)),
            _ => None,
        })
    }

    /// The leaves of the tree of nodes `split` takes apart, left to right.
    fn operands<'a>(
        &'a self,
        split: impl Fn(&'a Expr) -> Option<(&'a Expr, &'a Expr)>,
    ) -> Vec<&'a Expr> {
        let mut out = Vec::new();
        let mut pending = vec![self];
        while let Some(e) = pending.pop() {
            match split(e) {
                Some((left, right)) => {
                    // The right operand waits while the left is taken apart.
                    pending.push(right);
                    pending.push(left);
                }
                None => out.push(e),
            }
        }
        out
    }

    /// This expression as the long ARITHMETIC CHAIN it is, when it is one.
    ///
    /// A chain of more than ten arithmetic operators — `a + b - c + …` — is
    /// not built as the tree of [`Expr::Bin`] nodes a short one is, a level
    /// per operator: it is built flat, as one [`Expr::Call`] of a function
    /// only the parser can name, whose arguments are the operators and then
    /// the operands (`Parser::fold` says why). That keeps a long chain
    /// shallow, and every pass that walks a call's arguments finds the
    /// chain's operands there without being taught anything.
    ///
    /// But it is arithmetic, not a function call, and a pass that asks WHAT
    /// an expression is — rather than what it reads — must ask this too,
    /// wherever it asks for `Expr::Bin`: a check that refuses `1 + 1` as a
    /// DELETE target has to refuse the same sum with twelve terms. `None`
    /// for everything else, including a call of that name that is not
    /// well-formed (the parser builds none).
    pub fn as_fold(&self) -> Option<Fold<'_>> {
        let Expr::Call {
            name,
            distinct: false,
            args,
            star: false,
        } = self
        else {
            return None;
        };
        if name != crate::stack::FOLD_FN {
            return None;
        }
        let (Expr::Str(operators), operands) = args.split_first()? else {
            return None;
        };
        let well_formed = operands.len() == operators.len() + 1
            && operators.chars().all(|c| crate::stack::fold_operator_of(c).is_some());
        well_formed.then_some(Fold { operators, operands })
    }

    /// The operands of `a || b || …`, in order, when this is one: a call of a
    /// function only the parser can name. It is an operator, not a wrapper
    /// over its operands, so a pass that asks what an expression IS asks this
    /// too, beside [`Expr::as_fold`].
    pub fn as_concat(&self) -> Option<&[Expr]> {
        match self {
            Expr::Call { name, args, .. } if name == crate::stack::CONCAT_FN => Some(args),
            _ => None,
        }
    }

    /// Whether the tree holds a GRAPH-DEPENDENT shape anywhere — a subquery
    /// (`EXISTS { … }`, `COUNT { … }`), a bare pattern predicate or a
    /// pattern comprehension. The scalar evaluator cannot answer one without
    /// the graph's hooks, and the planner treats it as OPAQUE: never pushed
    /// ahead of the clause that binds its variables, never vectorised, and
    /// (fix 53) evaluated only when the connective it sits in is still
    /// undecided by its cheap side. Exhaustive on purpose: a new variant must
    /// say which side of that line it falls on.
    pub fn has_subquery(&self) -> bool {
        self.runs_or_asks(false)
    }

    /// Whether the tree holds what only the graph answers: a subquery or a
    /// pattern ([`Expr::has_subquery`]), or a call of `ai.text.embed`, which
    /// sends a text to the provider the graph holds. An operand that does is
    /// left out once those before it have decided their AND or OR, and is
    /// never asked ahead of its place.
    ///
    /// Beside `has_subquery` and not part of it: an operand that holds a
    /// subquery is also MOVED behind the others, and its names are read as a
    /// body's are. A call of `ai.text.embed` stays where it is written, and
    /// its arguments are read as any call's are.
    pub fn asks_the_graph(&self) -> bool {
        self.runs_or_asks(true)
    }

    /// [`Expr::has_subquery`], or with `asks` [`Expr::asks_the_graph`].
    fn runs_or_asks(&self, asks: bool) -> bool {
        match self {
            Expr::ExistsSub(_)
            | Expr::CountSub(_)
            | Expr::RowsSub(_)
            | Expr::PatternPredicate(_)
            | Expr::PatternComp { .. } => true,
            Expr::Call { name, args, .. } => {
                (asks && name == "ai.text.embed") || args.iter().any(|a| a.runs_or_asks(asks))
            }
            Expr::List(args) => args.iter().any(|a| a.runs_or_asks(asks)),
            Expr::Map(entries) => entries.iter().any(|(_, v)| v.runs_or_asks(asks)),
            Expr::Bin(_, a, b)
            | Expr::And(a, b)
            | Expr::Or(a, b)
            | Expr::Xor(a, b)
            | Expr::In(a, b)
            | Expr::Index(a, b) => a.runs_or_asks(asks) || b.runs_or_asks(asks),
            Expr::Not(a) | Expr::Neg(a) | Expr::Prop(a, _) => a.runs_or_asks(asks),
            Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => of.runs_or_asks(asks),
            Expr::Slice { of, from, to } => {
                of.runs_or_asks(asks)
                    || from.as_deref().is_some_and(|x| x.runs_or_asks(asks))
                    || to.as_deref().is_some_and(|x| x.runs_or_asks(asks))
            }
            Expr::Case {
                subject,
                arms,
                otherwise,
            } => {
                subject.as_deref().is_some_and(|x| x.runs_or_asks(asks))
                    || arms
                        .iter()
                        .any(|(w, t)| w.runs_or_asks(asks) || t.runs_or_asks(asks))
                    || otherwise.as_deref().is_some_and(|x| x.runs_or_asks(asks))
            }
            Expr::ListComp {
                source,
                filter,
                map,
                ..
            } => {
                source.runs_or_asks(asks)
                    || filter.as_deref().is_some_and(|x| x.runs_or_asks(asks))
                    || map.as_deref().is_some_and(|x| x.runs_or_asks(asks))
            }
            Expr::Reduce {
                init, source, step, ..
            } => init.runs_or_asks(asks) || source.runs_or_asks(asks) || step.runs_or_asks(asks),
            Expr::ListPredicate { source, filter, .. } => {
                source.runs_or_asks(asks) || filter.runs_or_asks(asks)
            }
            Expr::MapProjection { of, items } => {
                of.runs_or_asks(asks)
                    || items
                        .iter()
                        .any(|it| matches!(it, MapProjectionItem::Entry(_, x) if x.runs_or_asks(asks)))
            }
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Param(_)
            | Expr::Var(_) => false,
        }
    }

    /// Whether the tree names a variable anywhere, one it binds itself (a
    /// comprehension's) among them; true of a subquery or a pattern, whose
    /// names this does not read. What is `false` here has one value for a
    /// whole statement, but for a draw ([`Expr::draws`]). Exhaustive on
    /// purpose, as [`Expr::has_subquery`] is.
    pub fn names_a_variable(&self) -> bool {
        match self {
            Expr::Var(_)
            | Expr::ExistsSub(_)
            | Expr::CountSub(_)
            | Expr::RowsSub(_)
            | Expr::PatternPredicate(_)
            | Expr::PatternComp { .. }
            | Expr::ListComp { .. }
            | Expr::Reduce { .. }
            | Expr::ListPredicate { .. }
            | Expr::MapProjection { .. } => true,
            Expr::Call { args, .. } | Expr::List(args) => args.iter().any(Expr::names_a_variable),
            Expr::Map(entries) => entries.iter().any(|(_, v)| v.names_a_variable()),
            Expr::Bin(_, a, b)
            | Expr::And(a, b)
            | Expr::Or(a, b)
            | Expr::Xor(a, b)
            | Expr::In(a, b)
            | Expr::Index(a, b) => a.names_a_variable() || b.names_a_variable(),
            Expr::Not(a) | Expr::Neg(a) | Expr::Prop(a, _) => a.names_a_variable(),
            Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => of.names_a_variable(),
            Expr::Slice { of, from, to } => {
                of.names_a_variable()
                    || from.as_deref().is_some_and(Expr::names_a_variable)
                    || to.as_deref().is_some_and(Expr::names_a_variable)
            }
            Expr::Case { subject, arms, otherwise } => {
                subject.as_deref().is_some_and(Expr::names_a_variable)
                    || arms.iter().any(|(w, t)| w.names_a_variable() || t.names_a_variable())
                    || otherwise.as_deref().is_some_and(Expr::names_a_variable)
            }
            Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Param(_) => false,
        }
    }

    /// Whether the tree calls a function whose every call answers anew —
    /// `rand()` or `randomUUID()` — anywhere outside a subquery: a CASE, a
    /// comprehension, a quantifier or a map projection included. Such an
    /// expression is evaluated where it is written, once per row: never
    /// folded to one value for a statement, hoisted out of its row or pushed
    /// into a walk that could evaluate it twice (ledger L-2192). Exhaustive on
    /// purpose, as [`Expr::has_subquery`] is: a new variant must say whether
    /// it can hold a call.
    pub fn calls_nondeterministic(&self) -> bool {
        // A subquery or a pattern is judged where it runs, by its own
        // clauses; as an expression here it is graph-dependent already
        // (`has_subquery`), and nothing folds, hoists or pushes it. What
        // REMEMBERS an answer asks [`Expr::draws`], which looks inside.
        self.calls_one_of(&Expr::is_a_draw, &|_| false)
    }

    /// Whether the tree calls `rand()` or `randomUUID()` at any nesting,
    /// inside a subquery, a pattern predicate or a pattern comprehension too
    /// (ledger L-2760). An answer that rests on such a call is no function of
    /// what it reads: it is not kept for another row, sought by, or judged
    /// ahead of the place it is written.
    pub fn draws(&self) -> bool {
        self.calls_one_of(&Expr::is_a_draw, &crate::stmt::subquery_draws)
    }

    /// Whether it asks an embedding provider at any nesting, inside a subquery
    /// too: `ai.text.embed`, or a body's `CALL ai.text.embedBatch`. What
    /// moves a condition that may hold a subquery asks this;
    /// [`Expr::asks_the_graph`] is true of every subquery and does not look
    /// inside. Some ask it for each row: it stops at the first call it finds,
    /// and gathers names only of a subquery.
    pub fn asks_a_provider(&self) -> bool {
        self.calls_one_of(&|name| name == "ai.text.embed", &crate::stmt::subquery_asks_a_provider)
    }

    /// A function `rand()` or `randomUUID()`, by the name the parser gives it.
    fn is_a_draw(name: &str) -> bool {
        matches!(name, "rand" | "randomuuid")
    }

    /// The walk of [`Expr::calls_nondeterministic`], [`Expr::draws`] and
    /// [`Expr::asks_a_provider`]: whether it calls a function `named` is true of;
    /// `nested` answers for a subquery or a pattern.
    fn calls_one_of(&self, named: &dyn Fn(&str) -> bool, nested: &dyn Fn(&Expr) -> bool) -> bool {
        match self {
            Expr::Call { name, args, .. } => {
                named(name) || args.iter().any(|x| x.calls_one_of(named, nested))
            }
            Expr::List(args) => args.iter().any(|x| x.calls_one_of(named, nested)),
            Expr::Map(entries) => entries.iter().any(|(_, v)| v.calls_one_of(named, nested)),
            Expr::Bin(_, a, b)
            | Expr::And(a, b)
            | Expr::Or(a, b)
            | Expr::Xor(a, b)
            | Expr::In(a, b)
            | Expr::Index(a, b) => a.calls_one_of(named, nested) || b.calls_one_of(named, nested),
            Expr::Not(a) | Expr::Neg(a) | Expr::Prop(a, _) => a.calls_one_of(named, nested),
            Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => of.calls_one_of(named, nested),
            Expr::Slice { of, from, to } => {
                of.calls_one_of(named, nested)
                    || from.as_deref().is_some_and(|x| x.calls_one_of(named, nested))
                    || to.as_deref().is_some_and(|x| x.calls_one_of(named, nested))
            }
            Expr::Case {
                subject,
                arms,
                otherwise,
            } => {
                subject.as_deref().is_some_and(|x| x.calls_one_of(named, nested))
                    || arms
                        .iter()
                        .any(|(w, t)| w.calls_one_of(named, nested) || t.calls_one_of(named, nested))
                    || otherwise.as_deref().is_some_and(|x| x.calls_one_of(named, nested))
            }
            Expr::ListComp {
                source,
                filter,
                map,
                ..
            } => {
                source.calls_one_of(named, nested)
                    || filter.as_deref().is_some_and(|x| x.calls_one_of(named, nested))
                    || map.as_deref().is_some_and(|x| x.calls_one_of(named, nested))
            }
            Expr::Reduce {
                init, source, step, ..
            } => init.calls_one_of(named, nested) || source.calls_one_of(named, nested) || step.calls_one_of(named, nested),
            Expr::ListPredicate { source, filter, .. } => {
                source.calls_one_of(named, nested) || filter.calls_one_of(named, nested)
            }
            Expr::MapProjection { of, items } => {
                of.calls_one_of(named, nested)
                    || items
                        .iter()
                        .any(|it| matches!(it, MapProjectionItem::Entry(_, x) if x.calls_one_of(named, nested)))
            }
            // A subquery or a pattern: the caller's to say.
            Expr::ExistsSub(_)
            | Expr::CountSub(_)
            | Expr::RowsSub(_)
            | Expr::PatternPredicate(_)
            | Expr::PatternComp { .. } => nested(self),
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Param(_)
            | Expr::Var(_) => false,
        }
    }
}

/// A long arithmetic chain, read back from the flat form the parser builds
/// it in — see [`Expr::as_fold`].
#[derive(Debug, Clone, Copy)]
pub struct Fold<'a> {
    /// One character per operator, in order.
    operators: &'a str,
    /// The operands, in order: one more than there are operators.
    operands: &'a [Expr],
}

impl<'a> Fold<'a> {
    /// The chain's first operand: what the first operator's left side is.
    pub fn first(&self) -> &'a Expr {
        &self.operands[0]
    }

    /// Each operator with the operand on its right, left to right. The chain
    /// is `first() op1 operand1 op2 operand2 …`, applied in that order.
    pub fn steps(&self) -> impl Iterator<Item = (BinOp, &'a Expr)> + 'a {
        let operators = self.operators.chars().map(|c| {
            crate::stack::fold_operator_of(c).expect("`as_fold` admits only arithmetic operators")
        });
        operators.zip(&self.operands[1..])
    }

    /// Every operand, in order.
    pub fn operands(&self) -> &'a [Expr] {
        self.operands
    }
}

/// The list-predicate quantifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListPredicateKind {
    /// At least one element satisfies.
    Any,
    /// Every element satisfies.
    All,
    /// No element satisfies.
    None,
    /// Exactly one element satisfies.
    Single,
}

/// One item of a map projection.
#[derive(Debug, Clone, PartialEq)]
pub enum MapProjectionItem {
    /// `.key` — copy one property.
    Property(String),
    /// `.*` — copy every property.
    AllProperties,
    /// `key: expr` — a computed entry.
    Entry(String, Expr),
    /// `var` — shorthand for `var: var`.
    Variable(String),
}
