//! §7 — precision locking: validating the PREDICATE, not the read set.
//!
//! # The hole this closes
//!
//! OCC validation here asks "did anyone touch a row I materialised?". That
//! cannot see a PHANTOM: a row committed after our snapshot that our MATCH
//! would have returned had it existed. We never read it, so it never entered
//! the read set, so nothing aborts. `docs/concurrency-direction.md` records
//! this under *Known limitations* — the guarantee is not serialisability.
//!
//! Neumann/Mühlbauer/Kemper (SIGMOD 2015) invert the question: iterate the rows
//! CHANGED since the snapshot and test each against the reader's predicates.
//! Two things follow, and the second is why this is scheduled rather than
//! admired:
//!
//! 1. The cost is O(delta × predicates) — **independent of how much was read**,
//!    which removes the last O(read set) term from the commit path.
//! 2. Phantoms are closed, so the guarantee goes UP.
//!
//! # Why it is tractable here
//!
//! Three pieces already existed. §6's commit window is a ts-ordered record of
//! every key committed since any given snapshot — literally the first half of
//! this validator, built for the read-set loop. The store's `ChangeGuard` seam
//! keeps the engine free of any notion of labels. And a node pattern is already
//! a restriction set: `NodePattern { labels, props }` is exactly "every one of
//! these labels AND every one of these property equalities".
//!
//! # Coverage is incremental, and that is sound
//!
//! A pattern this module can represent is checked. One it cannot — a correlated
//! property map, a relationship pattern, an inequality — is simply absent from
//! the guard, and validation for it stays exactly what it is today. Absent
//! coverage can only admit the anomaly the engine already admits, so partial
//! coverage never makes anything worse. What it must never do is *claim* to
//! have checked a predicate it did not, which is why `Restriction::extract`
//! returns `None` rather than an approximation.
//!
//! # A name with no token yet
//!
//! A read can name a label, a property or a relationship type that no row has
//! carried. It has no token, and nothing matches it now. But a transaction can
//! mint it and commit a row the read would have returned, so the read is
//! recorded by the name (ledger L-2373). The guard looks the name up again
//! under the commit latch ([`PendingNames`]), where a name the store holds no
//! dictionary row for is one no committed row carries. A read never mints a
//! name: that would write durable rows from a read, and let a session that
//! only reads grow its namespace's dictionary without bound.
//!
//! # Why it ships OFF
//!
//! It changes which statements abort. That is an isolation IMPROVEMENT and
//! still a behaviour change, so it ships behind `set_precision_locking`,
//! default off, and flips only after a full TCK pass and a soak on both arms.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::stmt::{NodePattern, OrderItem};
use engram_cypher::{BinOp, Expr, Truth, Value};
use engram_observe::counted;
use engram_store::{ChangeGuard, PropertyId, RangeFilter, ReadDemand, Record, Store, StoreError};

use crate::{Graph, GraphError, P_LABELS, decode_label_set, decode_prop_at};

/// One node pattern, resolved to tokens: the restriction a MATCH imposed.
///
/// Tokens rather than names because this is tested under the commit latch, once
/// per changed row: a name lookup there would put a map probe and a string
/// compare at the one serialisation point that cannot be parallelised.
///
/// A name with no token when it was read is kept by its name (ledger L-2373):
/// nothing carries it now, but a transaction may mint it and commit a node
/// that matches before this one commits. Such a restriction is a pending one
/// ([`Restriction::is_pending`]), and the guard looks its names up again where
/// that can be answered, under the latch ([`PendingNames`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Restriction {
    /// Label tokens the node must carry — ALL of them, as multi-label is an AND
    /// in MATCH.
    labels: Vec<u32>,
    /// Property equalities, by token. ALL must hold.
    props: Vec<(u32, Value)>,
    /// Labels it names that had no token when it was read, sorted.
    pending_labels: Vec<String>,
    /// Equalities on properties that had no token when it was read, by name,
    /// sorted.
    pending_props: Vec<(String, Value)>,
    /// What the statements that registered it read of the node they bound
    /// by it (ledger L-2522): their variable's demand over the whole
    /// statement, its WHERE, the clauses after it and the forms that read a
    /// node whole, or the whole record where that was not known. Not part of
    /// what the restriction is: one held twice holds both demands.
    demand: ReadDemand,
    /// What else the statement asked of the node alone, each a condition no
    /// match fails ([`Plain`]). Fewer than it asked is wider and misses nothing.
    also: Arc<[Plain<String>]>,
}

/// A CONDITION ON A NODE ALONE that its record answers: a property against a
/// value, a property's absence, a label, and these under NOT, AND and OR. `P` is
/// what names a property or a label: its name as it is registered, its token in
/// a guard, `None` there for a name with no token yet.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Plain<P> {
    Compares(P, BinOp, Value),
    In(P, Vec<Value>),
    Null(P),
    Label(P),
    Not(Box<Plain<P>>),
    And(Vec<Plain<P>>),
    Or(Vec<Plain<P>>),
    /// Comes before `last`, by `order` over `props`: the end of a full page. One
    /// that comes after it, or stands level with it, is not on the page.
    Before { props: Vec<P>, order: Vec<OrderItem>, last: Vec<Value> },
}

impl Plain<String> {
    /// Its names by their tokens.
    fn resolved(&self, graph: &Graph) -> Plain<Option<u32>> {
        let prop = |p: &String| graph.prop_token_peek(p);
        let each = |xs: &[Plain<String>]| -> Vec<Plain<Option<u32>>> { xs.iter().map(|x| x.resolved(graph)).collect() };
        match self {
            Plain::Compares(p, op, v) => Plain::Compares(prop(p), *op, v.clone()),
            Plain::In(p, vs) => Plain::In(prop(p), vs.clone()),
            Plain::Null(p) => Plain::Null(prop(p)),
            Plain::Label(l) => Plain::Label(Family::Label.peek(graph, l)),
            Plain::Not(x) => Plain::Not(Box::new(x.resolved(graph))),
            Plain::And(xs) => Plain::And(each(xs)),
            Plain::Or(xs) => Plain::Or(each(xs)),
            Plain::Before { props, order, last } => {
                Plain::Before { props: props.iter().map(prop).collect(), order: order.clone(), last: last.clone() }
            }
        }
    }
}

/// Conditions as a guard asks them, their names by their tokens.
type Asked = Arc<[Plain<Option<u32>>]>;

impl Plain<Option<u32>> {
    /// What it is of node `id`, whose labels are `have`: `None` where the record
    /// can't tell, for a name with no token when the guard was built, which a row
    /// committed since may carry, or a value that does not open.
    fn of(&self, have: &[u32], id: u64, rec: &Record) -> Option<Truth> {
        let value = |p: &Option<u32>| match rec.get(PropertyId((*p)?)) {
            None => Some(Value::Null),
            Some(tagged) => decode_prop_at(crate::columns::Row::node(id), tagged),
        };
        let is = |b: bool| if b { Truth::True } else { Truth::False };
        match self {
            Plain::Compares(p, op, want) => engram_cypher::eval::comparison(*op, &value(p)?, want)?.truth(),
            Plain::In(p, wants) => {
                let v = value(p)?;
                Some(wants.iter().fold(Truth::False, |t, want| t.or(v.eq3(want))))
            }
            Plain::Null(p) => Some(is(matches!(value(p)?, Value::Null))),
            Plain::Label(l) => l.map(|l| is(have.contains(&l))),
            Plain::Not(x) => x.of(have, id, rec).map(|t| !t),
            Plain::And(xs) => {
                let of: Vec<Option<Truth>> = xs.iter().map(|x| x.of(have, id, rec)).collect();
                if of.contains(&Some(Truth::False)) {
                    return Some(Truth::False);
                }
                of.into_iter().try_fold(Truth::True, |t, x| Some(t.and(x?)))
            }
            Plain::Or(xs) => {
                let of: Vec<Option<Truth>> = xs.iter().map(|x| x.of(have, id, rec)).collect();
                if of.contains(&Some(Truth::True)) {
                    return Some(Truth::True);
                }
                of.into_iter().try_fold(Truth::False, |t, x| Some(t.or(x?)))
            }
            Plain::Before { props, order, last } => {
                let at: Option<Vec<Value>> = props.iter().map(value).collect();
                Some(is(crate::interp::cmp_order_keys(order, &at?, last) == std::cmp::Ordering::Less))
            }
        }
    }
}

/// Whether node `id` fails none of `also`: a condition the record can't answer
/// fails nothing.
fn passes(also: &[Plain<Option<u32>>], have: &[u32], id: u64, rec: &Record) -> bool {
    also.iter().all(|c| c.of(have, id, rec).is_none_or(|t| t == Truth::True))
}

impl Restriction {
    /// The restriction of a start a WHERE says more of: `labels`, the equality
    /// `equal`, and `also`, for a statement that reads `demand` of the node, the
    /// WHERE's own reads among it. `None` for a null equality.
    pub(crate) fn of_where(
        graph: &Graph,
        labels: &[String],
        equal: (String, Value),
        also: Vec<Plain<String>>,
        demand: ReadDemand,
    ) -> Option<Restriction> {
        let mut r = Restriction::of_names(graph, labels, vec![equal])?;
        r.also = also.into();
        r.demand = demand;
        Some(r)
    }

    /// The restriction `pat` imposes, or `None` when this module cannot
    /// represent it exactly.
    ///
    /// `None` is the important half. Every reason to decline is a case where an
    /// approximation would be a LIE — either admitting rows the pattern would
    /// have rejected (which aborts commits that were fine, a correctness-safe
    /// but user-hostile failure) or rejecting rows it would have matched (which
    /// misses the phantom this exists to catch, and claims a guarantee it does
    /// not deliver). Declining leaves today's rule in place for that pattern,
    /// which is the one option that is honest either way.
    pub(crate) fn extract(
        graph: &Graph,
        pat: &NodePattern,
        params: &BTreeMap<String, Value>,
    ) -> Option<Restriction> {
        let mut props = Vec::new();
        if let Some(pv) = &pat.props {
            // A map LITERAL of row-independent values, or a parameter. Anything
            // that reads the incoming row is a different restriction per row
            // and cannot be one entry here.
            props = match pv {
                Expr::Map(entries) => {
                    let mut out = Vec::with_capacity(entries.len());
                    for (k, v) in entries {
                        out.push((k.clone(), literal_value(v, params)?));
                    }
                    out
                }
                Expr::Param(name) => match params.get(name)? {
                    Value::Map(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                    _ => return None,
                },
                _ => return None,
            };
        }
        Restriction::of_names(graph, &pat.labels, props)
    }

    /// The restriction a pattern imposes on ONE driving row: every label,
    /// and the property equalities its map evaluated to for that row — how a
    /// correlated map (`{id: row.id}`) and a MERGE's pattern are covered.
    /// `None` for a null equality, which [`Restriction::extract`] declines too.
    pub(crate) fn of_values(
        graph: &Graph,
        labels: &[String],
        props: &[(String, Value)],
    ) -> Option<Restriction> {
        Restriction::of_names(graph, labels, props.to_vec())
    }

    /// `labels` and the equalities `props`: each name by its token, or by
    /// itself where it has no token yet (ledger L-2373). Never mints: a read
    /// that minted would write durable rows, and a session that only reads
    /// could grow its namespace's dictionary without bound.
    fn of_names(graph: &Graph, labels: &[String], props: Vec<(String, Value)>) -> Option<Restriction> {
        let mut r = Restriction {
            labels: Vec::with_capacity(labels.len()),
            props: Vec::with_capacity(props.len()),
            pending_labels: Vec::new(),
            pending_props: Vec::new(),
            demand: ReadDemand::WHOLE,
            also: Arc::default(),
        };
        for l in labels {
            match graph.token_peek("lbl:", &graph.labels, l) {
                Some(t) => r.labels.push(t),
                None => r.pending_labels.push(l.clone()),
            }
        }
        for (name, v) in props {
            // A NULL equality never matches under `eq3` (it answers Unknown,
            // not True), so a pattern carrying one matches nothing and cannot
            // be phantomed into. Representing it as a restriction that matches
            // nothing would be correct but pointless; declining is simpler and
            // equally sound.
            if matches!(v, Value::Null) {
                return None;
            }
            match graph.prop_token_peek(&name) {
                Some(t) => r.props.push((t, v)),
                None => r.pending_props.push((name, v)),
            }
        }
        r.labels.sort_unstable();
        r.props.sort_by_key(|(t, _)| *t);
        r.pending_labels.sort_unstable();
        r.pending_props.sort_by(|a, b| a.0.cmp(&b.0));
        Some(r)
    }

    /// Whether it names a label or property that had no token when it was
    /// read (ledger L-2373).
    pub(crate) fn is_pending(&self) -> bool {
        !self.pending_labels.is_empty() || !self.pending_props.is_empty()
    }

    /// This restriction, registered by a statement that reads `demand` of
    /// the node it binds by it (ledger L-2522).
    pub(crate) fn with_demand(mut self, demand: ReadDemand) -> Restriction {
        self.demand = demand;
        self
    }

    /// What a change of a node matching it must touch to refuse the commit
    /// (ledger L-2522): what its statements read of the node, its labels,
    /// and the properties its equalities test. A change that touches none
    /// of these leaves the node matching as it matched before, with every
    /// value its statements read of it as they read it. A restriction naming
    /// a name with no token is met by any change: a write can mint the name.
    fn guard_demand(&self) -> ReadDemand {
        if self.is_pending() {
            return ReadDemand::WHOLE;
        }
        self.props
            .iter()
            .fold(self.demand.with(ReadDemand::LABELS), |d, (t, _)| d.with(ReadDemand::property(*t)))
    }

    /// Whether `other` is this restriction, whatever each one's demand.
    fn same_predicate(&self, other: &Restriction) -> bool {
        self.labels == other.labels
            && self.props == other.props
            && self.pending_labels == other.pending_labels
            && self.pending_props == other.pending_props
            && self.also == other.also
    }

    /// A print of this restriction's content: two that are equal share it.
    /// What a transaction looks a restriction up by, where it looked through
    /// every one it held (ledger L-2307). A float prints as itself plus zero:
    /// zero and minus zero are one value to `==`. A value that is no boolean,
    /// number or string prints as its kind alone, and is told apart by `==`.
    /// A name with no token prints as itself.
    fn print(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        fn value(v: &Value, h: &mut impl Hasher) {
            match v {
                Value::Bool(b) => (1u8, *b).hash(h),
                Value::Int(i) => (2u8, *i).hash(h),
                Value::Float(f) => (3u8, (*f + 0.0).to_bits()).hash(h),
                Value::Str(s) => (4u8, s).hash(h),
                _ => 5u8.hash(h),
            }
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.labels.hash(&mut h);
        for (token, v) in &self.props {
            token.hash(&mut h);
            value(v, &mut h);
        }
        self.pending_labels.hash(&mut h);
        for (name, v) in &self.pending_props {
            name.hash(&mut h);
            value(v, &mut h);
        }
        self.also.len().hash(&mut h);
        h.finish()
    }

    /// Whether node `id`'s decoded record satisfies this restriction.
    ///
    /// Mirrors `interp::node_satisfies` exactly — every label present, every
    /// property equal under `eq3` — because that function is the authority on
    /// what a pattern matches, and a validator that disagreed with it would
    /// abort on rows the MATCH would have skipped.
    /// Of a restriction with no pending name.
    #[cfg(test)]
    fn matches(&self, id: u64, rec: &Record) -> bool {
        debug_assert!(!self.is_pending(), "a pending restriction is tested by its guard");
        let Ok(have) = decode_label_set(rec.get(P_LABELS)) else {
            // An undecodable record is not something to guess about. Treating
            // it as a match would abort a healthy commit on a corrupt
            // neighbour; treating it as a non-match keeps today's behaviour.
            return false;
        };
        self.matches_labelled(&have, id, rec)
    }

    /// [`Restriction::matches`] for a record whose label set is decoded
    /// already: once a changed row, not once a restriction.
    fn matches_labelled(&self, have: &[u32], id: u64, rec: &Record) -> bool {
        for want in &self.labels {
            if !have.contains(want) {
                return false;
            }
        }
        for (token, want) in &self.props {
            let Some(tagged) = rec.get(PropertyId(*token)) else {
                return false; // absent property: `Null eq3 v` is never True
            };
            match held(id, tagged) {
                Held::Value(v) if v.eq3(want) == Truth::True => {}
                Held::Unreadable => {}
                Held::Value(_) | Held::Hidden => return false,
            }
        }
        true
    }
}

/// What a changed row holds of a property a restriction asks for.
enum Held {
    Value(Value),
    /// Encrypted, and not opened here: no equality is held with it.
    Hidden,
    /// Bytes that are no value to this version. IT IS TAKEN FOR WHAT WAS ASKED,
    /// so the commit is refused and tried again: whoever committed the row may
    /// have written it over a value it could not read itself, as a rewrite of
    /// another column does, or have got it from a newer version, by a log
    /// applied or a copy restored, and nobody can say that it is not equal.
    Unreadable,
}

/// Property value `tagged` of node `id`'s record, as a restriction asks it.
fn held(id: u64, tagged: &[u8]) -> Held {
    match crate::decode_visible(crate::columns::Row::node(id), tagged) {
        Ok(Some(v)) => Held::Value(v),
        Ok(None) => Held::Hidden,
        Err(_) => Held::Unreadable,
    }
}

/// A value that does not depend on the incoming row, or `None`.
///
/// Deliberately a short whitelist rather than "anything `eval_expr` accepts
/// without a row": an expression that merely HAPPENS to be row-independent
/// today (a function call, an arithmetic fold) is one a later change can make
/// row-dependent, and the failure would be a restriction that silently stopped
/// describing its pattern.
fn literal_value(e: &Expr, params: &BTreeMap<String, Value>) -> Option<Value> {
    match e {
        Expr::Bool(b) => Some(Value::Bool(*b)),
        Expr::Int(i) => Some(Value::Int(*i)),
        Expr::Float(f) => Some(Value::Float(*f)),
        Expr::Str(s) => Some(Value::Str(s.clone())),
        Expr::Param(name) => params.get(name).cloned(),
        // `Expr::Null` is representable but pointless — see `extract`.
        _ => None,
    }
}

/// What a name read with no token is (ledger L-2373): a label, a property or
/// a relationship type, by its family in the token dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Family {
    Label,
    Prop,
    Type,
}

impl Family {
    /// The family's dictionary rows' prefix.
    fn dict(self) -> &'static str {
        match self {
            Family::Label => "lbl:",
            Family::Prop => "prop:",
            Family::Type => "typ:",
        }
    }

    /// `name`'s token, if it has one now. Never mints.
    fn peek(self, graph: &Graph, name: &str) -> Option<u32> {
        match self {
            Family::Label => graph.token_peek("lbl:", &graph.labels, name),
            Family::Prop => graph.token_peek("prop:", &graph.props, name),
            Family::Type => graph.token_peek("typ:", &graph.types, name),
        }
    }
}

/// A label, property or relationship type a guard tests by: its token, or
/// its place among the guard's [`PendingNames`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NameRef {
    Token(u32),
    Pending(usize),
}

/// THE NAMES A COMMIT'S PREDICATES READ WITH NO TOKEN (ledger L-2373), each
/// once, and the token each has under the commit latch.
///
/// A mint writes its name's dictionary row before it returns the token
/// (`Graph::token`), and a row carrying the token is committed after that.
/// So under the latch, a name whose dictionary row the store does not hold
/// is a name no committed row carries. The row is looked up in the store,
/// not the token caches: it is what every handle of the namespace shares.
///
/// ONE LATCH HOLD. That answer is true for the hold it was read under, and no
/// longer: the next commit may mint the name. It is read at the first consult
/// that needs it and kept for the rest of that hold. A guard or filter holding
/// it is built for one commit of one store transaction, which the commit
/// consumes (`Transaction::commit_reporting_noting` takes it by value). A
/// commit beside many others consults them in rounds before its latch, and
/// takes the latch more than once (ledger L-2770): it says so before each
/// ([`PendingNames::in_hold`]), and the names are looked up again. What a round
/// answers is of the rows it tests, each committed before it, so its name was
/// minted before too; what is minted after is on a row committed after, which
/// a later hold tests. A re-run builds new ones. Nothing may keep one past its
/// commit.
pub(crate) struct PendingNames {
    /// The namespace's dictionary.
    kv: engram_key::KeyPrefix,
    /// Each name's dictionary row. `None` where the dictionary had not chosen
    /// its form when the guard was built: nothing was minted in the namespace.
    rows: Vec<Option<Vec<u8>>>,
    /// The answer of each hold and round, by its number.
    resolved: [std::sync::OnceLock<Resolution>; HOLDS],
    hold: std::sync::atomic::AtomicUsize,
}

/// The times one commit can ask for its names: each round before the latch,
/// and each hold of it.
const HOLDS: usize = 2 * engram_store::PRECISION_ROUNDS_MAX as usize + 2;

/// What [`PendingNames`] found under the latch.
enum Resolution {
    /// Each name's token, or `None` for a name still unminted.
    Tokens(Vec<Option<u32>>),
    /// The dictionary had not chosen its form when the guard was built, and
    /// has since been keyed: a first mint in the namespace raced this
    /// transaction. Refused rather than keying names under the latch: at most
    /// once in a namespace's life, and the re-run sees a decided dictionary.
    Refuse,
}

impl PendingNames {
    /// The names are asked for from here on in hold `n` of the commit.
    fn in_hold(&self, n: usize) {
        self.hold.store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// The names' tokens under the latch, read on the hold's first ask.
    fn resolve(&self, store: &Store) -> &Resolution {
        static PAST_EVERY_HOLD: Resolution = Resolution::Refuse;
        let hold = self.hold.load(std::sync::atomic::Ordering::Relaxed);
        let Some(resolved) = self.resolved.get(hold) else {
            return &PAST_EVERY_HOLD;
        };
        resolved.get_or_init(|| {
            let mut tokens = Vec::with_capacity(self.rows.len());
            for row in &self.rows {
                let Some(body) = row else {
                    if store.get_at(&self.kv, crate::DICT_KEYED, u64::MAX).is_some() {
                        return Resolution::Refuse;
                    }
                    tokens.push(None);
                    continue;
                };
                let token = store
                    .get_at(&self.kv, body, u64::MAX)
                    .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
                    .map(u32::from_le_bytes);
                tokens.push(token);
            }
            Resolution::Tokens(tokens)
        })
    }
}

/// Gathers a guard's [`PendingNames`] as it is built.
#[derive(Default)]
pub(crate) struct PendingNamesBuilder {
    seen: BTreeMap<(Family, String), NameRef>,
    names: Vec<(Family, String)>,
}

impl PendingNamesBuilder {
    /// `name` by its token, where it has one now (minted since it was read),
    /// or by its place among the pending names.
    pub(crate) fn name_ref(&mut self, graph: &Graph, family: Family, name: &str) -> NameRef {
        if let Some(r) = self.seen.get(&(family, name.to_string())) {
            return *r;
        }
        let r = match family.peek(graph, name) {
            Some(t) => NameRef::Token(t),
            None => {
                self.names.push((family, name.to_string()));
                NameRef::Pending(self.names.len() - 1)
            }
        };
        self.seen.insert((family, name.to_string()), r);
        r
    }

    /// Whether every name had a token.
    pub(crate) fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The names still without a token, each by its dictionary row in the form
    /// the dictionary has now. A keyed dictionary whose key is refused fails
    /// the commit with that refusal: its rows cannot be named, and a conflict
    /// a re-run met again would hide what is wrong.
    pub(crate) fn build(self, graph: &Graph) -> Result<PendingNames, GraphError> {
        let mode = if self.names.is_empty() { None } else { graph.dict_mode(false)? };
        let rows = self
            .names
            .iter()
            .map(|(family, name)| mode.as_ref().map(|m| Graph::dict_body(family.dict(), name, m)))
            .collect();
        Ok(PendingNames {
            kv: graph.kv,
            rows,
            resolved: std::array::from_fn(|_| std::sync::OnceLock::new()),
            hold: std::sync::atomic::AtomicUsize::new(0),
        })
    }
}

/// What a guard's test of a node found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hit {
    /// A restriction over minted names matched it.
    Minted,
    /// A restriction that named a name with no token when it was read matched it.
    Pending,
    /// The pending names could not be looked up ([`Resolution::Refuse`]).
    Refused,
}

/// A commit refused by a predicate over a name that had no token when it was
/// read (ledger L-2373), counted where a loaded server's counters line shows it.
fn pending_phantom() -> bool {
    counted!("graph.a predicate over a name with no token when read matched a concurrently committed row");
    crate::counters::UNMINTED_NAME_PHANTOMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    true
}

/// A commit refused because a name it read with no token could not be looked
/// up under the latch ([`Resolution::Refuse`]).
fn refused_unkeyed() -> bool {
    counted!("graph.a commit was refused: a first mint keyed the dictionary after it read a name with no token");
    crate::counters::UNMINTED_NAME_REFUSALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    true
}

/// The restrictions of a guard that named a name with no token when they were
/// read (ledger L-2373), held as [`PredicateGuard`] holds its others: those of
/// one property grouped by their labels and that property, the rest one at a
/// time. Each name is held by [`NameRef`], so the latch only finds the names'
/// tokens.
struct PendingRestrictions {
    names: PendingNames,
    groups: Vec<PendingGroup>,
    printed: Vec<PendingPrinted>,
    rest: Vec<PendingRest>,
}

struct PendingGroup {
    labels: Vec<NameRef>,
    prop: NameRef,
    values: BTreeMap<u64, Vec<Value>>,
}

struct PendingRest {
    labels: Vec<NameRef>,
    props: Vec<(NameRef, Value)>,
}

/// A [`PrintedGroup`] with a name that had no token when it was read.
struct PendingPrinted {
    labels: Vec<NameRef>,
    /// In the order its prints were joined.
    props: Vec<NameRef>,
    prints: Arc<BTreeSet<u64>>,
}

impl PendingRestrictions {
    fn build(
        graph: &Graph,
        pending: &[&Restriction],
        past: &[&PrintedGroup],
    ) -> Result<PendingRestrictions, GraphError> {
        let mut names = PendingNamesBuilder::default();
        let printed = past
            .iter()
            .map(|g| {
                let mut labels: Vec<NameRef> = g.labels.iter().map(|t| NameRef::Token(*t)).collect();
                labels.extend(g.pending_labels.iter().map(|l| names.name_ref(graph, Family::Label, l)));
                let mut props: Vec<NameRef> = g.props.iter().map(|t| NameRef::Token(*t)).collect();
                props.extend(g.pending_props.iter().map(|p| names.name_ref(graph, Family::Prop, p)));
                PendingPrinted { labels, props, prints: Arc::clone(&g.prints) }
            })
            .collect();
        let mut groups: Vec<PendingGroup> = Vec::new();
        let mut at: BTreeMap<(Vec<NameRef>, NameRef), usize> = BTreeMap::new();
        let mut rest = Vec::new();
        for r in pending {
            let mut labels: Vec<NameRef> = r.labels.iter().map(|t| NameRef::Token(*t)).collect();
            labels.extend(r.pending_labels.iter().map(|l| names.name_ref(graph, Family::Label, l)));
            labels.sort_unstable();
            labels.dedup();
            let mut props: Vec<(NameRef, Value)> = r.props.iter().map(|(t, v)| (NameRef::Token(*t), v.clone())).collect();
            props.extend(
                r.pending_props
                    .iter()
                    .map(|(name, v)| (names.name_ref(graph, Family::Prop, name), v.clone())),
            );
            let one = match props.as_slice() {
                [(prop, v)] => value_print(v).map(|print| (*prop, print)),
                _ => None,
            };
            let Some((prop, print)) = one else {
                rest.push(PendingRest { labels, props });
                continue;
            };
            let v = props.pop().expect("one property").1;
            let key = (labels, prop);
            let i = match at.get(&key) {
                Some(i) => *i,
                None => {
                    groups.push(PendingGroup {
                        labels: key.0.clone(),
                        prop,
                        values: BTreeMap::new(),
                    });
                    at.insert(key, groups.len() - 1);
                    groups.len() - 1
                }
            };
            groups[i].values.entry(print).or_default().push(v);
        }
        Ok(PendingRestrictions {
            names: names.build(graph)?,
            groups,
            printed,
            rest,
        })
    }

    /// Whether node `id`, whose label set is `have`, satisfies one of these.
    fn hit(&self, store: &Store, have: &[u32], id: u64, rec: &Record) -> Option<Hit> {
        let tokens = match self.names.resolve(store) {
            Resolution::Refuse => return Some(Hit::Refused),
            Resolution::Tokens(tokens) => tokens,
        };
        let token = |r: &NameRef| match *r {
            NameRef::Token(t) => Some(t),
            NameRef::Pending(i) => tokens.get(i).copied().flatten(),
        };
        let carries = |labels: &[NameRef]| labels.iter().all(|l| token(l).is_some_and(|t| have.contains(&t)));
        // An absent property is no match: `Null eq3 v` is never True. One that
        // does not decode is one ([`Held`]).
        let held_of = |prop: &NameRef| Some(held(id, rec.get(PropertyId(token(prop)?))?));
        let value_of = |prop: &NameRef| match held_of(prop)? {
            Held::Value(v) => Some(v),
            Held::Hidden | Held::Unreadable => None,
        };
        let unread = |prop: &NameRef| matches!(held_of(prop), Some(Held::Unreadable));
        for g in &self.groups {
            if !carries(&g.labels) {
                continue;
            }
            let Some(v) = value_of(&g.prop) else {
                if unread(&g.prop) {
                    return Some(Hit::Pending);
                }
                continue;
            };
            let Some(asked) = value_print(&v).and_then(|print| g.values.get(&print)) else {
                continue;
            };
            if asked.iter().any(|want| v.eq3(want) == Truth::True) {
                return Some(Hit::Pending);
            }
        }
        for g in &self.printed {
            if carries(&g.labels)
                && (g.props.iter().any(unread)
                    || joined_print(g.props.iter().map(|prop| value_of(prop).as_ref().and_then(value_print)))
                        .is_some_and(|print| g.prints.contains(&print)))
            {
                return Some(Hit::Pending);
            }
        }
        for r in &self.rest {
            if carries(&r.labels)
                && r.props
                    .iter()
                    .all(|(prop, want)| unread(prop) || value_of(prop).is_some_and(|v| v.eq3(want) == Truth::True))
            {
                return Some(Hit::Pending);
            }
        }
        None
    }
}

/// The [`ChangeGuard`] a transaction's restrictions become. It keeps no
/// handle of the store: the commit lends it the store it holds under its
/// latch, so building one writes none of the counts every holder of the
/// store's handle shares (ledger L-1648).
pub(crate) struct PredicateGuard {
    /// The `nodes` prefix, and its encoding. A changed key outside the encoding
    /// is not a node record and no node restriction can speak about it; the
    /// prefix itself is what the re-read takes.
    nodes: engram_key::KeyPrefix,
    nodes_prefix: Vec<u8>,
    /// The restrictions that name ONE property, by their labels and that
    /// property (ledger L-2307): a changed row's own value is looked up
    /// among a group's, where every restriction was tested in turn. A
    /// thousand rows of an UNWIND, or the values of a WHERE's list, are one
    /// group.
    groups: Vec<ValueGroup>,
    /// The others, tested one at a time: no property, several, or a value no
    /// print orders. Each with what a change must touch to refuse
    /// (`Restriction::guard_demand`).
    rest: Vec<(Restriction, ReadDemand, Asked)>,
    /// Those held past the transaction's cap by the prints of their values
    /// ([`PrintedGroup`], ledger L-2770), and the ones that ask for each
    /// label first, so a changed node is held to its own labels' alone,
    /// however many labels a statement asked under. One of no label is under
    /// `None`.
    printed: Vec<PrintedGroup>,
    printed_under: BTreeMap<Option<u32>, Vec<usize>>,
    /// Every demand of `groups`, `printed` and `rest` together (ledger L-2522): a
    /// changed node none of them meets is never read, unless a pending
    /// restriction is held.
    any_demand: ReadDemand,
    /// The restrictions that named a name with no token when they were read
    /// (ledger L-2373), or `None` where none did: tested once the names are
    /// found under the latch. A guard is built for one commit and consulted
    /// under its latch alone ([`PendingNames`]).
    pending: Option<PendingRestrictions>,
}

/// The one-property restrictions that share their labels and their property:
/// the values they ask for, under [`value_print`], each with what a change
/// must touch to refuse (`Restriction::guard_demand`, ledger L-2522).
struct ValueGroup {
    labels: Vec<u32>,
    prop: u32,
    values: BTreeMap<u64, Vec<(Value, ReadDemand, Asked)>>,
}

/// A print two values share where `eq3` can call them equal: a number by its
/// value as a float (an integer and the float it equals print alike, as they
/// are equal; zero and minus zero too), a string by its text, a boolean by
/// itself. A temporal by its kind and every field (ledger L-2770): `eq3` calls
/// two of one kind equal where every field is, a zoned time or datetime by its
/// offset and its zone's name with the rest, a duration by its parts, and never
/// two of different kinds. A point by its system and coordinates, as two equal
/// ones are the same bits. A list by its length and its values' prints, as
/// `eq3` compares it value by value. `None` for a value that is none of these
/// (a map, a vector, a matrix), for a NaN, which equals nothing, and for a
/// list that holds one of them or a null: a restriction on such a value is
/// tested as it always was.
/// Sharing a print says nothing; `eq3` is asked of the few that share one.
fn value_print(v: &Value) -> Option<u64> {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    print_into(v, &mut h).then(|| h.finish())
}

/// [`value_print`]'s value into `h`, or `false` where it has none.
fn print_into<H: std::hash::Hasher>(v: &Value, h: &mut H) -> bool {
    use std::hash::Hash;
    match v {
        Value::Bool(b) => (1u8, *b).hash(h),
        Value::Int(i) => (2u8, ((*i as f64) + 0.0).to_bits()).hash(h),
        Value::Float(f) if f.is_nan() => return false,
        Value::Float(f) => (2u8, (*f + 0.0).to_bits()).hash(h),
        Value::Str(s) => (3u8, s).hash(h),
        Value::Date(days) => (4u8, *days).hash(h),
        Value::LocalTime(nanos) => (5u8, *nanos).hash(h),
        Value::Time { nanos, offset_seconds } => (6u8, *nanos, *offset_seconds).hash(h),
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => (7u8, *epoch_seconds, *nanos, *offset_seconds, zone).hash(h),
        Value::LocalDateTime { epoch_seconds, nanos } => (8u8, *epoch_seconds, *nanos).hash(h),
        Value::Duration {
            months,
            days,
            seconds,
            nanos,
        } => (9u8, *months, *days, *seconds, *nanos).hash(h),
        Value::Point(p) => {
            let mut key = Vec::with_capacity(28);
            p.key_into(&mut key);
            (11u8, key).hash(h);
        }
        Value::List(items) => {
            (10u8, items.len()).hash(h);
            return items.iter().all(|v| print_into(v, h));
        }
        _ => return false,
    }
    true
}

/// What differs between two versions of a node's record, as a commit's tag of
/// it says it (ledger L-2522): the labels, and each property set, changed or
/// removed.
fn changed_between(was: &Record, now: &Record) -> ReadDemand {
    let set = now.iter().filter(|(pid, v)| was.get(*pid) != Some(*v)).map(|(pid, _)| pid);
    let removed = was.iter().filter(|(pid, _)| now.get(*pid).is_none()).map(|(pid, _)| pid);
    set.chain(removed).fold(ReadDemand::NOTHING, |changed, pid| {
        changed.with(if pid == P_LABELS {
            ReadDemand::LABELS
        } else {
            ReadDemand::property(pid.0)
        })
    })
}

impl PredicateGuard {
    /// The guard of `restrictions`. Fails only where a name read with no token
    /// cannot be named in a keyed dictionary whose key is refused
    /// ([`PendingNamesBuilder::build`]).
    pub(crate) fn new(graph: &Graph, restrictions: &Restrictions) -> Result<PredicateGuard, GraphError> {
        let nodes = graph.nodes_prefix();
        let mut nodes_prefix = Vec::with_capacity(engram_key::PREFIX_LEN);
        nodes.encode_into(&mut nodes_prefix);
        let mut groups: Vec<ValueGroup> = Vec::new();
        let mut at: BTreeMap<(Vec<u32>, u32), usize> = BTreeMap::new();
        let mut rest = Vec::new();
        let mut pending = Vec::new();
        let mut any_demand = ReadDemand::NOTHING;
        for r in &restrictions.all {
            if r.is_pending() {
                pending.push(r);
                continue;
            }
            let demand = r.guard_demand();
            any_demand = any_demand.with(demand);
            let also: Asked = r.also.iter().map(|c| c.resolved(graph)).collect();
            let one = match r.props.as_slice() {
                [(prop, v)] => value_print(v).map(|print| (*prop, v, print)),
                _ => None,
            };
            let Some((prop, v, print)) = one else {
                rest.push((r.clone(), demand, also));
                continue;
            };
            let i = *at.entry((r.labels.clone(), prop)).or_insert_with(|| {
                groups.push(ValueGroup {
                    labels: r.labels.clone(),
                    prop,
                    values: BTreeMap::new(),
                });
                groups.len() - 1
            });
            groups[i].values.entry(print).or_default().push((v.clone(), demand, also));
        }
        let mut printed = Vec::new();
        let mut printed_under: BTreeMap<Option<u32>, Vec<usize>> = BTreeMap::new();
        let mut past = Vec::new();
        for g in restrictions.past.iter().flat_map(|p| &p.groups) {
            if g.is_pending() {
                past.push(g);
                continue;
            }
            any_demand = any_demand.with(g.demand);
            printed_under.entry(g.labels.first().copied()).or_default().push(printed.len());
            printed.push(g.clone());
        }
        let pending = if pending.is_empty() && past.is_empty() {
            None
        } else {
            Some(PendingRestrictions::build(graph, &pending, &past)?)
        };
        Ok(PredicateGuard {
            nodes,
            nodes_prefix,
            groups,
            rest,
            printed,
            printed_under,
            any_demand,
            pending,
        })
    }
}

/// The equalities a transaction holds past its cap at most (ledger L-2770):
/// some 14 MB by the layout. Past them a label is held whole.
pub(crate) const PRINTS_PER_TXN_MAX: usize = 1_000_000;

/// What a group of them is counted as beside its prints: its names and its
/// place, about what as many prints take.
const PRINTED_GROUP_COUNTS_AS: usize = 32;

/// EQUALITIES HELD BY THE PRINT OF THEIR VALUES, past the transaction's cap
/// (ledger L-2770): those of one set of labels, over one set of properties,
/// read with one demand. A [`Restriction`] is some three hundred bytes, which
/// is what the cap bounds; the latch looks a changed node's value up among a
/// group's prints, however many there are.
///
/// The labels are the ones the predicate was registered under, as the caller
/// gave them for its row, and part of the group's key: a statement whose rows
/// ask under different labels makes a group for each.
///
/// A SUPERSET. Values `eq3` can call equal share a print ([`value_print`]),
/// so a node that would match is never missed. Two that share one and are not
/// equal refuse a commit that could have stood.
#[derive(Debug, Clone)]
struct PrintedGroup {
    labels: Vec<u32>,
    pending_labels: Vec<String>,
    /// The properties the prints are of, with the pending ones after them:
    /// the order the prints of one node are joined in ([`joined_print`]).
    props: Vec<u32>,
    pending_props: Vec<String>,
    /// [`Restriction::guard_demand`]'s.
    demand: ReadDemand,
    prints: Arc<BTreeSet<u64>>,
}

impl PrintedGroup {
    fn is_pending(&self) -> bool {
        !self.pending_labels.is_empty() || !self.pending_props.is_empty()
    }
}

/// A group's labels, pending labels, properties, pending properties and
/// demand.
type PrintedKey = (Vec<u32>, Vec<String>, Vec<u32>, Vec<String>, u64);

/// The [`PrintedGroup`]s of a transaction, each found by its key.
#[derive(Debug, Clone, Default)]
struct PastTheCap {
    groups: Vec<PrintedGroup>,
    at: BTreeMap<PrintedKey, usize>,
    /// Their prints, and [`PRINTED_GROUP_COUNTS_AS`] for each group.
    held: usize,
}

/// What became of a restriction handed over past the cap
/// ([`Restrictions::insert_past_the_cap`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PastCap {
    /// It is held, and was not before.
    Held,
    /// It was held already.
    HeldAlready,
    /// It is not held, for want of room or of any value with a print: its
    /// labels are to be held whole.
    Whole,
}

/// One print of the prints of several values, in their order: a value's own
/// where there is one, and `None` where any has none, or there are none.
fn joined_print(prints: impl Iterator<Item = Option<u64>>) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let mut joined: Option<u64> = None;
    for print in prints {
        let print = print?;
        joined = Some(match joined {
            None => print,
            Some(before) => {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                (before, print).hash(&mut h);
                h.finish()
            }
        });
    }
    joined
}

/// A TRANSACTION'S RESTRICTIONS, each held once (ledger L-2307).
///
/// A statement registers one for each value its start is found by: a row of
/// an UNWIND, a value of a WHERE's list, up to 10,000 a transaction. Each
/// was looked for among all the transaction held before it was added, so N
/// of them cost N squared over two comparisons. They are kept here under a
/// print of their content, and one is looked for among those that share its
/// print: the same answer, by a lookup.
///
/// They also remember the last few starts sought by a constant map whose
/// restriction they hold (ledger L-2451), as one value with the set: a
/// start is remembered only as its restriction is held, and goes wherever
/// the set goes ([`Restrictions::holds_start`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Restrictions {
    all: Vec<Restriction>,
    by_print: BTreeMap<u64, Vec<u32>>,
    starts: Vec<HeldStart>,
    /// Those past the transaction's cap (ledger L-2770). Nothing is
    /// allocated for a transaction under it.
    past: Option<Box<PastTheCap>>,
}

/// How many starts a transaction's restrictions remember
/// ([`Restrictions::holds_start`]): a stated bound, the size of a shortcut
/// and nothing more. A row evaluates a few starts sought by a constant map;
/// one past these is registered as it would be without the shortcut.
const STARTS_HELD_MAX: usize = 8;

/// A start sought by a constant map whose restriction is held, as its
/// statement asked for it (ledger L-2451): its labels, and each key of its
/// map with the value it evaluated to, in the map's order.
#[derive(Debug, Clone)]
struct HeldStart {
    labels: Vec<String>,
    props: Vec<(String, Value)>,
    /// What its statement read of the node (ledger L-2522): a start asked
    /// for with a demand this does not hold registers again, so the held
    /// restriction holds that demand too.
    demand: ReadDemand,
}

/// Whether `held` is `v` as a restriction keeps a value: of one kind, and
/// equal as that kind, a float by its bits (a NaN is only the same NaN).
/// Never Cypher's equality: the integer 9 is not the float 9.0 here. Any
/// other kind is never the same, which costs a start only its shortcut.
fn same_value(v: &Value, held: &Value) -> bool {
    match (v, held) {
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Int(a), Value::Int(b)) => a == b,
        (Value::Float(a), Value::Float(b)) => a.to_bits() == b.to_bits(),
        (Value::Str(a), Value::Str(b)) => a == b,
        _ => false,
    }
}

/// Whether [`same_value`] can answer for `v`: one of the four kinds it
/// compares. A start holding any other kind is not remembered
/// ([`Restrictions::insert_start`]): it would never be found again.
fn answerable(v: &Value) -> bool {
    matches!(v, Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::Str(_))
}

/// Whether the literal or parameter `e` is `held`, by [`same_value`],
/// building no value: a parameter is read from `params`.
fn entry_is(e: &Expr, held: &Value, params: &BTreeMap<String, Value>) -> bool {
    match (e, held) {
        (Expr::Param(p), _) => params.get(p).is_some_and(|v| same_value(v, held)),
        (Expr::Bool(a), Value::Bool(b)) => a == b,
        (Expr::Int(a), Value::Int(b)) => a == b,
        (Expr::Float(a), Value::Float(b)) => a.to_bits() == b.to_bits(),
        (Expr::Str(a), Value::Str(b)) => a == b,
        _ => false,
    }
}

impl Restrictions {
    /// How many are held one by one.
    pub(crate) fn len(&self) -> usize {
        self.all.len()
    }

    /// How many are held past the cap by their print, a group counted as
    /// [`PRINTED_GROUP_COUNTS_AS`] more.
    pub(crate) fn past_the_cap(&self) -> usize {
        self.past.as_ref().map_or(0, |p| p.held)
    }

    /// Whether none is held.
    pub(crate) fn is_empty(&self) -> bool {
        self.all.is_empty() && self.past.is_none()
    }

    /// Hold `r` by the print of its values, where [`PastTheCap`] has room
    /// under `room` for it (ledger L-2770).
    ///
    /// A value with no print ([`value_print`]: a map, a NaN) is left out, and `r` held by its other values: wider, so nothing it matches is
    /// missed. With none left it is not held here.
    pub(crate) fn insert_past_the_cap(&mut self, r: &Restriction, room: usize) -> PastCap {
        let one_by_one = self.by_print.get(&r.print()).is_some_and(|under| {
            under.iter().any(|i| {
                let held = &self.all[*i as usize];
                held.same_predicate(r) && held.demand.with(r.demand) == held.demand
            })
        });
        if one_by_one {
            return PastCap::HeldAlready;
        }
        let printed = |v: &Value| value_print(v).is_some();
        let named: Vec<&(u32, Value)> = r.props.iter().filter(|(_, v)| printed(v)).collect();
        let pending: Vec<&(String, Value)> = r.pending_props.iter().filter(|(_, v)| printed(v)).collect();
        let values = named.iter().map(|(_, v)| v).chain(pending.iter().map(|(_, v)| v));
        let Some(print) = joined_print(values.map(value_print)) else {
            return PastCap::Whole;
        };
        let demand = r.guard_demand();
        let key: PrintedKey = (
            r.labels.clone(),
            r.pending_labels.clone(),
            named.iter().map(|(t, _)| *t).collect(),
            pending.iter().map(|(name, _)| name.clone()).collect(),
            demand.bits(),
        );
        let past = self.past.get_or_insert_with(Box::default);
        let found = past.at.get(&key).copied();
        if found.is_some_and(|i| past.groups[i].prints.contains(&print)) {
            return PastCap::HeldAlready;
        }
        let takes = if found.is_some() { 1 } else { 1 + PRINTED_GROUP_COUNTS_AS };
        if past.held + takes > room {
            return PastCap::Whole;
        }
        past.held += takes;
        let i = found.unwrap_or_else(|| {
            let (labels, pending_labels, props, pending_props, _) = key.clone();
            past.groups.push(PrintedGroup {
                labels,
                pending_labels,
                props,
                pending_props,
                demand,
                prints: Arc::default(),
            });
            past.at.insert(key, past.groups.len() - 1);
            past.groups.len() - 1
        });
        Arc::make_mut(&mut past.groups[i].prints).insert(print);
        PastCap::Held
    }

    /// Hold `r`, once: whether it was not held already. One held already
    /// takes `r`'s demand beside its own (ledger L-2522).
    pub(crate) fn insert(&mut self, r: Restriction) -> bool {
        let Restrictions { all, by_print, .. } = self;
        let under = by_print.entry(r.print()).or_default();
        if let Some(i) = under.iter().find(|i| all[**i as usize].same_predicate(&r)) {
            let held = &mut all[*i as usize];
            held.demand = held.demand.with(r.demand);
            return false;
        }
        under.push(all.len() as u32);
        all.push(r);
        true
    }

    /// Hold `r`, once, as [`Restrictions::insert`] does, and remember the
    /// start it was built for: `labels`, and `props` as the start's constant
    /// map evaluated (ledger L-2451). Remembered here alone, with `r` held,
    /// so every start [`Restrictions::holds_start`] answers for has its
    /// restriction in this set; past [`STARTS_HELD_MAX`] the oldest is let
    /// go. A start holding a value of a kind [`same_value`] cannot answer
    /// for ([`answerable`]) is not remembered: it would be missed on every
    /// row, pushed again each time, and push the others out. Such a start
    /// registers on every row, as it did before there was a shortcut.
    pub(crate) fn insert_start(&mut self, r: Restriction, labels: &[String], props: &[(String, Value)]) -> bool {
        let demand = r.demand;
        let new = self.insert(r);
        if !props.iter().all(|(_, v)| answerable(v)) {
            return new;
        }
        if self.starts.len() >= STARTS_HELD_MAX {
            self.starts.remove(0);
        }
        self.starts.push(HeldStart {
            labels: labels.to_vec(),
            props: props.to_vec(),
            demand,
        });
        new
    }

    /// Whether the restriction of a start of `labels` sought by the map
    /// `entries`, each a literal or a parameter read from `params`, is held
    /// (ledger L-2451): a remembered start with the same labels, and the same
    /// keys in the same order with the same values ([`entry_is`]). Builds
    /// nothing, so a start its site evaluates for every row costs a
    /// comparison after its first.
    ///
    /// The restriction held may be the pending form (ledger L-2373): a start
    /// first read while its label or key had no token is held by name, and
    /// still answers for the start after the name is minted, where building
    /// it again would add the form by token beside it. The pending form
    /// covers what the token form would: the guard looks its names up again
    /// under the latch ([`PendingRestrictions`]), so a node committed with
    /// the name minted meanwhile is tested by its token, and where a first
    /// mint keyed the dictionary after the name was read, so that the name
    /// cannot be looked up, the commit is refused.
    pub(crate) fn holds_start(
        &self,
        labels: &[String],
        entries: &[(String, Expr)],
        params: &BTreeMap<String, Value>,
        demand: ReadDemand,
    ) -> bool {
        self.starts.iter().any(|h| {
            h.labels.as_slice() == labels
                && h.demand.with(demand) == h.demand
                && h.props.len() == entries.len()
                && h.props.iter().zip(entries).all(|((hk, hv), (k, e))| hk == k && entry_is(e, hv, params))
        })
    }

    /// What the remembered starts hold, in bytes: their part of a
    /// transaction's held bytes ([`crate::GraphTxn::held_bytes`]).
    pub(crate) fn starts_held_bytes(&self) -> u64 {
        let text = |s: &String| std::mem::size_of::<String>() + s.len();
        let value = |v: &Value| std::mem::size_of::<Value>() + if let Value::Str(s) = v { s.len() } else { 0 };
        self.starts
            .iter()
            .map(|h| {
                std::mem::size_of::<HeldStart>()
                    + h.labels.iter().map(text).sum::<usize>()
                    + h.props.iter().map(|(k, v)| text(k) + value(v)).sum::<usize>()
            })
            .sum::<usize>() as u64
    }
}

impl ChangeGuard for PredicateGuard {
    fn conflicts(&self, store: &Store, key: &[u8], is_put: bool) -> bool {
        self.conflicts_changed(store, key, is_put, ReadDemand::WHOLE)
    }

    /// THE BEFORE AND THE AFTER (ledger L-2522). The node is tested as the
    /// store holds it now, its version after every commit since our
    /// snapshot. What it was before is told by `changed`, those commits'
    /// tags together: a restriction it matches now is held against it only
    /// where `changed` meets the restriction's demand
    /// (`Restriction::guard_demand`). A change that meets neither its labels
    /// nor a property its equalities test cannot have changed whether it
    /// matches, so it matched before too, and one that meets nothing its
    /// statements read of it left every value they read as they read it. A
    /// create or a delete is tagged whole, and meets every demand.
    ///
    /// The split: the restrictions catch a row APPEARING, a node that matches
    /// after the change where only its labels or a property its predicate
    /// tests could have made it match; the read set catches a row CHANGED or
    /// LEAVING, a node the reader read with a demand that holds the
    /// properties its `WHERE` tests.
    fn conflicts_changed(&self, store: &Store, key: &[u8], is_put: bool, changed: ReadDemand) -> bool {
        // A TOMBSTONE is a deletion. It cannot be a phantom — a phantom is a
        // row that APPEARED — and read-set validation already covers the case
        // where we read the row before it was deleted. Testing it would also
        // be meaningless: there is no record left to test.
        if !is_put {
            return false;
        }
        if !key.starts_with(&self.nodes_prefix) {
            return false;
        }
        let Some(body) = key.get(self.nodes_prefix.len()..) else {
            return false;
        };
        // A node record's body is its id; the id is what an encrypted value
        // in it opens bound to. Any other body names no node.
        let Ok(id) = <[u8; 8]>::try_from(body).map(u64::from_be_bytes) else {
            return false;
        };
        if self.pending.is_none() && !self.any_demand.meets(changed) {
            counted!("graph.a node changed since the snapshot touched nothing any restriction's statement read");
            return false;
        }
        self.node_matches(store, id, changed)
    }

    /// A node record's put, the one key [`ChangeGuard::conflicts`] reads
    /// for: every other key it answers `false` from the key alone, so the
    /// store's bound on the pass counts only these (ledger L-2451).
    fn examines(&self, key: &[u8], is_put: bool) -> bool {
        is_put && key.len() == self.nodes_prefix.len() + 8 && key.starts_with(&self.nodes_prefix)
    }

    /// The node records of its graph.
    fn examines_under(&self) -> &[u8] {
        &self.nodes_prefix
    }

    /// The two versions of the record compared (ledger L-2773): the net change,
    /// where the window's tags are each commit's together. A property set and
    /// set back is none, and what the reader read of it stands. A value sealed
    /// in a column differs whenever it was written, which refuses more, never
    /// less. The whole record where either version is not to be had: a node
    /// made since, or a history no longer held back to `at`.
    fn changed_since(&self, store: &Store, key: &[u8], at: u64) -> ReadDemand {
        let Some(body) = key.strip_prefix(self.nodes_prefix.as_slice()).filter(|b| b.len() == 8) else {
            return ReadDemand::WHOLE;
        };
        if at < store.view_floor() {
            return ReadDemand::WHOLE;
        }
        let read = |ts| store.get_at(&self.nodes, body, ts).and_then(|b| Record::decode(&b).ok());
        match (read(at), read(u64::MAX)) {
            (Some(was), Some(now)) => changed_between(&was, &now),
            _ => ReadDemand::WHOLE,
        }
    }

    fn walk_turn(&self) -> Result<Box<dyn std::any::Any>, StoreError> {
        let turn = crate::walk_turns::take((self.nodes.realm.0, self.nodes.namespace.0))?;
        Ok(Box::new(turn))
    }

    fn walks_on(&self) -> Result<(), StoreError> {
        if crate::cancel::cancel_requested() {
            return Err(StoreError::Stopped);
        }
        Ok(())
    }

    fn in_hold(&self, n: usize) {
        if let Some(pending) = &self.pending {
            pending.names.in_hold(n);
        }
    }
}

impl PredicateGuard {
    /// Whether node `id`, as the store holds it now, satisfies one of the
    /// guard's restrictions: a changed node record ([`ChangeGuard`]), or the
    /// far end of a relationship committed under a MERGE's range
    /// ([`MergeEndFilter`]). Counted as what it found. A restriction is held
    /// against it only where `changed`, what the commits since the snapshot
    /// changed of it, meets the restriction's demand (ledger L-2522): whole
    /// where that is not known.
    fn node_matches(&self, store: &Store, id: u64, changed: ReadDemand) -> bool {
        match self.hit(store, id, changed) {
            None => false,
            Some(Hit::Minted) => {
                counted!("graph.a restriction matched a concurrently committed node");
                true
            }
            Some(Hit::Pending) => pending_phantom(),
            Some(Hit::Refused) => refused_unkeyed(),
        }
    }

    /// Whether node `id`, whose label set is `have`, holds the values of one
    /// of the restrictions held by print (ledger L-2770): of the groups under
    /// its own labels alone.
    fn printed_hit(&self, have: &[u32], id: u64, rec: &Record, changed: ReadDemand) -> bool {
        // An absent property is no match, and one that does not decode is one
        // ([`Held`]).
        let print_of = |prop: &u32| match held(id, rec.get(PropertyId(*prop))?) {
            Held::Value(v) => value_print(&v),
            Held::Hidden | Held::Unreadable => None,
        };
        let unread = |prop: &u32| rec.get(PropertyId(*prop)).is_some_and(|t| matches!(held(id, t), Held::Unreadable));
        have.iter()
            .map(|l| Some(*l))
            .chain([None])
            .filter_map(|first| self.printed_under.get(&first))
            .flatten()
            .map(|i| &self.printed[*i])
            .any(|g| {
                g.demand.meets(changed)
                    && g.labels.iter().all(|want| have.contains(want))
                    && (joined_print(g.props.iter().map(print_of)).is_some_and(|print| g.prints.contains(&print))
                        || g.props.iter().any(unread))
            })
    }

    /// What [`PredicateGuard::node_matches`] found, uncounted.
    fn hit(&self, store: &Store, id: u64, changed: ReadDemand) -> Option<Hit> {
        let body = id.to_be_bytes();
        let body = body.as_slice();
        // THE RE-READ, which is the design decision the plan names explicitly:
        // do not widen the commit ring to carry values — it is a hot, latched
        // structure — and re-read the changed row instead. Changed rows are
        // recent by construction, so this lands in the tail or the newest
        // segment, and after §0.1 that lookup is O(1) per segment rather than a
        // rescan.
        let Some(bytes) = store.get_at(&self.nodes, body, u64::MAX) else {
            return None; // gone by the time we looked: not a row we can match
        };
        let Ok(rec) = Record::decode(&bytes) else {
            return None;
        };
        // An undecodable record is not something to guess about. Treating
        // it as a match would abort a healthy commit on a corrupt
        // neighbour; treating it as a non-match keeps today's behaviour.
        let Ok(have) = decode_label_set(rec.get(P_LABELS)) else {
            return None;
        };
        // The groups: this row's own value of the group's property, looked
        // up among the values the group's restrictions ask for.
        for g in &self.groups {
            if !g.labels.iter().all(|want| have.contains(want)) {
                continue;
            }
            let Some(tagged) = rec.get(PropertyId(g.prop)) else {
                continue; // absent property: `Null eq3 v` is never True
            };
            let v = match held(id, tagged) {
                Held::Value(v) => v,
                Held::Hidden => continue,
                Held::Unreadable => {
                    let asked = |(_, demand, also): &(Value, ReadDemand, Asked)| demand.meets(changed) && passes(also, &have, id, &rec);
                    if g.values.values().flatten().any(asked) {
                        return Some(Hit::Minted);
                    }
                    continue;
                }
            };
            let Some(asked) = value_print(&v).and_then(|print| g.values.get(&print)) else {
                continue;
            };
            if asked
                .iter()
                .any(|(want, demand, also)| demand.meets(changed) && v.eq3(want) == Truth::True && passes(also, &have, id, &rec))
            {
                return Some(Hit::Minted);
            }
        }
        if !self.printed.is_empty() && self.printed_hit(&have, id, &rec, changed) {
            return Some(Hit::Minted);
        }
        for (r, demand, also) in &self.rest {
            if demand.meets(changed) && r.matches_labelled(&have, id, &rec) && passes(also, &have, id, &rec) {
                return Some(Hit::Minted);
            }
        }
        self.pending.as_ref().and_then(|p| p.hit(store, &have, id, &rec))
    }
}

/// The filter of the range of every node's outgoing adjacency rows a
/// transaction's hop read by its types, not from a start (ledger L-2285): a
/// walk driven from the types' relationships, or one whose peers a set
/// carried back from a sparse hop skipped. Another's relationship committed
/// under it refuses the commit only where it is of one of the types: among
/// them, those that had no token when they were read (ledger L-2373), once
/// one has. Built for one commit and consulted under its latch alone
/// ([`PendingNames`]).
pub(crate) struct TypeFilter {
    tokens: std::collections::BTreeSet<u32>,
    /// The types read with no token that have one now, minted since: a row of
    /// one is counted as such a phantom.
    minted_since: std::collections::BTreeSet<u32>,
    /// The types read with no token that had none still when the filter was
    /// built, or `None` where every type had one.
    pending: Option<PendingNames>,
    /// How long the range's logical key's prefix is: the adjacency row's body
    /// starts there.
    prefix_len: usize,
    /// Whether a delete under the range refuses the commit
    /// ([`RangeFilter::refuses_deletes`]): a read of the types recorded not
    /// each row it read.
    deletes: bool,
}

impl TypeFilter {
    /// The filter of the types `tokens`, and of the types `pending` read with
    /// no token: each of those by its token where it has one now; `deletes`,
    /// whether a delete under it refuses. Fails only as
    /// [`PendingNamesBuilder::build`] does.
    pub(crate) fn new(
        graph: &Graph,
        tokens: std::collections::BTreeSet<u32>,
        pending: &std::collections::BTreeSet<String>,
        prefix_len: usize,
        deletes: bool,
    ) -> Result<TypeFilter, GraphError> {
        let mut names = PendingNamesBuilder::default();
        let mut minted_since = std::collections::BTreeSet::new();
        for name in pending {
            if let NameRef::Token(t) = names.name_ref(graph, Family::Type, name) {
                minted_since.insert(t);
            }
        }
        let pending = if names.is_empty() { None } else { Some(names.build(graph)?) };
        Ok(TypeFilter {
            tokens,
            minted_since,
            pending,
            prefix_len,
            deletes,
        })
    }
}

impl RangeFilter for TypeFilter {
    fn admits(&self, store: &Store, key: &[u8]) -> bool {
        // tag, node, type: the type follows the node.
        let Some(t) = key.get(self.prefix_len + 9..self.prefix_len + 13) else {
            return true; // no adjacency row: the filter cannot tell, so it refuses
        };
        let t = u32::from_be_bytes(t.try_into().expect("four bytes"));
        if self.tokens.contains(&t) {
            return true;
        }
        if self.minted_since.contains(&t) {
            return pending_phantom();
        }
        let Some(pending) = &self.pending else {
            return false;
        };
        match pending.resolve(store) {
            Resolution::Refuse => refused_unkeyed(),
            Resolution::Tokens(tokens) if tokens.contains(&Some(t)) => pending_phantom(),
            Resolution::Tokens(_) => false,
        }
    }

    fn refuses_deletes(&self) -> bool {
        self.deletes
    }

    fn in_hold(&self, n: usize) {
        if let Some(pending) = &self.pending {
            pending.in_hold(n);
        }
    }
}

/// What narrows a node's range of adjacency rows on one side, read by hops
/// over a relationship type that had no token when they read it (ledger
/// L-2373), as `hop_whole`'s point keys and `merge_ends`' filters narrow a
/// minted type's range: the bound ends the hops reached for, and the patterns
/// of the ends they looked for. `None` in its place holds it whole for the
/// type.
#[derive(Debug, Clone, Default)]
pub(crate) struct PendingTypeEnds {
    pub(crate) peers: std::collections::BTreeSet<u64>,
    pub(crate) ends: Restrictions,
}

/// The filter of a node's adjacency rows on one side (`side ‖ node`), read
/// by hops over a relationship type that had no token when they read it
/// (ledger L-2373). Another's relationship committed under it refuses the
/// commit only where it is of that type, once the type has a token, and goes
/// to an end the hops would have reached: any end, where the range is held
/// whole for the type; a bound end the hops reached for; or an end their
/// patterns match. Built for one commit and consulted under its latch alone
/// ([`PendingNames`]).
pub(crate) struct PendingTypeFilter {
    ty: NameRef,
    names: std::sync::Arc<PendingNames>,
    /// Held whole for the type.
    whole: bool,
    peers: std::collections::BTreeSet<u64>,
    ends: Option<PredicateGuard>,
    /// How long the range's logical key's prefix is: the adjacency row's body
    /// starts there.
    prefix_len: usize,
}

impl PendingTypeFilter {
    /// The filter of the type `ty`, among `names`, narrowed by `ends`, or held
    /// whole for the type where that is `None`. Fails only as
    /// [`PendingNamesBuilder::build`] does.
    pub(crate) fn new(
        graph: &Graph,
        ty: NameRef,
        names: std::sync::Arc<PendingNames>,
        ends: Option<&PendingTypeEnds>,
        prefix_len: usize,
    ) -> Result<PendingTypeFilter, GraphError> {
        let guard = match ends.filter(|e| !e.ends.is_empty()) {
            Some(e) => Some(PredicateGuard::new(graph, &e.ends)?),
            None => None,
        };
        Ok(PendingTypeFilter {
            ty,
            names,
            whole: ends.is_none(),
            peers: ends.map(|e| e.peers.clone()).unwrap_or_default(),
            ends: guard,
            prefix_len,
        })
    }

    /// The names of `types` read with no token, each by its token where it has
    /// one now, and the [`PendingNames`] of the rest, for the filters of one
    /// commit. Fails only as [`PendingNamesBuilder::build`] does.
    pub(crate) fn names<'a>(
        graph: &Graph,
        types: impl Iterator<Item = &'a String>,
    ) -> Result<(Vec<NameRef>, std::sync::Arc<PendingNames>), GraphError> {
        let mut names = PendingNamesBuilder::default();
        let refs = types.map(|t| names.name_ref(graph, Family::Type, t)).collect();
        Ok((refs, std::sync::Arc::new(names.build(graph)?)))
    }
}

impl RangeFilter for PendingTypeFilter {
    fn admits(&self, store: &Store, key: &[u8]) -> bool {
        // tag, node, type, peer, relationship: the type, then the far end.
        let (Some(t), Some(peer)) = (
            key.get(self.prefix_len + 9..self.prefix_len + 13),
            key.get(self.prefix_len + 13..self.prefix_len + 21),
        ) else {
            return true; // no adjacency row: the filter cannot tell, so it refuses
        };
        let t = u32::from_be_bytes(t.try_into().expect("four bytes"));
        let token = match self.ty {
            NameRef::Token(token) => Some(token),
            NameRef::Pending(i) => match self.names.resolve(store) {
                Resolution::Refuse => return refused_unkeyed(),
                Resolution::Tokens(tokens) => tokens.get(i).copied().flatten(),
            },
        };
        if token != Some(t) {
            return false;
        }
        let peer = u64::from_be_bytes(peer.try_into().expect("eight bytes"));
        if self.whole || self.peers.contains(&peer) {
            return pending_phantom();
        }
        match self.ends.as_ref().and_then(|e| e.hit(store, peer, ReadDemand::WHOLE)) {
            None => false,
            Some(Hit::Refused) => refused_unkeyed(),
            Some(Hit::Minted | Hit::Pending) => pending_phantom(),
        }
    }

    fn in_hold(&self, n: usize) {
        self.names.in_hold(n);
        if let Some(ends) = &self.ends {
            ChangeGuard::in_hold(ends, n);
        }
    }
}

/// The filter of a range of a bound node's adjacency rows of one type, read
/// by MERGEs that each created the relationship's other end (ledger L-2256):
/// another's relationship committed under it is a row the MERGEs would have
/// answered only where its far end is a node one of their created ends'
/// patterns matches. Their patterns are one [`PredicateGuard`], so a changed
/// row is read once however many rows MERGEd under the node.
pub(crate) struct MergeEndFilter {
    ends: PredicateGuard,
    /// How long the range's logical key's prefix is: the adjacency row's body
    /// starts there.
    prefix_len: usize,
}

impl MergeEndFilter {
    /// Fails only as [`PredicateGuard::new`] does.
    pub(crate) fn new(graph: &Graph, ends: &Restrictions, prefix_len: usize) -> Result<MergeEndFilter, GraphError> {
        Ok(MergeEndFilter {
            ends: PredicateGuard::new(graph, ends)?,
            prefix_len,
        })
    }
}

impl RangeFilter for MergeEndFilter {
    fn admits(&self, store: &Store, key: &[u8]) -> bool {
        // tag, node, type, peer, relationship: the peer is the far end.
        let Some(peer) = key.get(self.prefix_len + 13..self.prefix_len + 21) else {
            return true; // no adjacency row: the filter cannot tell, so it refuses
        };
        let peer = u64::from_be_bytes(peer.try_into().expect("eight bytes"));
        self.ends.node_matches(store, peer, ReadDemand::WHOLE)
    }

    fn in_hold(&self, n: usize) {
        ChangeGuard::in_hold(&self.ends, n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_key::{Namespace, Realm};

    fn names(labels: &[&str]) -> Vec<String> {
        labels.iter().map(|l| (*l).to_string()).collect()
    }

    /// THE GUARD'S LOOKUP FINDS WHAT A SCAN OF THE RESTRICTIONS FINDS
    /// (ledger L-2307): for every node of an estate and every set of
    /// restrictions tried, the guard built from the set says the node
    /// conflicts exactly where one of the set matches it. The values are the
    /// ones a print could get wrong: an integer and the float it equals, zero
    /// and minus zero, a string that reads as a number, a boolean, a list,
    /// and three numbers at the edge of the float's exact range: 2^53 + 1,
    /// which `eq3` calls equal to neither the float 2^53 nor the integer 2^53
    /// (ledger L-2314), though all three share a print.
    /// A start holding a value the shortcut cannot answer for is not
    /// remembered, its restriction held all the same (ledger L-2451): a list
    /// leaves nothing remembered; an integer is remembered.
    #[test]
    fn a_start_holding_a_value_no_shortcut_answers_is_not_remembered() {
        let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        let labels = names(&["Depot"]);
        let list = vec![("n".to_string(), Value::List(std::sync::Arc::new(vec![Value::Int(9)])))];
        let integer = vec![("n".to_string(), Value::Int(9))];
        let mut set = Restrictions::default();
        let r = Restriction::of_values(&g, &labels, &list).expect("a restriction of a list");
        assert!(set.insert_start(r, &labels, &list), "the list's restriction is held");
        assert_eq!(set.len(), 1);
        assert_eq!(set.starts_held_bytes(), 0, "a start holding a list is not remembered");
        let r = Restriction::of_values(&g, &labels, &integer).expect("a restriction of an integer");
        assert!(set.insert_start(r, &labels, &integer), "the integer's restriction is held");
        assert_eq!(set.len(), 2);
        assert!(set.starts_held_bytes() > 0, "a start holding an integer is remembered");
    }

    #[test]
    fn the_guard_finds_what_a_scan_of_the_restrictions_finds() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let values = [
            Value::Int(1),
            Value::Float(1.0),
            Value::Float(1.5),
            Value::Int(0),
            Value::Float(-0.0),
            Value::Str("x".into()),
            Value::Str("1".into()),
            Value::Bool(true),
            Value::Bool(false),
            Value::List(vec![Value::Int(1)].into()),
            Value::Int(9_007_199_254_740_993),
            Value::Int(9_007_199_254_740_992),
            Value::Float(9_007_199_254_740_992.0),
        ];
        let label_sets: [&[&str]; 3] = [&["A"], &["B"], &["A", "B"]];
        let mut ids = Vec::new();
        for (n, v) in values.iter().enumerate() {
            for labels in label_sets {
                let props =
                    BTreeMap::from([("k".to_string(), v.clone()), ("j".to_string(), Value::Int(n as i64 % 3))]);
                ids.push(g.create_node(&names(labels), &props).expect("a node"));
            }
        }
        // A node with no `k`, and one of another label.
        ids.push(g.create_node(&names(&["A"]), &BTreeMap::from([("j".to_string(), Value::Int(0))])).expect("a node"));
        ids.push(g.create_node(&names(&["C"]), &BTreeMap::from([("k".to_string(), Value::Int(1))])).expect("a node"));

        let mut all = Vec::new();
        let mut held = Restrictions::default();
        for labels in label_sets {
            for v in &values {
                for second in [None, Some(Value::Int(0))] {
                    let mut props = vec![("k".to_string(), v.clone())];
                    if let Some(j) = second {
                        props.push(("j".to_string(), j));
                    }
                    let r = Restriction::of_values(&g, &names(labels), &props).expect("a restriction");
                    assert!(held.insert(r.clone()), "{r:?} was not new");
                    assert!(!held.insert(r.clone()), "{r:?} was held twice");
                    all.push(r);
                }
            }
            all.push(Restriction::of_values(&g, &names(labels), &[]).expect("a label's restriction"));
        }
        assert_eq!(held.len(), all.len() - label_sets.len());
        // Zero and minus zero are one value to `==`: one restriction, as it
        // was when every restriction held was looked through.
        let zero = Restriction::of_values(&g, &names(&["A"]), &[("k".to_string(), Value::Float(0.0))])
            .expect("a restriction");
        assert!(!held.insert(zero), "zero beside minus zero was held twice");

        let store = g.shared_store();
        let nodes = g.nodes_prefix();
        let mut prefix = Vec::new();
        nodes.encode_into(&mut prefix);
        let check = |set: &[Restriction]| {
            let mut held = Restrictions::default();
            for r in set {
                held.insert(r.clone());
            }
            let guard = PredicateGuard::new(&g, &held).expect("a guard");
            for &id in &ids {
                let mut key = prefix.clone();
                key.extend_from_slice(&id.to_be_bytes());
                let bytes = store.get_at(&nodes, &id.to_be_bytes(), u64::MAX).expect("the node's record");
                let rec = Record::decode(&bytes).expect("the record decodes");
                let scan = set.iter().any(|r| r.matches(id, &rec));
                assert_eq!(guard.conflicts(&store, &key, true), scan, "node {id} against {set:?}");
            }
        };
        for r in &all {
            check(std::slice::from_ref(r));
        }
        check(&all);
        // The single-property restrictions alone, the others alone, and every third.
        let (single, other): (Vec<Restriction>, Vec<Restriction>) = all.iter().cloned().partition(|r| r.props.len() == 1);
        check(&single);
        check(&other);
        check(&all.iter().step_by(3).cloned().collect::<Vec<_>>());
    }

    /// A CHANGED ROW WHOSE VALUE THIS VERSION CANNOT READ REFUSES WHOEVER ASKED FOR ONE THERE, by
    /// itself, beside another property and beside a condition; not who asked under another label
    /// or of a property it has not, and not where another property says no.
    #[test]
    fn a_value_that_cannot_be_read_is_taken_for_the_one_asked() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let props = BTreeMap::from([("k".to_string(), Value::Int(1)), ("j".to_string(), Value::Int(2)), ("i".to_string(), Value::Int(3))]);
        let id = g.create_node(&names(&["A"]), &props).expect("a node");
        g.create_node(&names(&["B"]), &BTreeMap::from([("other".to_string(), Value::Int(1))])).expect("a node");
        let (store, nodes) = (g.shared_store(), g.nodes_prefix());
        let mut rec = Record::decode(&store.get_at(&nodes, &id.to_be_bytes(), u64::MAX).expect("the record")).expect("decodes");
        // A list of nothing with a mark no version yet writes behind it.
        rec.set(PropertyId(g.prop_token_peek("k").expect("a token")), vec![0x08, 5, 0, 0, 0, 0, 0, 0, 0, 0x90]);
        store.put(&nodes, &id.to_be_bytes(), engram_store::StoredValue::Plain(rec.encode())).expect("put");
        let mut key = Vec::new();
        nodes.encode_into(&mut key);
        key.extend_from_slice(&id.to_be_bytes());
        let (one, list) = (Value::Int(7), Value::List(vec![Value::Int(7)].into()));
        for (labels, asked, met) in [
            (["A"], vec![("k", one.clone())], true),
            (["A"], vec![("k", list)], true),
            (["A"], vec![("k", one.clone()), ("j", Value::Int(2))], true),
            (["A"], vec![("k", one.clone()), ("j", Value::Int(3))], false),
            (["B"], vec![("k", one.clone())], false),
            (["A"], vec![("other", one)], false),
        ] {
            let asked: Vec<(String, Value)> = asked.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            let mut set = Restrictions::default();
            set.insert(Restriction::of_values(&g, &names(&labels), &asked).expect("a restriction"));
            let guard = PredicateGuard::new(&g, &set).expect("a guard");
            assert_eq!(guard.conflicts(&store, &key, true), met, "a value that cannot be read: {labels:?} {asked:?}");
        }
    }

    /// HELD BY PRINT, A RESTRICTION IS MET BY ALL IT WOULD MATCH (ledger
    /// L-2770). Of each kind of value a map can hold, one restriction past the
    /// cap; and nodes holding each of the same values. Wherever a scan by
    /// `eq3` finds a match, the guard does, and for the kinds with a print it
    /// finds no other. A kind with none (a map, a NaN, a list that holds one) is
    /// not held by its print: its labels are to be held whole, or, beside a
    /// value that has one, it is held by that value alone.
    #[test]
    fn a_restriction_held_by_its_print_is_met_by_every_value_equal_to_it() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let label = ["Asked".to_string()];
        let printed = [
            Value::Int(1),
            Value::Float(1.0),
            Value::Float(1.5),
            Value::Int(0),
            Value::Float(0.0),
            Value::Float(-0.0),
            Value::Int(i64::MAX),
            Value::Float(i64::MAX as f64),
            Value::Bool(true),
            Value::Bool(false),
            Value::Str("1".into()),
            Value::Str("é".into()),
            Value::Str("e\u{301}".into()),
            Value::Str(String::new()),
        ];
        let unprinted = [Value::Float(f64::NAN), Value::List(vec![Value::Float(f64::NAN)].into()), Value::Map([("a".to_string(), Value::Int(1))].into_iter().collect())];
        let asked = |props: &[(&str, &Value)]| {
            let props: Vec<(String, Value)> = props.iter().map(|(k, v)| (k.to_string(), (*v).clone())).collect();
            Restriction::of_values(&g, &label, &props).expect("a restriction")
        };
        let nodes: Vec<u64> = printed
            .iter()
            .map(|v| {
                let props = [("v".to_string(), v.clone()), ("w".to_string(), Value::Int(7))];
                g.create_node(&label, &props.into_iter().collect()).expect("a node")
            })
            .collect();
        for want in &printed {
            for beside in [None, Some(Value::Int(7))] {
                let mut held = Restrictions::default();
                let mut props = vec![("v", want)];
                props.extend(beside.as_ref().map(|w| ("w", w)));
                assert_eq!(held.insert_past_the_cap(&asked(&props), 100), PastCap::Held, "{want:?}");
                assert_eq!(held.insert_past_the_cap(&asked(&props), 100), PastCap::HeldAlready, "{want:?}");
                assert!(!held.is_empty(), "held past the cap alone");
                let guard = PredicateGuard::new(&g, &held).expect("the guard");
                for (id, have) in nodes.iter().zip(&printed) {
                    let hit = guard.hit(&g.store, *id, ReadDemand::WHOLE).is_some();
                    let equal = have.eq3(want) == Truth::True;
                    assert!(hit || !equal, "{have:?} equals {want:?}, asked for, and was missed");
                    // Numbers a float cannot tell apart share a print.
                    let number = |v: &Value| match v {
                        Value::Int(i) => Some(*i as f64),
                        Value::Float(f) => Some(*f),
                        _ => None,
                    };
                    let near = number(have).is_some() && number(have) == number(want);
                    assert!(equal || !hit || near, "{have:?} was taken for {want:?}");
                }
            }
        }
        for want in &unprinted {
            let mut held = Restrictions::default();
            assert_eq!(held.insert_past_the_cap(&asked(&[("v", want)]), 100), PastCap::Whole, "{want:?}");
            assert_eq!(held.insert_past_the_cap(&asked(&[("v", want), ("w", &Value::Int(7))]), 100), PastCap::Held);
            let guard = PredicateGuard::new(&g, &held).expect("the guard");
            assert!(
                nodes.iter().all(|id| guard.hit(&g.store, *id, ReadDemand::WHOLE).is_some()),
                "{want:?}: not held by the value beside it"
            );
        }
    }

    /// WHAT CHANGED OF A NODE SINCE A STAMP, FROM ITS TWO VERSIONS (ledger
    /// L-2773), and so whether a restriction refuses for it: a node that came
    /// to match, by its key, its label or by being made, does; one that matched
    /// already does only where what its statement read of it changed.
    #[test]
    fn a_node_that_matched_already_refuses_only_for_what_was_read_of_it() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let label = ["Hive".to_string()];
        let props = |k: i64, c: i64| BTreeMap::from([("k".to_string(), Value::Int(k)), ("c".to_string(), Value::Int(c))]);
        let there = g.create_node(&label, &props(1, 0)).expect("a node");
        let other_key = g.create_node(&label, &props(2, 0)).expect("a node");
        let unlabelled = g.create_node(&[], &props(1, 0)).expect("a node");
        let at = g.store.now_ts();
        let token = |name: &str| ReadDemand::property(g.prop_token_peek(name).expect("a token"));
        let guard_reading = |demand: ReadDemand| {
            let r = Restriction::of_values(&g, &label, &[("k".to_string(), Value::Int(1))]).expect("a restriction");
            let mut held = Restrictions::default();
            held.insert(r.with_demand(demand));
            PredicateGuard::new(&g, &held).expect("the guard")
        };
        let refuses = |demand: ReadDemand, id: u64| {
            let guard = guard_reading(demand);
            let key = [guard.nodes_prefix.as_slice(), id.to_be_bytes().as_slice()].concat();
            guard.conflicts_changed(&g.store, &key, true, guard.changed_since(&g.store, &key, at))
        };
        g.set_prop(true, there, "c", &Value::Int(1)).expect("set");
        g.set_prop(true, other_key, "k", &Value::Int(1)).expect("set");
        g.add_labels(unlabelled, &label).expect("labelled");
        let made = g.create_node(&label, &props(1, 0)).expect("a node");
        let exists = ReadDemand::EXISTS;
        assert!(!refuses(exists, there), "a node that matched already was taken for one that came to match");
        assert!(refuses(exists.with(token("c")), there), "a value the statement read changed");
        for (what, id) in [("its key was set", other_key), ("it was labelled", unlabelled), ("it was made", made)] {
            assert!(refuses(exists, id), "a node came to match since, {what}, and was let through");
        }
        // Set back: what was read of it stands.
        g.set_prop(true, there, "c", &Value::Int(0)).expect("set");
        assert!(!refuses(exists.with(token("c")), there), "a value set back to what it was refused");
    }

    /// TWO VALUES SHARE A PRINT WHERE `eq3` CALLS THEM EQUAL, AND NOT WHERE IT
    /// DOES NOT (ledger L-2770), of the temporals and the lists: every pair of
    /// these, both ways round. One instant in two zones is two values to `eq3`,
    /// a month is not thirty days, a day is not 86,400 seconds, and a local
    /// datetime is not the zoned one of its reading; a list is its values.
    #[test]
    fn temporals_and_lists_share_a_print_exactly_where_they_are_equal() {
        let datetime = |epoch_seconds, offset_seconds, zone: Option<&str>| Value::DateTime {
            epoch_seconds,
            nanos: 0,
            offset_seconds,
            zone: zone.map(str::to_string),
        };
        let duration = |months, days, seconds, nanos| Value::Duration { months, days, seconds, nanos };
        let list = |vs: &[Value]| Value::List(vs.to_vec().into());
        let values = || {
            vec![
                Value::Int(0),
                Value::Str("1970-01-01".into()),
                Value::Date(0),
                Value::Date(1),
                Value::LocalTime(0),
                Value::LocalTime(1),
                Value::Time { nanos: 0, offset_seconds: 0 },
                Value::Time { nanos: 0, offset_seconds: 3_600 },
                Value::Time { nanos: 3_600_000_000_000, offset_seconds: 3_600 },
                datetime(0, 0, None),
                datetime(0, 3_600, None),
                datetime(0, 0, Some("UTC")),
                datetime(0, 0, Some("Europe/London")),
                datetime(1, 0, None),
                Value::LocalDateTime { epoch_seconds: 0, nanos: 0 },
                Value::LocalDateTime { epoch_seconds: 0, nanos: 1 },
                duration(1, 0, 0, 0),
                duration(0, 30, 0, 0),
                duration(0, 1, 0, 0),
                duration(0, 0, 86_400, 0),
                duration(0, 0, 0, 1),
                list(&[]),
                list(&[Value::Int(1)]),
                list(&[Value::Float(1.0)]),
                list(&[Value::Str("1".into())]),
                list(&[Value::Int(1), Value::Int(2)]),
                list(&[Value::Int(2), Value::Int(1)]),
                list(&[list(&[Value::Int(1)]), Value::Int(2)]),
                list(&[Value::Int(1), list(&[Value::Int(2)])]),
                list(&[Value::Date(0)]),
                list(&[Value::LocalTime(0)]),
            ]
        };
        // The second made apart from the first: the same value, not the same one.
        for a in &values() {
            for b in &values() {
                let (one, other) = (value_print(a).expect("a print"), value_print(b).expect("a print"));
                assert_eq!(one == other, a.eq3(b) == Truth::True, "{a:?} and {b:?}: the print and `eq3` disagree");
            }
        }
        for none in [
            Value::Map([("a".to_string(), Value::Int(1))].into_iter().collect()),
            list(&[Value::Int(1), Value::Null]),
            list(&[Value::Map(BTreeMap::new())]),
        ] {
            assert_eq!(value_print(&none), None, "{none:?}");
        }
    }

    /// A temporal as the store hands it back is found by the print of the one
    /// asked for, held one by one or past the cap, exactly where `eq3` finds it.
    #[test]
    fn a_stored_temporal_is_found_by_the_one_asked_for() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let label = ["Day".to_string()];
        let values = [
            Value::Date(19_000),
            Value::Date(19_001),
            Value::LocalTime(3_600_000_000_000),
            Value::Time { nanos: 3_600_000_000_000, offset_seconds: 7_200 },
            Value::DateTime { epoch_seconds: 1_700_000_000, nanos: 5, offset_seconds: 3_600, zone: None },
            Value::LocalDateTime { epoch_seconds: 1_700_000_000, nanos: 5 },
            Value::Duration { months: 1, days: 2, seconds: 3, nanos: 4 },
            Value::List(vec![Value::Date(19_000), Value::Date(19_001)].into()),
        ];
        let nodes: Vec<u64> = values
            .iter()
            .map(|v| g.create_node(&label, &BTreeMap::from([("at".to_string(), v.clone())])).expect("a node"))
            .collect();
        for (i, want) in values.iter().enumerate() {
            let r = Restriction::of_values(&g, &label, &[("at".to_string(), want.clone())]).expect("a restriction");
            let (mut one_by_one, mut past) = (Restrictions::default(), Restrictions::default());
            assert!(one_by_one.insert(r.clone()));
            assert_eq!(past.insert_past_the_cap(&r, 100), PastCap::Held, "{want:?}");
            for held in [&one_by_one, &past] {
                let guard = PredicateGuard::new(&g, held).expect("the guard");
                let hits: Vec<usize> =
                    (0..nodes.len()).filter(|n| guard.hit(&g.store, nodes[*n], ReadDemand::WHOLE).is_some()).collect();
                assert_eq!(hits, [i], "{want:?} asked for");
            }
        }
    }

    /// A NAME MINTED BETWEEN TWO HOLDS OF ONE COMMIT IS SEEN IN THE SECOND
    /// (ledger L-2770). A round before the latch looks a name up and finds no
    /// token; the name is then made and a node committed with it. Asked in the
    /// next hold, the guard finds the node, held one by one and by print.
    #[test]
    fn a_name_made_between_two_holds_of_a_commit_is_seen_in_the_second() {
        for past_the_cap in [false, true] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            let props = [("neverheld".to_string(), Value::Int(1))];
            let label = ["Never".to_string()];
            let r = Restriction::of_values(&g, &label, &props).expect("a restriction");
            let mut held = Restrictions::default();
            if past_the_cap {
                assert_eq!(held.insert_past_the_cap(&r, 100), PastCap::Held);
            } else {
                assert!(held.insert(r));
            }
            let guard = PredicateGuard::new(&g, &held).expect("the guard");
            let other = g.create_node(&["Other".to_string()], &BTreeMap::new()).expect("a node");
            assert_eq!(guard.hit(&g.store, other, ReadDemand::WHOLE), None, "the first hold's look");
            let made = g.create_node(&label, &props.into_iter().collect()).expect("the first of its name");
            guard.in_hold(1);
            let hit = guard.hit(&g.store, made, ReadDemand::WHOLE);
            assert_eq!(hit, Some(Hit::Pending), "past the cap {past_the_cap}: the name's token was not looked up again");
        }
    }

    /// A restriction past the cap is held under its own labels and by all of
    /// its values, and no more are held than there is room for.
    #[test]
    fn what_is_held_past_the_cap_is_told_apart_by_its_labels_and_bounded() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let asked = |label: &str, k: i64, w: i64| {
            let props = [("k".to_string(), Value::Int(k)), ("w".to_string(), Value::Int(w))];
            Restriction::of_values(&g, &[label.to_string()], &props).expect("a restriction")
        };
        let node = |label: &str, k: i64, w: i64| {
            let props = [("k".to_string(), Value::Int(k)), ("w".to_string(), Value::Int(w))];
            g.create_node(&[label.to_string()], &props.into_iter().collect()).expect("a node")
        };
        // Made after the names were asked for, so the first are held by name.
        let mut held = Restrictions::default();
        for l in 0..50 {
            assert_eq!(held.insert_past_the_cap(&asked(&format!("L{l}"), l, 2 * l), 10_000), PastCap::Held);
        }
        let ids: Vec<u64> = (0..50).map(|l| node(&format!("L{l}"), l, 2 * l)).collect();
        for l in 0..50 {
            assert_eq!(held.insert_past_the_cap(&asked(&format!("L{l}"), l, 2 * l), 10_000), PastCap::Held);
        }
        let apart = [node("L1", 2, 4), node("L1", 1, 3), node("L1", 2, 2), node("Other", 1, 2)];
        let guard = PredicateGuard::new(&g, &held).expect("the guard");
        let hit = |id: &u64| guard.hit(&g.store, *id, ReadDemand::WHOLE).is_some();
        assert!(ids.iter().all(hit), "a key was not held under its own label");
        assert!(!apart.iter().any(hit), "a key was held under another's label, or by one of its values");

        let mut held = Restrictions::default();
        let room = PRINTED_GROUP_COUNTS_AS + 3;
        let took: Vec<PastCap> = (0..5).map(|k| held.insert_past_the_cap(&asked("L1", k, 0), room)).collect();
        assert_eq!(took, [PastCap::Held, PastCap::Held, PastCap::Held, PastCap::Whole, PastCap::Whole]);
        assert_eq!(held.insert_past_the_cap(&asked("L1", 2, 0), room), PastCap::HeldAlready);
        assert_eq!(held.past_the_cap(), room);
    }
}
