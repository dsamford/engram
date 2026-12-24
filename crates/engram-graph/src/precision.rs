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

use std::collections::BTreeMap;

use engram_cypher::stmt::NodePattern;
use engram_cypher::{Expr, Truth, Value};
use engram_observe::counted;
use engram_store::{ChangeGuard, PropertyId, RangeFilter, ReadDemand, Record, Store};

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
}

impl Restriction {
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
            let Some(v) = decode_prop_at(crate::columns::Row::node(id), tagged) else {
                return false;
            };
            if v.eq3(want) != Truth::True {
                return false;
            }
        }
        true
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
/// that needs it and kept for the rest of that commit. That is sound because
/// a guard or filter holding it is built for one commit of one store
/// transaction, which the commit consumes (`Transaction::commit_reporting_noting`
/// takes it by value), and is consulted only under that commit's latch. A
/// re-run builds new ones. Nothing may keep one past its commit, or ask it
/// outside the latch.
pub(crate) struct PendingNames {
    /// The namespace's dictionary.
    kv: engram_key::KeyPrefix,
    /// Each name's dictionary row. `None` where the dictionary had not chosen
    /// its form when the guard was built: nothing was minted in the namespace.
    rows: Vec<Option<Vec<u8>>>,
    resolved: std::sync::OnceLock<Resolution>,
}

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
    /// The names' tokens under the latch, read on the first ask.
    fn resolve(&self, store: &Store) -> &Resolution {
        self.resolved.get_or_init(|| {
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
            resolved: std::sync::OnceLock::new(),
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

impl PendingRestrictions {
    fn build(graph: &Graph, pending: &[&Restriction]) -> Result<PendingRestrictions, GraphError> {
        let mut names = PendingNamesBuilder::default();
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
        // An absent property, or one that does not decode, is no match:
        // `Null eq3 v` is never True.
        let value_of = |prop: &NameRef| {
            let tagged = rec.get(PropertyId(token(prop)?))?;
            decode_prop_at(crate::columns::Row::node(id), tagged)
        };
        for g in &self.groups {
            if !carries(&g.labels) {
                continue;
            }
            let Some(v) = value_of(&g.prop) else {
                continue;
            };
            let Some(asked) = value_print(&v).and_then(|print| g.values.get(&print)) else {
                continue;
            };
            if asked.iter().any(|want| v.eq3(want) == Truth::True) {
                return Some(Hit::Pending);
            }
        }
        for r in &self.rest {
            if carries(&r.labels)
                && r.props
                    .iter()
                    .all(|(prop, want)| value_of(prop).is_some_and(|v| v.eq3(want) == Truth::True))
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
    rest: Vec<(Restriction, ReadDemand)>,
    /// Every demand of `groups` and `rest` together (ledger L-2522): a
    /// changed node none of them meets is never read, unless a pending
    /// restriction is held.
    any_demand: ReadDemand,
    /// The restrictions that named a name with no token when they were read
    /// (ledger L-2373), or `None` where none did: tested once the names are
    /// found under the latch. A guard is built for one commit and consulted
    /// under its latch alone ([`PendingNames`]).
    pending: Option<PendingRestrictions>,
    /// How many restrictions it was built of, for the store's count of what
    /// a skipped pass left untested ([`ChangeGuard::held`], ledger L-2451).
    held: u64,
}

/// The one-property restrictions that share their labels and their property:
/// the values they ask for, under [`value_print`], each with what a change
/// must touch to refuse (`Restriction::guard_demand`, ledger L-2522).
struct ValueGroup {
    labels: Vec<u32>,
    prop: u32,
    values: BTreeMap<u64, Vec<(Value, ReadDemand)>>,
}

/// A print two values share where `eq3` can call them equal: a number by its
/// value as a float (an integer and the float it equals print alike, as they
/// are equal; zero and minus zero too), a string by its text, a boolean by
/// itself. `None` for a value that is none of these, and for a NaN, which
/// equals nothing: a restriction on such a value is tested as it always was.
/// Sharing a print says nothing; `eq3` is asked of the few that share one.
fn value_print(v: &Value) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match v {
        Value::Bool(b) => (1u8, *b).hash(&mut h),
        Value::Int(i) => (2u8, ((*i as f64) + 0.0).to_bits()).hash(&mut h),
        Value::Float(f) if f.is_nan() => return None,
        Value::Float(f) => (2u8, (*f + 0.0).to_bits()).hash(&mut h),
        Value::Str(s) => (3u8, s).hash(&mut h),
        _ => return None,
    }
    Some(h.finish())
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
            let one = match r.props.as_slice() {
                [(prop, v)] => value_print(v).map(|print| (*prop, v, print)),
                _ => None,
            };
            let Some((prop, v, print)) = one else {
                rest.push((r.clone(), demand));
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
            groups[i].values.entry(print).or_default().push((v.clone(), demand));
        }
        let pending = if pending.is_empty() {
            None
        } else {
            Some(PendingRestrictions::build(graph, &pending)?)
        };
        Ok(PredicateGuard {
            nodes,
            nodes_prefix,
            groups,
            rest,
            any_demand,
            pending,
            held: restrictions.len() as u64,
        })
    }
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
    /// How many are held.
    pub(crate) fn len(&self) -> usize {
        self.all.len()
    }

    /// Whether none is held.
    pub(crate) fn is_empty(&self) -> bool {
        self.all.is_empty()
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

    fn held(&self) -> u64 {
        self.held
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
            let Some(v) = decode_prop_at(crate::columns::Row::node(id), tagged) else {
                continue;
            };
            let Some(asked) = value_print(&v).and_then(|print| g.values.get(&print)) else {
                continue;
            };
            if asked.iter().any(|(want, demand)| demand.meets(changed) && v.eq3(want) == Truth::True) {
                return Some(Hit::Minted);
            }
        }
        for (r, demand) in &self.rest {
            if demand.meets(changed) && r.matches_labelled(&have, id, &rec) {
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
}
