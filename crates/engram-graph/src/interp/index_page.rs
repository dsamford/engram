//! A PAGE READ IN ITS INDEX'S ORDER (ledger L-2780): `ORDER BY` by the keys of a
//! declared index, least or greatest first, with a LIMIT, read from the
//! beginning or the end of the index and not by reading and sorting every node.
//!
//! ONE ROAD for an index over one property and over several, for the nodes an
//! equality on its first keys names and for a whole label, and for every kind of
//! value that has an order. What the index files under other keys than its
//! neighbours is read kind after kind, in the order ORDER BY has the kinds, which
//! is asked of it ([`order_cmp`]). Where that comes to values the index has in
//! no order, or doesn't hold, the page ends there ([`Stand::Stop`]): it is taken
//! only if it is full before.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use engram_cypher::stmt::{Clause, PathPattern, Projection, SingleQuery};
use engram_cypher::{BinOp, Expr, PointValue, Srid, Value, VectorValue};
use engram_observe::counted;
use engram_store::{IndexKey, RangeIndex};

use super::{
    DEMAND_EVERYTHING, Row, RunError, SeekValues, VarDemand, collect_demand, contains_aggregate, contains_opaque, demands_after,
    eval_count, eval_expr, free_vars_of, node_satisfies, order_cmp, prop_eq_candidates, where_keeps,
};
use crate::Graph;
use crate::composite_key::{self, NOTHING, NUMBER, UNORDERED, begins_with, past, parts_end};

/// The most rows a page read in its index's order keeps (ledger L-2780): they
/// are held before the projector that charges them sees one.
const INDEX_ORDER_PAGE_MAX: usize = 4_096;

/// The most entries of one key gathered to be put in the order of their ids.
const INDEX_ORDER_GROUP_MAX: usize = 4_096;

/// A range no longer than this is read whole where a condition may turn a page
/// of it into most of it; and the most records one batch of a page reads.
const INDEX_ORDER_BATCH: usize = 256;

/// The most entries of a range that are looked through for one whose further
/// keys are of another kind, and that a range is counted to.
const LOOKED_THROUGH: usize = 65_536;

/// How many of them are looked through between two reads of the statement's stop.
const LOOKED_BETWEEN_STOPS: usize = 1_024;

/// A page that a declared index may give in its order (ledger L-2780): the
/// first page of the nodes an equality on its leading keys names, or of a label
/// where there is none. What is read of the statement alone; what the values are,
/// and whether the index can answer for every node, the run asks.
pub(super) struct IndexOrderPage<'q> {
    path: &'q PathPattern,
    where_: Option<&'q Expr>,
    proj: &'q Projection,
    var: &'q str,
    /// The property an equality fixes, and the value it does.
    seeks: Vec<(String, Expr)>,
    /// The bounds a WHERE puts on a property.
    bounds: Vec<(String, BinOp, Expr)>,
    /// The lists it holds a property to be in, where no equality fixes one.
    listed: Vec<(String, SeekValues)>,
    /// The properties it says are not null.
    present: Vec<String>,
    /// Whether it says more than these.
    more: bool,
    /// How many keys ORDER BY names after the ones an equality fixes.
    ordered: usize,
    /// Whether greatest first, every one of them.
    desc: bool,
    fits: Vec<IndexOrderFit>,
}

/// An index whose first `leading` keys the equalities fix, and whose next are
/// ORDER BY's.
struct IndexOrderFit {
    label: String,
    props: Vec<String>,
    leading: usize,
}

/// [`IndexOrderPage`] of `q`, where a declared index fits it that the session
/// may know of.
pub(super) fn index_order_shape<'q>(graph: &Graph, q: &'q SingleQuery) -> Result<Option<IndexOrderPage<'q>>, RunError> {
    if !graph.index_order_page_enabled() {
        return Ok(None);
    }
    let [Clause::Match { optional: false, pattern, where_, .. }, Clause::With { proj, .. } | Clause::Return { proj }, ..] =
        q.clauses.as_slice()
    else {
        return Ok(None);
    };
    let [path] = pattern.paths.as_slice() else {
        return Ok(None);
    };
    let Some(var) = path.start.var.as_deref() else {
        return Ok(None);
    };
    let plain = path.hops.is_empty() && path.var.is_none() && path.shortest.is_none() && !path.start.labels.is_empty();
    let paged = !proj.order.is_empty() && proj.limit.is_some() && !proj.distinct && !proj.star;
    if !plain
        || !paged
        || proj.items.iter().any(|it| {
            contains_aggregate(&it.expr) || (it.alias.as_deref() == Some(var) && !matches!(&it.expr, Expr::Var(v) if v == var))
        })
        || proj.order.iter().any(|o| contains_aggregate(&o.expr))
        || where_.as_ref().is_some_and(contains_opaque)
        || q.clauses.iter().any(Clause::draws)
    {
        return Ok(None);
    }
    let own = |e: &Expr| match e {
        Expr::Prop(base, p) if matches!(base.as_ref(), Expr::Var(v) if v == var) => Some(p.clone()),
        _ => None,
    };
    let constant = |e: &Expr| {
        let mut free = Vec::new();
        free_vars_of(e, &mut free);
        free.is_empty() && !contains_opaque(e)
    };
    let mut seeks: Vec<(String, Expr)> = Vec::new();
    let mut bounds = Vec::new();
    let mut present = Vec::new();
    let mut more = false;
    match &path.start.props {
        None => {}
        Some(Expr::Map(entries)) if entries.iter().all(|(_, e)| constant(e)) => {
            seeks.extend(entries.iter().cloned());
        }
        Some(_) => return Ok(None),
    }
    for c in where_.iter().flat_map(Expr::conjuncts) {
        let told = match c {
            Expr::IsNull { of, negated: true } => own(of.as_ref()).map(|p| present.push(p)),
            Expr::Bin(op, a, b) => {
                let sides = match (own(a.as_ref()), own(b.as_ref())) {
                    (Some(p), None) if constant(b.as_ref()) => Some((p, *op, b.as_ref())),
                    (None, Some(p)) if constant(a.as_ref()) && *op != BinOp::StartsWith => {
                        let turned = match op {
                            BinOp::Lt => BinOp::Gt,
                            BinOp::Le => BinOp::Ge,
                            BinOp::Gt => BinOp::Lt,
                            BinOp::Ge => BinOp::Le,
                            op => *op,
                        };
                        Some((p, turned, a.as_ref()))
                    }
                    _ => None,
                };
                match sides {
                    Some((p, BinOp::Eq, e)) if seeks.iter().all(|(have, _)| *have != p) => {
                        seeks.push((p, e.clone()));
                        Some(())
                    }
                    Some((p, op @ (BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::StartsWith), e)) => {
                        bounds.push((p, op, e.clone()));
                        Some(())
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        more |= told.is_none();
    }
    // The keys ORDER BY sorts by, and which way. One an equality fixes sorts
    // nothing.
    let mut order: Vec<String> = Vec::new();
    let mut desc: Option<bool> = None;
    for o in &proj.order {
        let key = match &o.expr {
            Expr::Var(a) => proj.items.iter().find(|it| it.alias.as_deref() == Some(a.as_str())).and_then(|it| own(&it.expr)),
            e => own(e),
        };
        match key {
            Some(p) if seeks.iter().any(|(fixed, _)| *fixed == p) => {}
            // All one way: an index turned round has every key turned.
            Some(p) if desc.is_none_or(|before| before == o.desc) => {
                desc = Some(o.desc);
                order.push(p);
            }
            _ => return Ok(None),
        }
    }
    let Some(desc) = desc else {
        return Ok(None);
    };
    let listed = if seeks.is_empty() { prop_eq_candidates(where_.as_ref(), var) } else { Vec::new() };
    let mut fits: Vec<IndexOrderFit> = Vec::new();
    for d in graph.declared_range_indexes()?.iter() {
        let leading = d.props.iter().take_while(|p| seeks.iter().any(|(fixed, _)| fixed == *p)).count();
        // A label's whole order is read only where no equality names fewer nodes.
        if (leading > 0 || seeks.is_empty())
            && d.props[leading..].starts_with(&order)
            && path.start.labels.contains(&d.label)
            && !d.props.iter().any(|p| graph.is_encrypted_property(p))
            && crate::access::sees_schema(false, std::slice::from_ref(&d.label), &d.props)
        {
            fits.push(IndexOrderFit { label: d.label.clone(), props: d.props.clone(), leading });
        }
    }
    if fits.is_empty() {
        return Ok(None);
    }
    // The most keys fixed first, then the fewest a node may lack.
    fits.sort_by_key(|f| (std::cmp::Reverse(f.leading), f.props.len()));
    let ordered = order.len();
    Ok(Some(IndexOrderPage { path, where_: where_.as_ref(), proj, var, seeks, bounds, listed, present, more, ordered, desc, fits }))
}

/// Whether an index is declared over `prop`, of one of `labels`, that the session may know of: by no other
/// is its road chosen.
fn is_told_of_an_index(graph: &Graph, labels: &[String], prop: &str) -> Result<bool, RunError> {
    Ok(graph.declared_range_indexes()?.iter().any(|d| {
        labels.contains(&d.label)
            && d.props.iter().any(|p| p == prop)
            && crate::access::sees_schema(false, std::slice::from_ref(&d.label), &d.props)
    }))
}

/// Whether `ranges` of `own`, an index of a label, name so few of its nodes that they are sooner sought and
/// sorted than come upon along the label. A page comes upon `need` of them after about its need times all
/// the nodes by those it looks for, if they lie anywhere: fewer than the root of the need times all are
/// sooner read themselves. Counted no further than one past that root.
fn names_few(own: &RangeIndex, need: usize, ranges: impl IntoIterator<Item = Range>) -> bool {
    let few = need.saturating_mul(own.len_at_most()).saturating_sub(1).isqrt();
    let mut named = 0usize;
    for (lo, hi) in ranges {
        named = named.saturating_add(own.range_count_capped(&lo, &hi, few));
        if named > few {
            return false;
        }
    }
    true
}

/// Whether a bound on another key than `first`, which orders the page `fit` may give, or a list of a key's values
/// names few of the label's nodes ([`names_few`]), by an index the session may know of. A bound is counted
/// where its index is at hand; a list's nodes are sought where it isn't, as its seek makes it.
fn another_key_names_few(graph: &Graph, ask: &IndexOrderAsk<'_>, fit: &IndexOrderFit, first: &str) -> Result<bool, RunError> {
    let label = &fit.label;
    let of_label = std::slice::from_ref(label);
    for (p, op, value) in ask.bounds.iter().filter(|(p, _, _)| *p != first) {
        let Some(key) = Graph::index_key_of(value) else {
            continue;
        };
        if is_told_of_an_index(graph, of_label, p)?
            && graph.label_index_at_hand(label, p).is_some_and(|own| names_few(&own, ask.need, reach(*op, &key)))
        {
            return Ok(true);
        }
    }
    for (p, values) in &ask.page.listed {
        if !is_told_of_an_index(graph, of_label, p)? {
            continue;
        }
        // One that can't be told raises where the WHERE is asked of a node.
        let Ok(Some(values)) = values.evaluated(|e| eval_expr(graph, e, ask.seed, ask.params)) else {
            continue;
        };
        // Nothing is equal to a null, and what is under no key is asked of each node.
        let sought = values.iter().filter(|v| !matches!(v, Value::Null)).map(Graph::equality_probes);
        let Some(ranges) = sought.collect::<Option<Vec<Vec<Range>>>>() else {
            continue;
        };
        if graph.label_index_at_hand(label, p).is_none_or(|own| names_few(&own, ask.need, ranges.into_iter().flatten())) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What reading a page from one index came to.
enum IndexOrderRead {
    Page(Vec<Row>),
    /// This index can't give it: another might.
    NotThis,
    /// It is the ordinary road's.
    Ordinary,
    /// A node it read has moved since its entry was taken.
    Moved,
}

/// What a page asks of an index, evaluated.
struct IndexOrderAsk<'a> {
    page: &'a IndexOrderPage<'a>,
    params: &'a BTreeMap<String, Value>,
    seed: &'a Row,
    /// SKIP and LIMIT together.
    need: usize,
    /// The equalities' values.
    fixed: BTreeMap<&'a str, Value>,
    /// The bounds that are told.
    bounds: Vec<(&'a str, BinOp, Value)>,
    /// Whether there is more to ask of a node than these.
    more: bool,
    /// What is read of each node; the whole of it for `None`.
    props: Option<BTreeSet<String>>,
}

/// THE FIRST PAGE, READ IN A DECLARED INDEX'S ORDER (ledger L-2780): `MATCH
/// (n:Item) WHERE n.owner = $x RETURN .. ORDER BY n.time DESC LIMIT 200` read
/// every record of the owner to sort them. The index over `(owner, time)` holds
/// them in that order: the page is read from the end of the owner's range. The
/// rows are the page's nodes, as many as SKIP and LIMIT ask for or a few more,
/// for the projection behind to sort and cut; `None` where the ordinary road is
/// to answer.
///
/// THE INDEX SAYS WHERE TO LOOK, THE RECORD WHAT IS THERE. Each node is read, held
/// to its labels, its map and its WHERE, and to the very key its entry was found
/// by. One that is gone or hidden is passed over; one that has moved since has the
/// page begun again from a current index, once.
///
/// Not in a transaction that has written, whose own nodes the index lacks, nor in
/// one that validates its reads, which `run_single` asks first: the page notes
/// nothing.
pub(super) fn index_order_page(
    graph: &Graph,
    q: &SingleQuery,
    params: &BTreeMap<String, Value>,
    seed: &Row,
) -> Result<Option<Vec<Row>>, RunError> {
    let Some(page) = index_order_shape(graph, q)? else {
        return Ok(None);
    };
    if graph.in_txn_with_writes() {
        return Ok(None);
    }
    let Some(limit) = eval_count(graph, page.proj.limit.as_ref(), params, "LIMIT")? else {
        return Ok(None);
    };
    let need = eval_count(graph, page.proj.skip.as_ref(), params, "SKIP")?.unwrap_or(0).saturating_add(limit);
    if need == 0 || need > INDEX_ORDER_PAGE_MAX {
        return Ok(None);
    }
    // One that can't be told raises where the WHERE is asked of a node.
    let told = |e: &Expr| eval_expr(graph, e, seed, params).ok();
    let fixed: BTreeMap<&str, Value> = page.seeks.iter().filter_map(|(p, e)| Some((p.as_str(), told(e)?))).collect();
    let bounds: Vec<(&str, BinOp, Value)> = page.bounds.iter().filter_map(|(p, op, e)| Some((p.as_str(), *op, told(e)?))).collect();
    let more = page.more || bounds.len() < page.bounds.len();
    let mut demands = demands_after(&q.clauses[1..]);
    if let Some(w) = page.where_ {
        collect_demand(w, &mut Vec::new(), &mut demands);
    }
    let props = match demands.get(page.var) {
        _ if demands.contains_key(DEMAND_EVERYTHING) => None,
        Some(VarDemand::Full) => None,
        Some(VarDemand::Props(p)) => Some(p.clone()),
        None => Some(BTreeSet::new()),
    };
    let props = props.map(|mut set| {
        set.extend(page.seeks.iter().map(|(p, _)| p.clone()));
        set.extend(page.fits.iter().flat_map(|f| f.props.iter().cloned()));
        set
    });
    let ask = IndexOrderAsk { page: &page, params, seed, need, fixed, bounds, more, props };
    for fit in &page.fits {
        for again in [false, true] {
            match read_in_index_order(graph, &ask, fit)? {
                IndexOrderRead::Page(rows) => return Ok(Some(rows)),
                IndexOrderRead::Ordinary => return Ok(None),
                IndexOrderRead::NotThis => break,
                IndexOrderRead::Moved if again => {
                    counted!("interp.a page in its index's order was given up: a node it read had moved, twice");
                    return Ok(None);
                }
                IndexOrderRead::Moved => {
                    counted!("interp.a page in its index's order was begun again: a node it read had moved");
                }
            }
        }
    }
    Ok(None)
}

/// How an index files the nodes a page is of.
enum Filing {
    /// Under the value of its one property.
    Single,
    /// Under a tuple ([`composite_key`]) that begins with these parts, the
    /// equalities' values.
    Tuple(Vec<u8>),
}

/// The kind of a fraction in an index over one property, which files whole
/// numbers and fractions apart; a tuple's are one kind ([`NUMBER`]).
const FRACTION: u8 = 2;

/// The tuple a composite's entry is filed under.
fn tuple_of(key: &IndexKey) -> &[u8] {
    match key {
        IndexKey::Str(b) => b,
        _ => &[],
    }
}

impl Filing {
    /// The kind `key` is filed among, as [`kinds`] counts them.
    fn kind_of(&self, key: &IndexKey) -> u8 {
        match (self, key) {
            (Filing::Single, IndexKey::Float(_)) => FRACTION,
            _ => composite_key::kind_of(key),
        }
    }

    /// Where `key` stands, and the least place above every one equal to it.
    fn at(&self, key: &IndexKey) -> Range {
        match (self, key) {
            // The two zeroes are neighbours, and one to a comparison.
            (Filing::Single, IndexKey::Float(f)) if *f == 0.0 => {
                (IndexKey::Float(-0.0), Graph::key_after(&IndexKey::Float(0.0)))
            }
            (Filing::Single, _) => (key.clone(), Graph::key_after(key)),
            (Filing::Tuple(begins), _) => {
                let mut at = begins.clone();
                composite_key::part_into(&mut at, Some(key));
                let after = past(&at);
                (IndexKey::Str(at), IndexKey::Str(after))
            }
        }
    }

    /// Where the texts that begin with `text` stand, and the least place above them all: no text has the
    /// byte 0xFF.
    fn beginning_with(&self, text: &[u8]) -> Range {
        let mut at = Vec::new();
        match self {
            Filing::Single => at.extend_from_slice(text),
            Filing::Tuple(begins) => {
                at.extend_from_slice(begins);
                composite_key::text_begun_into(&mut at, text);
            }
        }
        let after = past(&at);
        (IndexKey::Str(at), IndexKey::Str(after))
    }

    /// The range of a kind; none for one this filing has not.
    fn range_of(&self, kind: u8) -> Option<Range> {
        if let Filing::Tuple(begins) = self {
            let from = |kind: u8| IndexKey::Str([begins.as_slice(), &[kind]].concat());
            return (kind != FRACTION).then(|| (from(kind), from(kind + 1)));
        }
        let least_float = IndexKey::Float(f64::from_bits(u64::MAX));
        match kind {
            NUMBER => Some((IndexKey::Int(i64::MIN), least_float)),
            // Less the NaNs, which stand at both ends.
            FRACTION => Some((IndexKey::Float(f64::NEG_INFINITY), Graph::key_after(&IndexKey::Float(f64::INFINITY)))),
            composite_key::STRING => Some((IndexKey::Str(Vec::new()), IndexKey::Date(i64::MIN))),
            UNORDERED => Some((IndexKey::Unordered([0; 16]), IndexKey::Unordered([0xFF; 16]))),
            NOTHING => None,
            _ => kinds().find(|(_, k)| *k == kind).and_then(|(like, _)| composite_key::sought(&like)?.class_of_times()),
        }
    }

    /// Whether `other` stands level with `key` to an ORDER BY of `ordered` keys,
    /// as far as the index can tell.
    fn level(&self, key: &IndexKey, other: &IndexKey, ordered: usize) -> bool {
        match self {
            Filing::Single => key.cmp(other) == std::cmp::Ordering::Equal,
            Filing::Tuple(begins) => {
                let tuple = tuple_of(key);
                begins_with(tuple_of(other), &tuple[..parts_end(tuple, begins.len(), ordered)])
            }
        }
    }

    /// How many of the `ordered` keys the entries level with `key` are gathered
    /// by, and whether ORDER BY may tell two of those apart. A tuple has `0` and
    /// `-0.0` under one key: what is ordered behind such a one is not in ORDER
    /// BY's order, so the keys end there.
    fn told_apart_by(&self, key: &IndexKey, ordered: usize) -> (usize, bool) {
        let Filing::Tuple(begins) = self else {
            return (ordered, false);
        };
        let tuple = tuple_of(key);
        let mut at = begins.len();
        for nth in 1..=ordered {
            if composite_key::stands_for_two(tuple, at) {
                return (nth, true);
            }
            at = parts_end(tuple, at, 1);
        }
        (ordered, false)
    }

    /// `key` as a number of the other sort of an index over one property, for a
    /// bound; none where it has no such number.
    fn turned(&self, key: &IndexKey) -> Option<IndexKey> {
        // Up to here each whole number is a double of its own.
        const EXACT: i64 = 1 << 53;
        match (self, key) {
            (Filing::Single, IndexKey::Int(i)) if (-EXACT..=EXACT).contains(i) => Some(IndexKey::Float(*i as f64)),
            (Filing::Single, IndexKey::Float(f)) if f.trunc() == *f && f.abs() <= EXACT as f64 => Some(IndexKey::Int(*f as i64)),
            _ => None,
        }
    }
}

/// A value of each kind an index has in its order, and what the kind is there
/// ([`composite_key`]; [`FRACTION`] in an index over one property alone).
fn kinds() -> impl Iterator<Item = (Value, u8)> {
    [
        (Value::Int(1), NUMBER),
        (Value::Float(1.5), FRACTION),
        (Value::Str(String::new()), composite_key::STRING),
        (Value::Date(0), 4),
        (Value::Time { nanos: 0, offset_seconds: 0 }, 5),
        (Value::LocalTime(0), 6),
        (Value::DateTime { epoch_seconds: 0, nanos: 0, offset_seconds: 0, zone: None }, 7),
        (Value::LocalDateTime { epoch_seconds: 0, nanos: 0 }, 8),
        (Value::Null, NOTHING),
    ]
    .into_iter()
}

/// A value of each kind that is under a digest, which has no order, and with
/// `none` of each that may be under no key: a vector, and a point or a list that
/// holds a NaN or is long. What else has none, a matrix, stands between those.
fn out_of_order(digests: bool, none: bool) -> Vec<Value> {
    let mut like = Vec::new();
    if digests {
        like.push(Value::Bool(false));
        like.push(Value::Duration { months: 0, days: 0, seconds: 0, nanos: 0 });
    }
    if none {
        like.push(Value::Vector(std::sync::Arc::new(VectorValue::F64(vec![0.0]))));
    }
    if digests || none {
        like.extend(PointValue::new(Srid::Cartesian, &[0.0, 0.0]).ok().map(Value::Point));
        like.push(Value::List(Vec::new().into()));
    }
    like
}

/// The keys from the first to before the second.
pub(crate) type Range = (IndexKey, IndexKey);

/// The keys of an index over one property that hold every value `op` holds of
/// against `key`, a value that has an order: a comparison is true of its own kind
/// alone, and of numbers with numbers.
pub(super) fn reach(op: BinOp, key: &IndexKey) -> Vec<Range> {
    let filing = Filing::Single;
    if op == BinOp::StartsWith {
        return if let IndexKey::Str(text) = key { vec![filing.beginning_with(text)] } else { Vec::new() };
    }
    let kind = filing.kind_of(key);
    let turned = filing.turned(key);
    let is_number = |kind: u8| [NUMBER, FRACTION].contains(&kind);
    let kinds = if is_number(kind) { vec![NUMBER, FRACTION] } else { vec![kind] };
    let ranges = kinds.into_iter().filter_map(|k| {
        let (mut lo, mut hi) = filing.range_of(k)?;
        // Of the other sort of number all, where the key is none of it.
        let bound = if k == kind { Some(key) } else { turned.as_ref() };
        if let Some(key) = bound {
            let (at, after) = filing.at(key);
            match op {
                BinOp::Lt => hi = at,
                BinOp::Le => hi = after,
                BinOp::Gt => lo = after,
                BinOp::Ge => lo = at,
                _ => {}
            }
        }
        (lo < hi).then_some((lo, hi))
    });
    ranges.collect()
}

/// What stands at one place of ORDER BY's order.
enum Stand {
    /// Entries of the index, `[from, to)`, in that order.
    Read(Range),
    /// Values the index has in no order or does not hold: nothing past here is
    /// read.
    Stop,
}

/// What a page is read from: [`Stand`]s in ORDER BY's order.
struct Places {
    stands: Vec<Stand>,
    /// Whether a node of them has to be asked more than its place.
    more: bool,
}

/// What a page asks of the key it is read by.
struct Asked<'a> {
    /// The bounds that are told, on this property and on others.
    bounds: &'a [(&'a str, BinOp, Value)],
    /// Whether it is asked to be there.
    present: bool,
    /// Whether the greatest comes first.
    desc: bool,
    /// Whether there is more to ask of a node than these.
    more: bool,
}

/// Where a page of `first`, the first key ORDER BY has, is read in `index`.
/// `lacks`: whether nodes that could be on it have no entry there at all.
fn places(ask: &Asked<'_>, index: &RangeIndex, filing: &Filing, first: &str, whole_label: bool, lacks: bool) -> Places {
    let mut more = ask.more;
    let mut read: Vec<(Value, u8, Range)> =
        kinds().filter_map(|(like, kind)| filing.range_of(kind).map(|range| (like, kind, range))).collect();
    let mut stops: Vec<Value> = Vec::new();
    let is_number = |kind: u8| [NUMBER, FRACTION].contains(&kind);
    let mut bounded = false;
    for (p, op, value) in ask.bounds {
        let is_told = |k: &IndexKey| match k {
            IndexKey::Unordered(_) => false,
            IndexKey::Str(_) => true,
            _ => *op != BinOp::StartsWith,
        };
        let key = composite_key::sought(value).filter(|k| *p == first && is_told(k));
        let Some(key) = key else {
            more = true;
            continue;
        };
        // A comparison is true of its own kind alone, and of numbers with numbers.
        let kind = filing.kind_of(&key);
        read.retain(|(_, k, _)| *k == kind || (is_number(*k) && is_number(kind)));
        bounded = true;
        let turned = filing.turned(&key);
        for (_, k, (lo, hi)) in &mut read {
            let Some(key) = (if *k == kind { Some(&key) } else { turned.as_ref() }) else {
                more = true;
                continue;
            };
            let (at, after) = match (op, key) {
                (BinOp::StartsWith, IndexKey::Str(text)) => filing.beginning_with(text),
                _ => filing.at(key),
            };
            match op {
                BinOp::StartsWith => {
                    if at > *lo {
                        *lo = at;
                    }
                    if after < *hi {
                        *hi = after;
                    }
                }
                BinOp::Lt if at < *hi => *hi = at,
                BinOp::Le if after < *hi => *hi = after,
                BinOp::Gt if after > *lo => *lo = after,
                BinOp::Ge if at > *lo => *lo = at,
                _ => {}
            }
        }
    }
    let present = ask.present;
    let nothing = read.iter().any(|(_, k, (lo, hi))| *k == NOTHING && index.holds_any(lo, hi));
    if !bounded {
        let digests = filing.range_of(UNORDERED).is_some_and(|(lo, hi)| index.holds_any(&lo, &hi));
        // One left out of the index has nothing in its place, or is not in it.
        let unsaid = index.unindexable() > 0;
        stops.extend(out_of_order(digests, unsaid && (nothing || whole_label)));
        if !present && (lacks || (unsaid && nothing)) {
            stops.push(Value::Null);
        }
        let nans = [
            (IndexKey::Float(f64::from_bits(u64::MAX)), IndexKey::Float(f64::NEG_INFINITY)),
            (Graph::key_after(&IndexKey::Float(f64::INFINITY)), IndexKey::Str(Vec::new())),
        ];
        if matches!(filing, Filing::Single) && nans.iter().any(|(lo, hi)| index.holds_any(lo, hi)) {
            stops.push(Value::Float(f64::NAN));
        }
        if present || unsaid {
            read.retain(|(_, k, _)| *k != NOTHING);
        }
    }
    read.retain(|(_, _, (lo, hi))| lo < hi && index.holds_any(lo, hi));
    // Whole numbers and fractions stand apart in it, and among each other on a page.
    if matches!(filing, Filing::Single) && read.iter().filter(|(_, k, _)| is_number(*k)).count() > 1 {
        read.retain(|(_, k, _)| !is_number(*k));
        stops.push(Value::Int(1));
    }
    let mut all: Vec<(Value, Stand)> = read.into_iter().map(|(like, _, range)| (like, Stand::Read(range))).collect();
    all.extend(stops.into_iter().map(|like| (like, Stand::Stop)));
    all.sort_by(|a, b| order_cmp(&a.0, &b.0));
    if ask.desc {
        all.reverse();
    }
    Places { stands: all.into_iter().map(|(_, stand)| stand).collect(), more }
}

/// The ranges of `index`, over one property, that hold the first of its values
/// within `bounds` in ORDER BY's order, and whether that order comes to what the
/// index has in none behind them: past there it says nothing. `None` where a
/// bound is not told by a range. `lacks`: whether nodes that would be among them
/// have no entry at all.
pub(crate) fn ranges_in_order(
    index: &RangeIndex,
    bounds: &[(BinOp, Value)],
    present: bool,
    desc: bool,
    lacks: bool,
) -> Option<(Vec<Range>, bool)> {
    let bounds: Vec<(&str, BinOp, Value)> = bounds.iter().map(|(op, value)| ("", *op, value.clone())).collect();
    let asked = Asked { bounds: &bounds, present, desc, more: false };
    let Places { stands, more } = places(&asked, index, &Filing::Single, "", true, lacks);
    if more {
        return None;
    }
    let mut ranges = Vec::new();
    for stand in stands {
        match stand {
            Stand::Read(range) => ranges.push(range),
            Stand::Stop => return Some((ranges, true)),
        }
    }
    Some((ranges, false))
}

/// Whether the `behind` keys ORDER BY has after its first stand in its order in
/// the tuples of `ranges`: each has an order, and the kinds of them stand to each
/// other as ORDER BY has them. Looked through where there are any, and no further
/// than [`LOOKED_THROUGH`].
fn the_rest_is_in_order(index: &RangeIndex, begins: &[u8], behind: usize, ranges: &[Range]) -> Result<bool, RunError> {
    if behind == 0 {
        return Ok(true);
    }
    let mut met: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); behind];
    let mut seen = 0usize;
    for (lo, hi) in ranges {
        for (key, _) in index.iter_in(lo, hi) {
            if seen.is_multiple_of(LOOKED_BETWEEN_STOPS) {
                counted!("interp.a page in its index's order asked for its stop as it looked through its keys");
                crate::cancel::check()?;
            }
            seen += 1;
            if seen > LOOKED_THROUGH {
                return Ok(false);
            }
            let tuple = tuple_of(key);
            let mut at = parts_end(tuple, begins.len(), 1);
            for one in &mut met {
                let kind = tuple.get(at).copied().unwrap_or(NOTHING);
                at = parts_end(tuple, at, 1);
                if kind == UNORDERED || (kind == NOTHING && index.unindexable() > 0) {
                    return Ok(false);
                }
                one.insert(kind);
            }
        }
    }
    Ok(met.iter().all(|one| {
        let like: Vec<Value> = one.iter().filter_map(|kind| kinds().find(|(_, k)| k == kind)).map(|(like, _)| like).collect();
        like.len() == one.len() && like.windows(2).all(|two| order_cmp(&two[0], &two[1]) == std::cmp::Ordering::Less)
    }))
}

/// An entry of an index: its key and its node's.
pub(crate) type Entry<'a> = (&'a IndexKey, &'a [u8]);

/// The entries of `range`, from its beginning or from its end.
pub(crate) fn entries_in_order<'a>(index: &'a RangeIndex, range: &'a Range, desc: bool) -> Box<dyn Iterator<Item = Entry<'a>> + 'a> {
    let (lo, hi) = range;
    if desc {
        Box::new(index.iter_desc_below(hi).take_while(move |(key, _)| *key >= lo))
    } else {
        Box::new(index.iter_in(lo, hi))
    }
}

/// [`index_order_page`] from one index.
fn read_in_index_order(graph: &Graph, ask: &IndexOrderAsk<'_>, fit: &IndexOrderFit) -> Result<IndexOrderRead, RunError> {
    let page = ask.page;
    let every = graph.composites_hold_every_kind();
    let mut begins = Vec::new();
    let mut by_a_digest = false;
    for p in &fit.props[..fit.leading] {
        let key = ask.fixed.get(p.as_str()).and_then(composite_key::sought).filter(|k| every || matches!(k, IndexKey::Str(_)));
        let Some(key) = key else {
            return Ok(IndexOrderRead::NotThis);
        };
        by_a_digest |= matches!(key, IndexKey::Unordered(_));
        composite_key::part_into(&mut begins, Some(&key));
    }
    // The commits so far: what two indexes say of one moment is compared below.
    let before = graph.cache_vintage();
    let single = fit.props.len() == 1;
    let index = if single { graph.label_index_at_hand(&fit.label, &fit.props[0]) } else { graph.composite_at_hand(&fit.label, &fit.props) };
    let Some(index) = index else {
        counted!("interp.a page in its index's order was not taken: its index is not at hand");
        return Ok(IndexOrderRead::NotThis);
    };
    let may_lack = || {
        counted!("interp.a page in its index's order was not taken: its index may lack a node of the range");
        Ok(IndexOrderRead::NotThis)
    };
    if by_a_digest && index.unindexable() > 0 {
        return may_lack();
    }
    // AN INDEX OF STRINGS ALONE that left some node out: the WHERE has to leave out
    // itself what the index does, of each key after the fixed ones: by a bound that
    // is a string, which nothing but a string passes; or by `IS NOT NULL`, where the
    // label's own index of that key holds only strings. Or it leaves out none of the nodes
    // an equality names: as many stand in the range as that key's own index has under the value.
    let excluded = |p: &String| {
        ask.bounds.iter().any(|(bounded, _, v)| bounded == p && matches!(v, Value::Str(_)))
            || (page.present.contains(p) && graph.label_index_at_hand(&fit.label, p).is_some_and(|own| own.holds_only_strings()))
    };
    let has_all_named = || {
        let held = index.range_count(&IndexKey::Str(begins.clone()), &IndexKey::Str(past(&begins)));
        fit.props[..fit.leading].iter().any(|p| {
            let value = ask.fixed.get(p.as_str()).and_then(composite_key::sought);
            let own = graph.label_index_at_hand(&fit.label, p);
            value.zip(own).is_some_and(|(value, own)| own.range_count(&value, &Graph::key_after(&value)) == held)
        })
    };
    if !single
        && !every
        && index.unindexable() > 0
        && (fit.leading == 0 || !(fit.props[fit.leading..].iter().all(excluded) || has_all_named()))
    {
        return may_lack();
    }
    let keys = &fit.props[fit.leading..fit.leading + page.ordered];
    // WHERE NO EQUALITY NAMES THE NODES they are the label's: those the index of the
    // first key has no entry for are the ones that lack it.
    let whole_label = fit.leading == 0;
    // They come last where the least come first: asked only where it may matter.
    let counted_on = whole_label && page.desc && !page.present.contains(&keys[0]);
    // An index over every label's nodes (`Graph::set_label_scoped_indexes`) counts others' among them.
    let lacks = if !counted_on || !graph.label_scoped_indexes.get() {
        whole_label
    } else {
        let held = if single { Some(index.len()) } else { graph.label_index_at_hand(&fit.label, &keys[0]).map(|own| own.len()) };
        held.is_none_or(|held| graph.count_label_nodes(&fit.label) != held as u64)
    };
    if whole_label && another_key_names_few(graph, ask, fit, &keys[0])? {
        counted!("interp.a page in its index's order was not taken: a bound on another key names fewer nodes");
        return Ok(IndexOrderRead::Ordinary);
    }
    let filing = if single { Filing::Single } else { Filing::Tuple(begins) };
    let asked = Asked { bounds: &ask.bounds, present: page.present.contains(&keys[0]), desc: page.desc, more: ask.more };
    let Places { stands, mut more } = places(&asked, &index, &filing, &keys[0], whole_label, lacks);
    more |= page.seeks.iter().any(|(p, _)| !fit.props[..fit.leading].contains(p));
    more |= page.present.iter().any(|p| !fit.props.contains(p));
    let mut ranges: Vec<Range> = Vec::new();
    let mut stopped = false;
    for stand in stands {
        match stand {
            Stand::Read(range) => ranges.push(range),
            Stand::Stop => {
                stopped = true;
                break;
            }
        }
    }
    // Two indexes read beside a commit may each be right and the comparison of
    // them wrong: a node deleted in one hides a node the other lacks.
    let of_two = (counted_on && !lacks) || (!every && index.unindexable() > 0);
    if of_two && (before.is_none() || graph.cache_vintage() != before) {
        return may_lack();
    }
    let in_order = match &filing {
        Filing::Single => true,
        Filing::Tuple(begins) => the_rest_is_in_order(&index, begins, keys.len() - 1, &ranges)?,
    };
    if !in_order {
        return may_lack();
    }
    // With nothing more to ask, whatever is less than the range is worth it.
    // Counted no further than it matters: a label's order may be all its nodes.
    let (room, soon) = if more { (LOOKED_THROUGH, INDEX_ORDER_BATCH) } else { (ask.need, ask.need) };
    let long = ranges.iter().map(|(lo, hi)| index.range_count_capped(lo, hi, room)).fold(0, usize::saturating_add);
    if stopped && long < ask.need {
        return may_lack();
    }
    if long <= soon.max(ask.need) {
        counted!("interp.a page in its index's order was not taken: it is all its range, or a range soon read");
        return Ok(IndexOrderRead::Ordinary);
    }
    let mut entries = ranges.iter().flat_map(|range| entries_in_order(&index, range, page.desc)).peekable();
    // Each with whether the page may end behind it.
    let mut queue: VecDeque<(u64, &IndexKey, bool)> = VecDeque::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut read = 0usize;
    let mut may_end = true;
    while rows.len() < ask.need || !may_end {
        crate::cancel::check()?;
        // As many as the page still lacks: with nothing more to ask of them each
        // is a row. Where there is, twice what was read before, so that few rows
        // cost few batches.
        let lacks = if may_end { ask.need - rows.len() } else { INDEX_ORDER_BATCH };
        let batch = if more { lacks.max(16).max(read) } else { lacks }.min(INDEX_ORDER_BATCH);
        while queue.len() < batch {
            // THE NODES OF ONE KEY, BY THEIR IDS. The ordinary road keeps equal rows
            // in the order they came in, which is that of their ids, and
            // greatest first turns the keys round and not the nodes of one key.
            // Where ORDER BY names fewer keys than the index holds, the nodes of
            // one key stand in the order of the rest.
            let Some((key, body)) = entries.next() else {
                break;
            };
            let id = |body: &[u8]| body.try_into().map(u64::from_be_bytes).unwrap_or(u64::MAX);
            let mut group = vec![(id(body), key)];
            // WHAT ORDER BY MAY TELL APART AND THE INDEX DOES NOT is read whole, and
            // the projection behind sorts it.
            let (by, whole) = filing.told_apart_by(key, page.ordered);
            while let Some((other, body)) = entries.next_if(|(other, _)| filing.level(key, other, by)) {
                group.push((id(body), other));
                if group.len() > INDEX_ORDER_GROUP_MAX {
                    counted!("interp.a page in its index's order was given up: too many nodes share a key");
                    return Ok(IndexOrderRead::Ordinary);
                }
            }
            group.sort_unstable_by_key(|(id, _)| *id);
            let last = group.len() - 1;
            queue.extend(group.into_iter().enumerate().map(|(i, (id, key))| (id, key, !whole || i == last)));
        }
        let taken: Vec<(u64, &IndexKey, bool)> = queue.drain(..batch.min(queue.len())).collect();
        if taken.is_empty() {
            break;
        }
        read += taken.len();
        counted!("interp.records read for a page in its index's order", taken.len() as u64);
        let ids: Vec<u64> = taken.iter().map(|(id, _, _)| *id).collect();
        let nodes = match &ask.props {
            Some(props) => graph.nodes_projected(&ids, props),
            None => ids.iter().map(|id| graph.node(*id)).collect(),
        };
        for (node, (_, key, ends)) in nodes.into_iter().zip(taken) {
            may_end = ends;
            // Gone since, or not the session's to see.
            let Some(node) = node? else {
                continue;
            };
            if !still_filed_under(&node, &fit.props, key) {
                return Ok(IndexOrderRead::Moved);
            }
            if !node_satisfies(graph, &node, &page.path.start, ask.seed, ask.params)? {
                continue;
            }
            let mut row = ask.seed.clone();
            row.insert(page.var.to_string(), node);
            let keeps = match page.where_ {
                Some(w) => where_keeps(graph, w, &row, ask.params)?,
                None => true,
            };
            if keeps {
                rows.push(row);
            }
            if rows.len() >= ask.need && may_end {
                break;
            }
        }
        // HOW MANY PASS A CONDITION nobody can say before. An eighth of the range
        // read and none passed, or half of it and the page not full: the ordinary
        // road reads the rest better.
        let left = !queue.is_empty() || entries.peek().is_some();
        if more && left && rows.len() < ask.need && (read >= long / 2 || (rows.is_empty() && read >= long / 8)) {
            counted!("interp.a page in its index's order was given up: too few of its nodes pass its condition");
            return Ok(IndexOrderRead::Ordinary);
        }
    }
    if stopped && rows.len() < ask.need {
        return may_lack();
    }
    Ok(IndexOrderRead::Page(rows))
}

/// Whether `node`'s own values of an index's `props` make the `key` it was
/// found under.
fn still_filed_under(node: &Value, props: &[String], key: &IndexKey) -> bool {
    let Value::Node { props: have, .. } = node else {
        return false;
    };
    let keys: Vec<Option<IndexKey>> = props.iter().map(|p| have.get(p).and_then(|v| Graph::indexed_as(v).0)).collect();
    if let [own] = keys.as_slice() {
        return own.as_ref() == Some(key);
    }
    let parts: Vec<Option<&IndexKey>> = keys.iter().map(Option::as_ref).collect();
    composite_key::tuple(&parts) == tuple_of(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_store::IndexDef;
    use engram_store::record::PropertyId;

    /// WHAT NAMES NEARLY EVERY NODE of a large label is not few for a large page, and to say so of any page
    /// no more is walked than decides it, with writes pending beside the index's base.
    #[test]
    fn a_bound_is_counted_as_far_as_it_decides() {
        const WALKED: &str = "index.entries walked to count a range under an overlay";
        let entry = |i: i64| (IndexKey::Int(i), i.to_be_bytes().to_vec());
        let all = 200_000;
        let own = RangeIndex::from_entries(IndexDef::new(1, PropertyId(1)), 1, (0..all).map(entry).collect(), 0);
        let above = |least: i64| reach(BinOp::Ge, &IndexKey::Int(least));
        // The root of 25,000 times 200,000 is 70,710: more than are looked through elsewhere.
        assert!(!names_few(&own, 25_000, above(1_000)), "a bound that names nearly every node is taken for few");
        assert_eq!([70_000, 70_711].map(|n| names_few(&own, 25_000, above(all - n))), [true, false]);
        let written: BTreeMap<Vec<u8>, Option<IndexKey>> = (0..10).map(|i| (i64::to_be_bytes(all + i).to_vec(), Some(IndexKey::Int(all + i)))).collect();
        let own = own.with_changes_folding_at(&written, 2, usize::MAX).expect("carried");
        let (few, c) = engram_observe::with_counters(|| names_few(&own, 10, above(0)));
        let walked = c.get(WALKED).copied().unwrap_or(0);
        assert!(!few && (1..1_500).contains(&walked), "{walked} entries were walked for a page of ten");
    }
}
