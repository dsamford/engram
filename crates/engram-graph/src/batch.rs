//! R8 — the columnar aggregate scan.
//!
//! `MATCH (n[:L…]) [WHERE p] {RETURN | WITH … RETURN} <aggregates>[, keys]`
//! with no hops and no joins: the statement class that was still 5–14 s on
//! the production port (`IS NOT NULL` counts, label-OR `count(m)`, every
//! `n.x, count(*)` histogram, and the census shape
//! `WITH count(e), count(CASE WHEN exists((e)-[:T]->(:L)) THEN 1 END)`).
//! The row-at-a-time path materialised a node value per row, bound it into
//! a row, evaluated the WHERE and folded. Here the demanded property
//! COLUMNS are read once as id-sorted vectors, walked in alignment with the
//! label's membership, predicates and aggregate arguments are evaluated
//! over locals bound straight from the columns, and the aggregates fold
//! straight from the columns. No `Value::Node`, no props map, no `Row`.
//!
//! ONE evaluator. Every expression over `n` is REWRITTEN — `n.p` → a local
//! `__col_p`, `n:L` → a boolean local, `exists((n)-[:T]->(:L))` → a boolean
//! local answered by the adjacency table — and handed to the same
//! `eval_with` every other path uses, so an operator here means exactly
//! what it means everywhere. An expression that reads `n` any other way
//! declines the whole statement to the general path.

use std::collections::BTreeMap;

use engram_cypher::ast::{BinOp, Expr};
use engram_cypher::bindings::VarMap;
use engram_cypher::eval::{Scope, eval_with, is_aggregate_fn};
use engram_cypher::stmt::{
    Clause, NodePattern, OrderItem, PathPattern, Pattern, ProjItem, Projection, RelDir,
    SingleQuery,
};
use engram_cypher::{Truth, Value};
use engram_observe::{counted, sometimes};
use engram_store::ReadDemand;

use crate::interp::{
    AggSite, QueryResult, Row, RunError, SiteAcc, agg_key_of, best_declared_seek, held_check,
    cmp_order_keys, column_name, conjunct_count, contains_opaque, eval_count, free_vars_of,
    prop_eq_candidates, seek_candidates,
};
use crate::pipeline::subquery_end_gather_enabled;
use crate::{ColumnFamily, Dir, Graph, PropColumn};

/// One item of the aggregating projection, in the rewritten grammar.
enum Item {
    /// A grouping key — any rewritten expression (`n.k`, `n.k % 7`, …).
    Key(Expr),
    /// An aggregate, with its rewritten argument if not star.
    Agg(AggSite, Option<Expr>),
}

/// An `exists((n)-[:T…]->(:L…))` probe the rewrite lifted into a local.
#[derive(Clone)]
struct Probe {
    local: String,
    dir: Dir,
    types: Vec<String>,
    labels: Vec<String>,
    /// The far end's inline property map (`(:Country {iso3: $a})`), every
    /// value variable-free, when it carries one. Resolved ONCE per walk into
    /// the sorted ids of `labels` satisfying it (`Walk::probe_ends`), and the
    /// per-member probe then asks whether any typed neighbour is in that
    /// set. Until this existed such a probe declined the whole columnar
    /// stage, and the general path ran the pattern matcher per row: the
    /// production `exists((g)-[:PERCHES_ON|…]->(:Country {iso3: $a}))` over
    /// 44k Crag took 20.3 s against Neo4j's 40 ms.
    end_filter: Option<Expr>,
}

/// What the rewrite collects while it walks expressions over the scanned
/// variable.
#[derive(Default)]
struct Reads {
    props: Vec<String>,
    labels: Vec<String>,
    probes: Vec<Probe>,
    /// `type(r)` was read — bound per relationship from its type token.
    type_read: bool,
    /// Properties read ONLY as `IS [NOT] NULL` — presence, never a value.
    presence: Vec<String>,
    /// `id(var)` was read — bound per member from its own id (fix 46),
    /// never a record read.
    id_read: bool,
    /// `count{(n)-[:T…]-()}` probes — a degree per member from the
    /// adjacency table.
    degrees: Vec<DegreeProbe>,
    /// The local-name tag: empty for a single-variable scan, `a.` / `r.` /
    /// `b.` for the ends and relationship of a hop.
    tag: String,
}

impl Reads {
    /// Whether the items read a property the predicate never touches —
    /// neither its value nor its presence. Only then can a second phase
    /// save anything: that column is read over the survivors alone.
    fn has_column_beyond(&self, pred: &Reads) -> bool {
        self.props
            .iter()
            .any(|p| !pred.props.contains(p) && !pred.presence.contains(p))
    }

    /// Fold `other`'s reads into these (one walk binds both).
    fn merge(&mut self, other: Reads) {
        self.id_read |= other.id_read;
        for p in other.props {
            if !self.props.contains(&p) {
                self.props.push(p);
            }
        }
        for l in other.labels {
            if !self.labels.contains(&l) {
                self.labels.push(l);
            }
        }
        for p in other.presence {
            if !self.presence.contains(&p) {
                self.presence.push(p);
            }
        }
        for pr in other.probes {
            if !self.probes.iter().any(|q| q.local == pr.local) {
                self.probes.push(pr);
            }
        }
        for d in other.degrees {
            if !self.degrees.iter().any(|q| q.local == d.local) {
                self.degrees.push(d);
            }
        }
        self.type_read |= other.type_read;
    }

    fn tagged(tag: &str) -> Reads {
        Reads {
            tag: tag.to_string(),
            ..Reads::default()
        }
    }

    /// An empty set of reads whose patterns and degrees are named after
    /// `first`'s (ledger L-2326): one `first` reads keeps its local, and any
    /// other is numbered past them. Two sets named apart each called their
    /// first pattern `__ex_0`, and wherever both were bound, or merged, one
    /// answered for the other.
    fn naming_after(first: &Reads) -> Reads {
        Reads {
            tag: first.tag.clone(),
            probes: first.probes.clone(),
            degrees: first.degrees.clone(),
            ..Reads::default()
        }
    }

    /// Nothing is read of the variable: no property value or presence, no
    /// label test, probe or degree, neither its id nor its type.
    fn reads_nothing(&self) -> bool {
        self.props.is_empty()
            && self.presence.is_empty()
            && self.labels.is_empty()
            && self.probes.is_empty()
            && self.degrees.is_empty()
            && !self.id_read
            && !self.type_read
    }
}

/// A degree probe the rewrite lifted into a local.
#[derive(Clone)]
struct DegreeProbe {
    local: String,
    dir: Dir,
    types: Vec<String>,
}

/// The local `type(r)` rewrites to.
const LOCAL_TYPE: &str = "\u{0}__type";

/// What kind of thing the scanned variable is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Node,
    Rel,
}

/// What the scan walks: a node population by label, or a relationship
/// population by type — `MATCH ()-[r:T…]->() … RETURN <aggregates over
/// r.props>`, the five SUPPLIES histograms at 6.6–6.9 s on the production
/// port (the general path expanded every node to reach every relationship
/// and decoded each one in full).
enum Source {
    /// Nodes carrying every label in `labels`; when `labels` is empty and
    /// the WHERE implies the node carries one of `any_of`, the population
    /// is that union instead of every node.
    Nodes {
        labels: Vec<String>,
        any_of: Vec<String>,
    },
    Rels {
        types: Vec<String>,
    },
}

/// The labels a satisfying node must carry ONE of, read off the WHERE:
/// `n:A` → {A} (any one label of a conjunction is a superset);
/// `a AND b` → either side's set; `a OR b` → both sides' union, or none
/// if either side implies nothing. Everything else implies nothing.
pub(crate) fn implied_labels(e: &Expr, var: &str) -> Option<Vec<String>> {
    match e {
        Expr::HasLabels { of, labels } => match of.as_ref() {
            Expr::Var(v) if v == var && !labels.is_empty() => Some(vec![labels[0].clone()]),
            _ => None,
        },
        Expr::And(a, b) => implied_labels(a, var).or_else(|| implied_labels(b, var)),
        Expr::Or(a, b) => {
            let mut l = implied_labels(a, var)?;
            for x in implied_labels(b, var)? {
                if !l.contains(&x) {
                    l.push(x);
                }
            }
            Some(l)
        }
        _ => None,
    }
}

impl Reads {
    fn note_prop(&mut self, p: &str) {
        if !self.props.iter().any(|x| x == p) {
            self.props.push(p.to_string());
        }
    }
    fn note_degree(&mut self, dir: Dir, types: &[String]) -> String {
        if let Some(d) = self
            .degrees
            .iter()
            .find(|d| d.dir == dir && d.types == types)
        {
            return d.local.clone();
        }
        let local = format!("\u{0}__deg_{}{}", self.tag, self.degrees.len());
        self.degrees.push(DegreeProbe {
            local: local.clone(),
            dir,
            types: types.to_vec(),
        });
        local
    }
    fn note_presence(&mut self, p: &str) {
        if !self.presence.iter().any(|x| x == p) {
            self.presence.push(p.to_string());
        }
    }
    /// The presence-only properties: read as `IS [NOT] NULL` and never for
    /// a value (a value read serves the null test too).
    fn presence_only(&self) -> Vec<String> {
        self.presence
            .iter()
            .filter(|p| !self.props.contains(p))
            .cloned()
            .collect()
    }
    fn note_label(&mut self, l: &str) {
        if !self.labels.iter().any(|x| x == l) {
            self.labels.push(l.to_string());
        }
    }
    fn note_probe(
        &mut self,
        dir: Dir,
        types: &[String],
        labels: &[String],
        end_filter: Option<&Expr>,
    ) -> String {
        if let Some(p) = self.probes.iter().find(|p| {
            p.dir == dir
                && p.types == types
                && p.labels == labels
                && p.end_filter.as_ref() == end_filter
        }) {
            return p.local.clone();
        }
        let local = format!("\u{0}__ex_{}{}", self.tag, self.probes.len());
        self.probes.push(Probe {
            local: local.clone(),
            dir,
            types: types.to_vec(),
            labels: labels.to_vec(),
            end_filter: end_filter.cloned(),
        });
        local
    }
}

/// The final projection when an aggregating WITH precedes the RETURN:
/// expressions over the WITH's aliases, with its own ORDER/SKIP/LIMIT.
struct Final {
    items: Vec<Expr>,
    columns: Vec<String>,
    order: Vec<OrderItem>,
    skip: Option<Expr>,
    limit: Option<Expr>,
}

/// The statement, recognised — or `None` for any shape outside the class.
struct Plan {
    source: Source,
    pred: Option<Expr>,
    reads: Reads,
    items: Vec<Item>,
    columns: Vec<String>,
    /// ORDER BY of the aggregating projection, over its own columns.
    order: Vec<(usize, bool)>,
    /// Every `var.prop = x` (x variable-free) the WHERE carries — the
    /// candidates a derived range index can SEEK instead of scanning the
    /// label; `columnar_seek_ids` picks among them at run time.
    seeks: Vec<(String, crate::interp::SeekValues)>,
    /// Every `var.prop STARTS WITH x` (x variable-free) the WHERE carries —
    /// a PREFIX a declared index seeks as a range (`columnar_seek_ids`).
    prefixes: Vec<(String, Expr)>,
    texts: Vec<(String, engram_cypher::BinOp, String)>,
    /// Every `var.prop < / <= / > / >= x` (x variable-free) the WHERE
    /// carries — a RANGE a declared index seeks (fix 47).
    ranges: Vec<(String, engram_cypher::BinOp, Expr)>,
    /// Whether `seeks` IS the whole predicate — every conjunct of the WHERE
    /// (the pattern map's equalities included) is one of them. Then a count
    /// over them can be answered from the indexes alone; see `covered_count`.
    covered: bool,
    skip: Option<Expr>,
    limit: Option<Expr>,
    final_: Option<Final>,
}

/// Whether an aggregate plan can be answered by COUNTING an index intersection
/// without reading a record: no reads of any kind, and every item a `count(*)`
/// (`count(n)` folds into one in `aggregating_items` — a matched node is never
/// null), no DISTINCT, no grouping key.
fn covered_count_applies(plan: &Plan) -> bool {
    let r = &plan.reads;
    // The predicate's rewrite registered the keys it compares as column
    // reads; covered means those ARE the seek keys, and nothing else is read.
    let only_seek_keys = r.props.iter().all(|p| {
        plan.seeks.iter().any(|(k, _)| k == p)
            || plan.prefixes.iter().any(|(k, _)| k == p)
            || plan.ranges.iter().any(|(k, _, _)| k == p)
    });
    if !(only_seek_keys
        && r.labels.is_empty()
        && r.probes.is_empty()
        && r.degrees.is_empty()
        && r.presence_only().is_empty()
        && !r.type_read)
    {
        return false;
    }
    count_star_only(&plan.items)
}

/// Whether every item is a plain `count(*)` (`count(n)` folds into one in
/// `aggregating_items` — a matched node is never null): no DISTINCT, no
/// grouping key, nothing else.
fn count_star_only(items: &[Item]) -> bool {
    !items.is_empty()
        && items.iter().all(|it| {
            matches!(it, Item::Agg(site, None) if site.star && site.name == "count" && !site.distinct)
        })
}

/// The columns a set of reads takes over ONE label, ALIGNED to the label's
/// members and served from the property-column cache: the value columns
/// as the cache's kept aligned vectors (`Graph::prop_column_aligned` —
/// aligned once per column and kept, no value copied per statement; `align`
/// per statement copied every value of every column read: 44k lists for
/// `$a IN coalesce(g.cedarBark, [])`, 17.8 ms against Neo4j's 6.9),
/// the presence-only columns built over the members. `None` when a value
/// column is not cached — the walk assembles and keeps it, and the next
/// read comes here.
struct AlignedColumns {
    values: Vec<(String, std::sync::Arc<Vec<Value>>)>,
    presence: Vec<(String, Vec<Value>)>,
}

impl AlignedColumns {
    /// A view of positions `[lo, hi)` of every column — what `eval_column`
    /// reads, as slices.
    fn view(&self, lo: usize, hi: usize) -> crate::vectorized::ColView<'_> {
        let mut view: crate::vectorized::ColView<'_> = BTreeMap::new();
        for (k, c) in &self.values {
            view.insert(k.clone(), &c[lo..hi]);
        }
        for (k, c) in &self.presence {
            view.insert(k.clone(), &c[lo..hi]);
        }
        view
    }
}

fn aligned_columns(
    graph: &Graph,
    label: &str,
    reads: &Reads,
    members: &[u64],
) -> Option<AlignedColumns> {
    let mut values: Vec<(String, std::sync::Arc<Vec<Value>>)> =
        Vec::with_capacity(reads.props.len());
    for p in &reads.props {
        let col = graph.prop_column_aligned(label, p, members)?;
        values.push((local_for_prop(&reads.tag, p), col));
    }
    let mut presence: Vec<(String, Vec<Value>)> = Vec::new();
    for p in reads.presence_only() {
        // A property nothing ever wrote is absent on every member (see
        // `Graph::prop_column_aligned`): a presence column of Nulls.
        if graph.prop_token_peek(&p).is_none() {
            counted!("graph.property column absent everywhere");
            presence.push((
                local_for_prop(&reads.tag, &p),
                vec![Value::Null; members.len()],
            ));
            continue;
        }
        let copies = std::cell::Cell::default();
        let ids = match graph.prop_column_served_within(label, &p, true, crate::ColumnReader::Whole, &copies) {
            Ok(PropColumn::Presence(ids)) => ids,
            Ok(_) => return None,
            Err(_) => {
                copies.get().count_not_lined_up();
                return None;
            }
        };
        // What the walk binds for a presence-only local: `true` where the
        // property is present, Null where it is not.
        let mut out = Vec::with_capacity(members.len());
        let mut ci = 0usize;
        for &id in members {
            while ci < ids.len() && ids[ci] < id {
                ci += 1;
            }
            out.push(if ci < ids.len() && ids[ci] == id {
                Value::Bool(true)
            } else {
                Value::Null
            });
        }
        presence.push((local_for_prop(&reads.tag, &p), out));
    }
    Some(AlignedColumns { values, presence })
}

/// How often a label's members are read again beside commits that change them.
const MEMBERS_READ: usize = 4;

/// A label's members, and its cached columns lined up with them.
type LabelOverColumns = (std::sync::Arc<Vec<u64>>, AlignedColumns);

/// A label's members, and the positions among them of those found.
type FoundInLabel = (std::sync::Arc<Vec<u64>>, Vec<usize>);

/// `label`'s members and the columns `reads` names lined up with them, OF ONE
/// MEMBERSHIP: the members are read, then the columns, and where a commit changed
/// the label's membership meanwhile both are read again. A node it deleted has no
/// value in the columns, and would pass a condition that asks for none.
///
/// Where a commit that publishes kept a column from being served, it is waited
/// for once, at most as long as the walk these save would take
/// ([`crate::commit_ends::waited_to_line_up`]), and both are read after it: nothing
/// read before a wait is used after it. `None` is the walk's.
fn label_over_cached_columns(graph: &Graph, label: &str, reads: &Reads) -> Result<Option<LabelOverColumns>, RunError> {
    crate::commit_ends::asks_for_columns();
    let mut waited = false;
    for _ in 0..MEMBERS_READ {
        let before = graph.membership_epoch(label);
        let members = graph.members_all(std::slice::from_ref(&label.to_string())).map_err(RunError::Graph)?.to_arc_vec();
        let Some(cols) = aligned_columns(graph, label, reads, &members) else {
            let presence = reads.presence_only();
            if waited || !crate::commit_ends::waited_to_line_up(graph, label, &reads.props, &presence, members.len()) {
                return Ok(None);
            }
            waited = true;
            counted!("interp.columns lined up once a commit had ended");
            continue;
        };
        if graph.membership_epoch(label) == before {
            return Ok(Some((members, cols)));
        }
        counted!("interp.a label's members were read again: a commit changed them as its columns were lined up");
    }
    Ok(None)
}

/// The columns `reads` names lined up with `walk`'s members, OF THE WALK'S OWN
/// READING: `walk` read `walk_reads` of `label` whole. A row is made of the walk's
/// values, so its predicate is judged by them and by no later ones: a commit that
/// landed since would have a row pass by a value it doesn't hold. A cached copy
/// serves only where the cache holds the very column the walk views; `None` else,
/// and the walk judges by what it read. No commit is waited for: the walk has its
/// columns.
fn columns_of_the_walk(
    graph: &Graph,
    label: &str,
    reads: &Reads,
    walk_reads: &Reads,
    walk: &Walk,
) -> Option<AlignedColumns> {
    let value = |p: &String| {
        let at = walk_reads.props.iter().position(|read| read == p)?;
        match &walk.columns[at] {
            WalkColumn::Shared { col, .. } => graph.this_column_aligned(label, p, col, &walk.members),
            // A property nothing ever wrote.
            WalkColumn::Owned(none) if none.is_empty() && graph.prop_token_peek(p).is_none() => {
                Some(std::sync::Arc::new(vec![Value::Null; walk.members.len()]))
            }
            WalkColumn::Owned(_) => None,
        }
    };
    let mut cols = AlignedColumns { values: Vec::new(), presence: Vec::new() };
    for p in &reads.props {
        cols.values.push((local_for_prop(&reads.tag, p), value(p)?));
    }
    for p in reads.presence_only() {
        let local = local_for_prop(&reads.tag, &p);
        match walk.presence.iter().find(|(read, _, _)| *read == p) {
            Some((_, ids, _)) => {
                let has = |id: &u64| if ids.binary_search(id).is_ok() { Value::Bool(true) } else { Value::Null };
                cols.presence.push((local, walk.members.iter().map(has).collect()));
            }
            // Read for its value by the walk.
            None => cols.values.push((local, value(&p)?)),
        }
    }
    Some(cols)
}

/// The positions among `walk`'s members of those that satisfy `pred`, judged a
/// column at a time by the values the walk read ([`columns_of_the_walk`]); `None`
/// where it is the walk's to judge.
#[allow(clippy::too_many_arguments)]
fn survivors_of_the_walk(
    graph: &Graph,
    label: &str,
    pred: &Expr,
    reads: &Reads,
    walk_reads: &Reads,
    walk: &Walk,
    cap: Option<usize>,
    scope: &Scope<'_>,
) -> Option<Vec<usize>> {
    if graph.staged_conjuncts_enabled() && crate::vectorized::raises_behind_a_false(pred, scope) {
        return None;
    }
    let cols = columns_of_the_walk(graph, label, reads, walk_reads, walk)?;
    judged_over_columns(graph, &cols, walk.members.len(), pred, cap, scope)
}

/// `label`'s members, and the positions among them of those that satisfy `pred`
/// over its cached columns ([`label_over_cached_columns`]).
fn survivors_of_the_label(
    graph: &Graph,
    label: &str,
    pred: &Expr,
    reads: &Reads,
    cap: Option<usize>,
    scope: &Scope<'_>,
) -> Result<Option<FoundInLabel>, RunError> {
    if graph.staged_conjuncts_enabled() && crate::vectorized::raises_behind_a_false(pred, scope) {
        return Ok(None);
    }
    let Some((members, cols)) = label_over_cached_columns(graph, label, reads)? else {
        return Ok(None);
    };
    let hits = judged_over_columns(graph, &cols, members.len(), pred, cap, scope);
    Ok(hits.map(|hits| (members, hits)))
}

/// The members of the label's population satisfying `pred`, by POSITION in
/// `members` and in id order, evaluated column-at-a-time over the cached
/// aligned columns in chunks of `PRED_CHUNK` — stopping at `cap` survivors
/// when the statement has one (a bare LIMIT), so a listing that keeps its
/// first five matches costs the chunks up to the fifth, as Neo4j's
/// pipelined scan does. `None` when a column is not cached, the predicate
/// is a form `eval_column` declines, or it answers a non-boolean (the
/// per-member walk raises that error). Fix 40: the columnar projection
/// bound a scope and walked the predicate per member — `MATCH
/// (s:Brook) WHERE s.chestnutLoam = $t AND s.status <> 'stale' AND
/// s.acornHue > $cutoff … LIMIT 5` evaluated ~20k members at ~1 µs
/// each with every column served from the cache (90–183 ms on the mirror
/// against Neo4j's 3–4), where the same predicate's count over the same
/// columns ran column-at-a-time in a third of the time per member.
const PRED_CHUNK: usize = 4096;

/// Fix 82: whether a scan of `n` members visits its chunks from BOTH ends
/// — a CAPPED scan (a bare LIMIT, no ORDER BY) of more than one chunk.
/// Ids are minted in creation order, so a label's newest members sit at
/// the end of id order, and the listings that cap without ordering are
/// recency-filtered (`acornHue > $cutoff`, `status <> 'stale'`): the
/// forward scan met its fifth Brook match after the whole label (8 ms
/// on the mirror — every chunk evaluated, the limit reached in the last)
/// where Neo4j's scan of the chestnutBark index meets matches spread at random
/// through UUID order in under 2. A bare LIMIT wants ANY k matches; the k
/// found come back in id order. The column-at-a-time scan and the
/// per-member walk share the order, so a statement answers the same k
/// rows cold (the walk that assembles the columns) and warm.
///
/// Fix 122: and only with a PREDICATE. Both-ends exists to meet a selective
/// filter sooner when the matches sit at the end of id order; with no filter
/// every member matches, the first chunk already answers the whole limit, and
/// reordering the chunks buys nothing while costing locality. The bare
/// listing `MATCH (p:Person) RETURN p.id, p.firstName LIMIT 5000` took this
/// path for no reason.
fn scan_from_both_ends(n: usize, cap: Option<usize>, has_pred: bool) -> bool {
    has_pred && cap.is_some() && n.div_ceil(PRED_CHUNK) > 1
}

/// The chunks of a scan of `n` members in visiting order: forward, or from
/// both ends — the last chunk first, then the first, then the second-last…
fn scan_chunk_order(n: usize, cap: Option<usize>, has_pred: bool) -> Vec<usize> {
    let chunks = n.div_ceil(PRED_CHUNK);
    if !scan_from_both_ends(n, cap, has_pred) {
        return (0..chunks).collect();
    }
    counted!("interp.columnar projection scanned its chunks from both ends for the limit");
    let mut order = Vec::with_capacity(chunks);
    let (mut a, mut b) = (0usize, chunks);
    while a < b {
        b -= 1;
        order.push(b);
        if a < b {
            order.push(a);
            a += 1;
        }
    }
    order
}

/// Put projected rows (their id trailing, `project_row`) and their order
/// keys into id order — the per-member walk's answer after a scan from
/// both ends, as the column-at-a-time scan answers it.
fn sort_rows_by_trailing_id(rows: &mut Vec<Vec<Value>>, keys: &mut Vec<Vec<Value>>) {
    let mut perm: Vec<usize> = (0..rows.len()).collect();
    perm.sort_by_key(|&i| match rows[i].last() {
        Some(Value::Int(id)) => *id,
        _ => i64::MAX,
    });
    let mut r: Vec<Option<Vec<Value>>> = std::mem::take(rows).into_iter().map(Some).collect();
    let mut k: Vec<Option<Vec<Value>>> = std::mem::take(keys).into_iter().map(Some).collect();
    for &i in &perm {
        rows.push(r[i].take().expect("row"));
        keys.push(k[i].take().expect("key"));
    }
}

fn survivors_over_cached_columns(
    graph: &Graph,
    label: &str,
    pred: &Expr,
    reads: &Reads,
    members: &[u64],
    cap: Option<usize>,
    scope: &Scope<'_>,
) -> Option<Vec<usize>> {
    // Before a column is lined up: what no False hides is the walk's to raise.
    if graph.staged_conjuncts_enabled() && crate::vectorized::raises_behind_a_false(pred, scope) {
        return None;
    }
    let cols = aligned_columns(graph, label, reads, members)?;
    judged_over_columns(graph, &cols, members.len(), pred, cap, scope)
}

/// The positions of the `n` rows of `cols` that satisfy `pred`, ascending, `cap` of
/// them at most; `None` where a member at a time is to answer.
fn judged_over_columns(
    graph: &Graph,
    cols: &AlignedColumns,
    n: usize,
    pred: &Expr,
    cap: Option<usize>,
    scope: &Scope<'_>,
) -> Option<Vec<usize>> {
    let from_both_ends = scan_from_both_ends(n, cap, true);
    // A predicate of several conjuncts is judged a conjunct at a time, a
    // later one only over the rows the earlier ones left (ledger L-2218,
    // `vectorized::chunk_hits`). One conjunct, or the lever off, is the
    // predicate whole over every row, as below.
    let stages = if graph.staged_conjuncts_enabled() {
        crate::vectorized::conjuncts_in_stages(pred)
    } else {
        Vec::new()
    };
    let mut hits: Vec<usize> = Vec::new();
    let mut done = false;
    for c in scan_chunk_order(n, cap, true) {
        let lo = c * PRED_CHUNK;
        let hi = n.min(lo + PRED_CHUNK);
        let view = cols.view(lo, hi);
        if stages.len() > 1 {
            for i in crate::vectorized::chunk_hits(&stages, hi - lo, &view, scope)? {
                hits.push(lo + i);
                if cap.is_some_and(|c| hits.len() >= c) {
                    done = true;
                    break;
                }
            }
            if done {
                break;
            }
            continue;
        }
        let truth = crate::vectorized::eval_column(pred, "", hi - lo, &view, scope)?;
        for (i, v) in truth.iter().enumerate() {
            match v.truth() {
                Some(Truth::True) => {
                    hits.push(lo + i);
                    if cap.is_some_and(|c| hits.len() >= c) {
                        done = true;
                        break;
                    }
                }
                Some(_) => {}
                None => return None,
            }
        }
        if done {
            break;
        }
    }
    if from_both_ends {
        hits.sort_unstable();
    }
    Some(hits)
}

/// Fix 70: a `COUNT { … }` / `EXISTS { … }` body that is ONE typed, directed
/// hop from a BOUND node to an unbound end carrying at most one label and
/// no map, whose WHERE reads only that end's properties, evaluated
/// column-at-a-time: the end ids from the adjacency table (kept to the
/// label's members), each demanded property gathered from the label's
/// CACHED column by binary search, the predicate over those vectors — no
/// scope bound and no expression walked per neighbour. The Aster
/// dashboard evaluates eight `COUNT { (x:Anvil)-[:FORAGES_IN]
/// ->(p) WHERE coalesce(x.status, 'backlog') = '…' }` per project row over
/// ~15k items: the `dash` decomposition on the mirror priced ONE such count
/// at 9–16 ms (about a microsecond per item visited, Neo4j's 0.07) and the
/// eight at 75 ms of the statement's 149 (Neo4j 22). `None` — the general
/// matcher — for any richer shape, an uncached column, a predicate the
/// vectoriser declines, or a row answering a non-boolean (the matcher
/// raises); `Some(0)` for a named type never minted. `exists` stops at the
/// first True.
/// One cached column a vectorised subquery gathers from: its local name in
/// the rewritten predicate, the label's `(id, value)` column, and whether
/// the read is PRESENCE-only (`IS [NOT] NULL` — bound Bool/Null, not the value).
type GatheredColumn = (String, std::sync::Arc<Vec<(u64, Value)>>, bool);

pub(crate) fn count_hop_ends_vectorised(
    graph: &Graph,
    pattern: &Pattern,
    where_: Option<&Expr>,
    row: &VarMap,
    params: &BTreeMap<String, Value>,
    exists: bool,
) -> Result<Option<i64>, RunError> {
    if !graph.columnar_scans_enabled() || graph.in_txn_with_writes() || pattern.paths.len() != 1 {
        return Ok(None);
    }
    // And while it validates its reads with precision locking off: the lane
    // reads no record either (ledger L-2334).
    if graph.validates_reads() {
        counted!("interp.a lane that skips a node's expansion stood aside for a transaction recording its hops");
        return Ok(None);
    }
    let path = &pattern.paths[0];
    if path.shortest.is_some() || path.var.is_some() || path.hops.len() != 1 {
        return Ok(None);
    }
    let (rel, end) = &path.hops[0];
    if rel.var.is_some()
        || rel.props.is_some()
        || rel.length.is_some()
        || rel.types.is_empty()
        || rel.dir == RelDir::Undirected
    {
        return Ok(None);
    }
    let bound_node = |n: &NodePattern| -> Option<u64> {
        match n.var.as_ref().and_then(|v| row.get(v)) {
            Some(Value::Node { id, .. }) => Some(*id),
            _ => None,
        }
    };
    let bare = |n: &NodePattern| n.labels.is_empty() && n.props.is_none();
    let unbound_far = |n: &NodePattern| {
        n.props.is_none()
            && n.labels.len() <= 1
            && !n.var.as_ref().is_some_and(|v| row.contains_key(v))
    };
    let (from, far, dir) = match (bound_node(&path.start), bound_node(end)) {
        (Some(a), None) if bare(&path.start) && unbound_far(end) => (
            a,
            end,
            if rel.dir == RelDir::Out {
                Dir::Out
            } else {
                Dir::In
            },
        ),
        (None, Some(b)) if bare(end) && unbound_far(&path.start) => (
            b,
            &path.start,
            if rel.dir == RelDir::Out {
                Dir::In
            } else {
                Dir::Out
            },
        ),
        _ => return Ok(None),
    };
    let Some(tokens) = graph.type_tokens_peek(&rel.types) else {
        return Ok(None);
    };
    if tokens.is_empty() {
        counted!("interp.subquery hop evaluated column-at-a-time");
        return Ok(Some(0)); // a named type never minted has no edges
    }
    let tokens = Some(tokens);
    let label: Option<&String> = far.labels.first();
    let (rw, reads) = match where_ {
        None => (None, Reads::default()),
        Some(w) => {
            let Some(fv) = far.var.as_deref() else {
                return Ok(None);
            };
            if label.is_none()
                || contains_opaque(w)
                || !reads_only(w, std::slice::from_ref(&fv.to_string()))
            {
                return Ok(None);
            }
            let mut reads = Reads::default();
            let Some(rw) = rewrite(w, fv, Kind::Node, &mut reads) else {
                return Ok(None);
            };
            if !reads.labels.is_empty()
                || !reads.probes.is_empty()
                || !reads.degrees.is_empty()
                || reads.type_read
                || reads.id_read
            {
                return Ok(None);
            }
            (Some(rw), reads)
        }
    };
    // Every demanded column must be CACHED before any adjacency is read.
    // Fix 79: one that is not is LOADED WHOLE and kept (`label_value_columns`
    // — the read the property-column cache files), for a label small
    // enough that reading it whole is the cost of one of today's
    // evaluations, not a gamble. The Aster dashboard's nine
    // `COUNT { (w:Anvil)-[:FORAGES_IN]->(p) WHERE
    // coalesce(w.status, 'backlog') = … }` per project declined here on
    // every run, because nothing had ever read `Anvil.status` as a
    // column (the listings bind `properties(w)` whole): 14k projected
    // record reads per statement, 156 ms against Neo4j's 21.5 on the
    // mirror after fix 70. One whole-label read is ~15k gets once; every
    // later body over that label is column-at-a-time. A label past the
    // bound, or a load that declines, still hands the body to the matcher.
    //
    // Fix 121: the ENDS are collected first, because what they cost to read is
    // the whole question. Before this, the column loop ran first and a label
    // past the whole-read ceiling simply declined — permanently, since the two
    // sites that would mint the column refuse on the same constant (fix 118).
    // The fallback was one projected record read per end: 113,065 of them for
    // a query returning twenty-five rows, 137 ms against Neo4j's 28.
    //
    // Knowing the ends first turns the ceiling from a cliff into a choice.
    // The label may be 3,055,774 nodes, but this hop touches a few thousand,
    // and gathering exactly those is bounded by the FAN-OUT rather than by the
    // label. The bare constant remains the right guard for the two `interp.rs`
    // warm sites, which mint a WHOLE column and genuinely scale with the label.
    let mut ids: Vec<u64> = Vec::new();
    graph.adjacent_slim_for_each(from, dir, &tokens, |e| ids.push(e.peer));
    if let Some(l) = label {
        let members = graph.members(Some(l))?;
        ids.retain(|id| graph.members_contains(&members, *id));
    }
    let mut columns: Vec<GatheredColumn> = Vec::new();
    if let Some(l) = label {
        let mut wanted: Vec<(String, bool)> =
            reads.props.iter().map(|p| (p.clone(), false)).collect();
        wanted.extend(reads.presence_only().into_iter().map(|p| (p, true)));
        for (p, presence) in wanted {
            let served = graph.prop_column_served(l, &p, false, crate::ColumnReader::Hop);
            // A hop that declined the column's fold may not copy the column,
            // nor walk its label for a column of its own: it gathers its own
            // ends below (ledger L-2626).
            let declined = matches!(served, Err(crate::NotServed::Declined));
            let col = match served {
                Ok(PropColumn::Values(col)) => col,
                _ => {
                    if declined || graph.count_label_nodes(l) > graph.whole_label_read_max() {
                        // Fix 118's counter. This decline WAS permanent: the
                        // column is absent, the label is over the ceiling, and
                        // the two sites that would mint it refuse on the same
                        // constant. Measured 213 ms then 265 ms over two
                        // passes of the same eight seeds, with no learning.
                        if !declined {
                            counted!("interp.subquery hop declined: label over the whole-read ceiling");
                        }
                        // Fix 121: gather just this hop's ends instead. The
                        // cost is |ends|, not |label|, so the comparison that
                        // matters is between them — a fan-out approaching the
                        // label's size gains nothing and keeps the old path.
                        // `LEAN_COLUMN_BATCH` is the floor: below it, today's
                        // projected reads are already cheap and a gather would
                        // only add a sort.
                        if !subquery_end_gather_enabled()
                            || ids.len() < crate::interp::LEAN_COLUMN_BATCH
                            || (ids.len() as u64).saturating_mul(2) >= graph.count_label_nodes(l)
                        {
                            return Ok(None);
                        }
                        let mut want: Vec<u64> = ids.clone();
                        want.sort_unstable();
                        want.dedup();
                        let Ok(mut gathered) = graph.column_entries_gather_many(
                            ColumnFamily::Nodes,
                            std::slice::from_ref(&p),
                            &want,
                        ) else {
                            return Ok(None);
                        };
                        let Some(mut col) = gathered.pop() else {
                            return Ok(None);
                        };
                        // The lookup below is a binary search, so the gather
                        // has to arrive sorted by id whatever order it came in.
                        col.sort_unstable_by_key(|(i, _)| *i);
                        counted!("interp.subquery hop gathered only its own ends");
                        columns.push((
                            local_for_prop(&reads.tag, &p),
                            std::sync::Arc::new(col),
                            presence,
                        ));
                        continue;
                    }
                    let Some(mut loaded) =
                        label_value_columns(graph, l, std::slice::from_ref(&p), params)?
                    else {
                        return Ok(None);
                    };
                    let Some(col) = loaded.pop() else {
                        return Ok(None);
                    };
                    counted!("interp.subquery hop loaded its far end's column whole");
                    col.into_arc()
                }
            };
            columns.push((local_for_prop(&reads.tag, &p), col, presence));
        }
    }
    let Some(rw) = rw else {
        counted!("interp.subquery hop evaluated column-at-a-time");
        return Ok(Some(ids.len() as i64));
    };
    let mut cols: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (local, col, presence) in &columns {
        let v: Vec<Value> = ids
            .iter()
            .map(|id| match col.binary_search_by_key(id, |(i, _)| *i) {
                Ok(at) if !matches!(col[at].1, Value::Null) => {
                    if *presence {
                        Value::Bool(true)
                    } else {
                        col[at].1.clone()
                    }
                }
                _ => Value::Null,
            })
            .collect();
        cols.insert(local.clone(), v);
    }
    let empty_vars = VarMap::new();
    let scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    let n = ids.len();
    let mut count = 0i64;
    let mut lo = 0usize;
    while lo < n {
        let hi = n.min(lo + PRED_CHUNK);
        let chunk: crate::vectorized::ColView<'_> =
            cols.iter().map(|(k, v)| (k.clone(), &v[lo..hi])).collect();
        let Some(truth) = crate::vectorized::eval_column(&rw, "", hi - lo, &chunk, &scope) else {
            return Ok(None);
        };
        for v in truth.iter() {
            match v.truth() {
                Some(Truth::True) => {
                    count += 1;
                    if exists {
                        counted!("interp.subquery hop evaluated column-at-a-time");
                        return Ok(Some(1));
                    }
                }
                Some(_) => {}
                None => return Ok(None),
            }
        }
        lo = hi;
    }
    counted!("interp.subquery hop evaluated column-at-a-time");
    Ok(Some(count))
}

/// A `count(*)` over ONE label whose predicate reads only CACHED columns,
/// answered COLUMN-AT-A-TIME: the cached columns are aligned to the members
/// once, the predicate is evaluated over them as vectors (`eval_column`),
/// and the count is the number of TRUE positions — no scope bound and no
/// expression walked per member. `None` when a column is not cached (the
/// walk assembles and keeps it, and the next read comes here) or the
/// predicate is a form `eval_column` declines (the walk answers).
///
/// With the columns cached, `MATCH (n:Alder) WHERE n.nodeType =
/// 'email' AND n.classified = true RETURN count(n)` still bound a scope and
/// walked the predicate 38k times — 14 ms against Neo4j's 3.5 ms index
/// scan; the per-member `bind` + `eval_with` was the whole remaining gap on
/// every plain wide-label count. A non-boolean predicate value declines to
/// the walk, which raises the error the general path raises.
fn count_over_cached_columns(
    graph: &Graph,
    label: &str,
    plan: &Plan,
    scope: &Scope<'_>,
) -> Result<Option<usize>, RunError> {
    let Some((members, cols)) = label_over_cached_columns(graph, label, &plan.reads)? else {
        return Ok(None);
    };
    let n = members.len();
    let Some(pred) = &plan.pred else {
        return Ok(Some(n));
    };
    // Several conjuncts are judged a conjunct at a time, a chunk at once
    // (ledger L-2218): the count is of the rows every conjunct answers True
    // for. Nothing is held but one chunk's survivors.
    if graph.staged_conjuncts_enabled() {
        let stages = crate::vectorized::conjuncts_in_stages(pred);
        if crate::vectorized::raises_behind_a_false(pred, scope) {
            return Ok(None);
        }
        if stages.len() > 1 {
            let mut count = 0usize;
            let mut lo = 0usize;
            while lo < n {
                let hi = n.min(lo + PRED_CHUNK);
                let view = cols.view(lo, hi);
                let Some(hits) = crate::vectorized::chunk_hits(&stages, hi - lo, &view, scope) else {
                    return Ok(None);
                };
                count += hits.len();
                lo = hi;
            }
            return Ok(Some(count));
        }
    }
    let view = cols.view(0, n);
    let Some(truth) = crate::vectorized::eval_column(pred, "", n, &view, scope) else {
        return Ok(None);
    };
    let mut count = 0usize;
    for v in truth.iter() {
        match v.truth() {
            Some(Truth::True) => count += 1,
            Some(_) => {}
            None => return Ok(None), // a non-boolean: the walk raises it
        }
    }
    Ok(Some(count))
}

/// Fix 108: ANY aggregate over ONE label whose predicate, grouping keys and
/// aggregate arguments read only CACHED columns, folded COLUMN-AT-A-TIME:
/// the predicate over the aligned columns as vectors, every key and
/// argument evaluated as a column too, and the survivors gathered per
/// position into the fold in member order — the walk's — so the groups'
/// first-seen order is the walk's and every value is the vectoriser's own
/// (which mirrors `eval_with` per element). The count-star form had this
/// (`count_over_cached_columns`); a grouped `count(a)` over the same cached
/// columns still bound a scope and walked its predicate and key per member:
/// the production Basin classification `MATCH (a:Basin) WHERE
/// a.chestnutSpan IS NOT NULL AND a.pubDate >= $c AND (a.cedarFrond IS
/// NULL OR …) AND a.contentType IS NOT NULL RETURN a.contentType AS key,
/// count(a)` evaluated 165k expressions over its 67k survivors — 111 ms on
/// the mirror where its count took 22. `Ok(false)` when a column is not
/// cached (the walk assembles and keeps it), a key or argument is a form
/// `eval_column` declines, or the predicate answers a non-boolean (the walk
/// raises it) — the walk answers, as before.
fn fold_over_cached_columns<'p>(
    graph: &Graph,
    label: &str,
    plan: &'p Plan,
    scope: &Scope<'_>,
    fold: &mut Fold<'p>,
) -> Result<bool, RunError> {
    let Some((members, cols)) = label_over_cached_columns(graph, label, &plan.reads)? else {
        return Ok(false);
    };
    let n = members.len();
    // `id(var)` (fix 46's local): the member's own id, never a record read.
    let id_col: Vec<Value> = if plan.reads.id_read {
        members.iter().map(|&id| Value::Int(id as i64)).collect()
    } else {
        Vec::new()
    };
    // A label wider than the aggregate's batch is folded in member BATCHES —
    // each batch's view, predicate, keys and arguments alone are held — as
    // the walk batches; the fold accumulates across them in member order.
    let batch = if graph.columnar_agg_batch_enabled() && n > graph.columnar_agg_batch_size() {
        graph.columnar_agg_batch_size().max(1)
    } else {
        n.max(1)
    };
    // The predicate's conjuncts in stages (ledger L-2218), or none with the
    // lever off: the predicate is then evaluated whole.
    let stages = match &plan.pred {
        Some(pred) if graph.staged_conjuncts_enabled() => {
            if crate::vectorized::raises_behind_a_false(pred, scope) {
                return Ok(false);
            }
            crate::vectorized::conjuncts_in_stages(pred)
        }
        _ => Vec::new(),
    };
    // Folded into a fresh fold and handed over whole: a decline in a later
    // batch (a non-boolean predicate value, a form the vectoriser refuses
    // on that batch's values) leaves the caller's fold untouched.
    let mut local = Fold::new(&plan.items);
    let mut lo = 0usize;
    while lo < n {
        let hi = (lo + batch).min(n);
        let len = hi - lo;
        let mut view = cols.view(lo, hi);
        if plan.reads.id_read {
            view.insert(local_for_id(&plan.reads.tag), &id_col[lo..hi]);
        }
        let survivors: Vec<usize> = match &plan.pred {
            None => (0..len).collect(),
            Some(pred) => {
                let Some(s) = crate::vectorized::true_rows(pred, &stages, len, &view, PRED_CHUNK, scope) else {
                    return Ok(false);
                };
                s
            }
        };
        if !survivors.is_empty() {
            let mut keys: Vec<crate::vectorized::Col<'_>> = Vec::new();
            let mut args: Vec<Option<crate::vectorized::Col<'_>>> = Vec::new();
            for it in &plan.items {
                match it {
                    Item::Key(e) => {
                        let Some(c) = crate::vectorized::eval_column(e, "", len, &view, scope)
                        else {
                            return Ok(false);
                        };
                        keys.push(c);
                    }
                    Item::Agg(_, None) => args.push(None),
                    Item::Agg(_, Some(a)) => {
                        let Some(c) = crate::vectorized::eval_column(a, "", len, &view, scope)
                        else {
                            return Ok(false);
                        };
                        args.push(Some(c));
                    }
                }
            }
            for &i in &survivors {
                let key: Vec<Value> = keys.iter().map(|k| k[i].clone()).collect();
                local.push_values(
                    graph,
                    key,
                    args.iter().map(|a| a.as_ref().map(|c| c[i].clone())),
                )?;
            }
        }
        lo = hi;
    }
    // The counters the walk reports for the same reads: each value column
    // served from the property-column cache, an id bound without a record.
    for _ in &cols.values {
        counted!("interp.columnar column read served from the property-column cache");
    }
    if plan.reads.id_read {
        counted!("interp.columnar id bound from the walk");
    }
    if batch < n {
        counted!("interp.columnar aggregate batched");
    }
    *fold = local;
    Ok(true)
}

/// The number of `label`'s members satisfying EVERY seek equality, from the
/// DECLARED scoped indexes alone — `None` unless every equality is on a key
/// with an index declared for this label, every value is a STRING (an
/// Int/Float probe unions the cross-type bucket and needs the verifier), and
/// no transaction write is pending (an index is committed state). The probes
/// are intersected with each other and with the label's membership snapshot,
/// so a node whose label was removed since the index was built is not
/// counted — the case `label_change_and_the_unscoped_index` pins.
///
/// This is what a composite index buys Neo4j: `MATCH (n:Alder
/// {nodeType: 'email', userId: $u}) RETURN count(n)` answered from index
/// entries in 4 ms, where the mirror read 18k records (1.2 s) because neither
/// key alone was selective enough to seek.
fn covered_count(
    graph: &Graph,
    label: &str,
    seeks: &[(String, crate::interp::SeekValues)],
    prefixes: &[(String, Expr)],
    ranges: &[(String, engram_cypher::BinOp, Expr)],
    scope: &Scope,
) -> Result<Option<u64>, RunError> {
    if (seeks.is_empty() && prefixes.is_empty() && ranges.is_empty())
        || !graph.property_seek_enabled()
        || graph.in_txn_with_writes()
    {
        return Ok(None);
    }
    // Fix 95: a label with no live node counts zero — no index built or
    // read for it (`MATCH (p:Fjord {orgId: $orgId}) RETURN count(p)` built
    // and queried the scoped index for a label that has never held a node).
    if graph.label_holds_no_node(label) {
        counted!("interp.seed answered empty from a label with no member");
        return Ok(Some(0));
    }
    let labels = [label.to_string()];
    let mut acc: Option<Vec<u64>> = None;
    // Fix 115: a DECLARED COMPOSITE whose keys are exactly the seeks (one
    // string each, nothing else to intersect) is ONE probe — the tuple's
    // exact range — where the per-key probes below extract each key's whole
    // match set to intersect them: `{userId: $u, nodeType: 'contact'}`
    // gathered the user's every node and every contact in the store to
    // answer 391 (0.6 ms in the engine against Neo4j's whole 0.7).
    if ranges.is_empty() && prefixes.is_empty() {
        if let Some((covered, ids, _)) = composite_seek(graph, &labels, seeks, None, scope, false, true)? {
            if covered.len() == seeks.len() {
                counted!("interp.columnar covered count sought a composite");
                let members = graph.members_all(&labels).map_err(RunError::Graph)?;
                let n = ids
                    .iter()
                    .filter(|id| graph.members_contains(&members, **id))
                    .count() as u64;
                counted!("interp.columnar covered count");
                return Ok(Some(n));
            }
        }
    }
    // A RANGE (`prop > x`, …) on a declared key is a range of the same index
    // (fix 47; ledger L-2501 for an integer or a float bound), exact within
    // the bound's class; any other bound, or a numeric one where the index
    // holds the other numeric class, declines (`index_probe_range_scoped`).
    // A KEY BOUNDED TWO OR MORE TIMES is counted from the one window its
    // bounds leave (ledger L-2504), one probe of the index where each bound
    // read its whole range to be intersected with the others'.
    let mut windowed = vec![false; ranges.len()];
    for (prop, at) in range_windows(ranges) {
        let Some(scoped) = graph
            .declared_scope_for(&labels, prop)
            .map_err(RunError::Graph)?
        else {
            return Ok(None);
        };
        let Some(bounds) = window_bounds(&at, ranges, scope)? else {
            continue;
        };
        // `None` with the lever off, among its other declines.
        let Some(ids) = graph
            .index_probe_window_scoped(prop, &bounds, None, Some(&scoped))
            .map_err(RunError::Graph)?
        else {
            continue;
        };
        counted!("interp.columnar covered count sought a window");
        for i in at {
            windowed[i] = true;
        }
        acc = Some(match acc {
            None => ids,
            Some(prev) => intersect_sorted(&prev, &ids),
        });
    }
    for (i, (prop, op, e)) in ranges.iter().enumerate() {
        if windowed[i] {
            continue;
        }
        let Some(scoped) = graph
            .declared_scope_for(&labels, prop)
            .map_err(RunError::Graph)?
        else {
            return Ok(None);
        };
        let Some(v) = sought_value(eval_with(e, scope, None))? else {
            return Ok(None);
        };
        let Some(ids) = graph
            .index_probe_range_scoped(prop, *op, &v, None, Some(&scoped))
            .map_err(RunError::Graph)?
        else {
            return Ok(None);
        };
        counted!("interp.columnar covered count sought a range");
        acc = Some(match acc {
            None => ids,
            Some(prev) => intersect_sorted(&prev, &ids),
        });
    }
    // A PREFIX (`prop STARTS WITH 'x'`) on a declared key is the range
    // `[x, next(x))` of the same index — exactly the members whose string
    // value starts with `x` (a non-string value is outside every string
    // range, as `STARTS WITH` answers null for it). `MATCH
    // (g:Crag) WHERE g.eventId STARTS WITH 'edgar-8k-' RETURN
    // count(g)` walked 3.9k sought ids re-reading the key it had just
    // sought (7 ms against Neo4j's 1.4); the range's size is the answer.
    for (prop, e) in prefixes {
        let Some(scoped) = graph
            .declared_scope_for(&labels, prop)
            .map_err(RunError::Graph)?
        else {
            return Ok(None);
        };
        let Some(Value::Str(prefix)) = sought_value(eval_with(e, scope, None))? else {
            // A non-string prefix answers null everywhere, and one that
            // raised is the WHERE's (ledger L-2289): the walk says so.
            return Ok(None);
        };
        let Some(ids) = graph
            .index_probe_prefix_scoped(prop, &prefix, None, Some(&scoped))
            .map_err(RunError::Graph)?
        else {
            return Ok(None); // an unbounded prefix (empty, or all 0xFF bytes)
        };
        counted!("interp.columnar covered count sought a prefix");
        acc = Some(match acc {
            None => ids,
            Some(prev) => intersect_sorted(&prev, &ids),
        });
    }
    for (prop, values) in seeks {
        let Some(scoped) = graph
            .declared_scope_for(&labels, prop)
            .map_err(RunError::Graph)?
        else {
            return Ok(None);
        };
        let mut ids: Vec<u64> = Vec::new();
        let Some(Some(vs)) = sought_values(values.evaluated(|e| eval_with(e, scope, None).map_err(RunError::Eval)))?
        else {
            return Ok(None);
        };
        for v in vs {
            if !matches!(v, Value::Str(_)) {
                return Ok(None);
            }
            match graph
                .index_probe_eq_scoped(prop, &v, None, Some(&scoped))
                .map_err(RunError::Graph)?
            {
                Some(found) => ids.extend(found),
                None => return Ok(None),
            }
        }
        ids.sort_unstable();
        ids.dedup();
        acc = Some(match acc {
            None => ids,
            Some(prev) => intersect_sorted(&prev, &ids),
        });
    }
    let Some(ids) = acc else {
        return Ok(None);
    };
    let members = graph.members_all(&labels).map_err(RunError::Graph)?;
    let n = ids
        .iter()
        .filter(|id| graph.members_contains(&members, **id))
        .count() as u64;
    counted!("interp.columnar covered count");
    Ok(Some(n))
}

/// A seek's sought value: `None` where computing it raised an error of
/// value (ledger L-2289). The candidate is then not sought, and the walk's
/// WHERE judges the rows: it raises the error where no conjunct is False,
/// and answers where one is, by the AND's rule (ledger L-2251). A seek is a
/// choice of road and never a new failure: raised here, `n.q = 'none' AND
/// n.p = 10 / $zero` was refused or answered by which key was declared and
/// which conjunct the statement wrote first. Any other error is the
/// statement's, and is raised.
fn sought_value(v: Result<Value, engram_cypher::EvalError>) -> Result<Option<Value>, RunError> {
    match v {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.is_of_a_value() => {
            counted!("interp.a sought value that raised was left to the WHERE");
            Ok(None)
        }
        Err(e) => Err(RunError::Eval(e)),
    }
}

/// [`sought_value`] for the values of an equality or an IN
/// (`SeekValues::evaluated`'s answer): `None` where one of them raised an
/// error of value; `Some(None)` where the IN's expression is null.
fn sought_values(vs: Result<Option<Vec<Value>>, RunError>) -> Result<Option<Option<Vec<Value>>>, RunError> {
    match vs {
        Ok(vs) => Ok(Some(vs)),
        Err(RunError::Eval(e)) if e.is_of_a_value() => {
            counted!("interp.a sought value that raised was left to the WHERE");
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The one value `seeks` gives `key`, to choose an index by: `None` where it gives
/// none or several, or computing it raises.
fn single_value(seeks: &[(String, crate::interp::SeekValues)], key: &str, scope: &Scope) -> Option<Value> {
    let one = seeks.iter().find_map(|(k, values)| values.single().filter(|_| k == key))?;
    eval_with(one, scope, None).ok()
}

/// What a composite probe answered: the seek positions the composite's keys
/// covered, the ids carrying that tuple, and which answered them (a
/// constraint's markers or a declared composite).
type CompositeHit = (Vec<usize>, Vec<u64>, crate::interp::SeedWon);

/// Fix 115: the seeks' single-valued keys probed as ONE tuple against the
/// declared composite index they cover, or cover the first keys of — `(the seek
/// positions the composite answered, ids)`, or `None` when no declared
/// composite fits them, it is not sought by one of the values, or the match set
/// is over `cap`. The ids are a candidate set: exact for the covered keys, but
/// for those found by a digest, which `exact` leaves out, and a superset for
/// the caller's whole predicate. `markers_only`: a uniqueness constraint's
/// markers are asked and no declared composite is probed (ledger L-2248).
fn composite_seek(
    graph: &Graph,
    labels: &[String],
    seeks: &[(String, crate::interp::SeekValues)],
    cap: Option<usize>,
    scope: &Scope,
    markers_only: bool,
    exact: bool,
) -> Result<Option<CompositeHit>, RunError> {
    let single: Vec<&str> = seeks
        .iter()
        .filter(|(_, values)| values.single().is_some())
        .map(|(k, _)| k.as_str())
        .collect();
    // A FULL-KEY EQUALITY ON A UNIQUENESS CONSTRAINT'S PROPERTIES first: its
    // markers answer it with one read, the owner held to the label and the
    // tuple, so the answer is exact for its keys (ledger L-2167). Only its
    // keys' values are evaluated, and only once a constraint covers them.
    if let Some(c) = graph.marker_constraint_for(labels, &single).map_err(RunError::Graph)? {
        let mut covered = Vec::with_capacity(c.props.len());
        let mut values = Vec::with_capacity(c.props.len());
        for p in &c.props {
            if let Some(i) = seeks.iter().position(|(k, values)| k == p && values.single().is_some()) {
                covered.push(i);
                let single = seeks[i].1.single().expect("a single value, found above");
                let Some(v) = sought_value(eval_with(single, scope, None))? else {
                    return Ok(None);
                };
                values.push(v);
            }
        }
        let refs: Vec<&Value> = values.iter().collect();
        if covered.len() == c.props.len() {
            if let Some(ids) = graph.marker_seek(&c, &refs).map_err(RunError::Graph)? {
                counted!("interp.columnar seek sought a uniqueness constraint's markers");
                return Ok(Some((covered, ids, crate::interp::SeedWon::Marker)));
            }
        }
    }
    if markers_only || seeks.len() < 2 {
        return Ok(None);
    }
    // The widest declared composite first, and a narrower one, on a prefix
    // of the keys, when it cannot be served (ledger L-2163).
    let value = |key: &str| single_value(seeks, key, scope);
    let composites = graph.composites_for_the_seek(labels, &single, &value)?;
    'composites: for (n, crate::CompositeFit { label, props, sought }) in composites.into_iter().enumerate() {
        let mut covered = Vec::with_capacity(sought);
        let mut values = Vec::with_capacity(sought);
        for p in &props[..sought] {
            let Some(i) = seeks
                .iter()
                .position(|(k, values)| k == p && values.single().is_some())
            else {
                continue 'composites;
            };
            let single = seeks[i].1.single().expect("a single value, found above");
            let Some(v) = sought_value(eval_with(single, scope, None))? else {
                continue 'composites;
            };
            // Two values may share a digest: it finds candidates and counts none.
            if exact && crate::unordered_key::has_no_order(&v) {
                continue 'composites;
            }
            covered.push(i);
            values.push(v);
        }
        if let Some(ids) = graph
            .index_probe_composite(&label, &props, &values, cap)
            .map_err(RunError::Graph)?
        {
            if n > 0 {
                crate::counters::SEEKS_SERVED_BY_A_NARROWER_COMPOSITE
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(Some((covered, ids, crate::interp::SeedWon::Declared)));
        }
    }
    Ok(None)
}

/// The intersection of two ASCENDING id vectors, ascending.
fn intersect_sorted(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

/// The ids a property-equality SEEK answers for a scan over `labels`, or
/// `None` when the label scan wins (or nothing can be sought).
///
/// Every equality conjunct is a candidate, and two things decide between
/// them. A candidate with a DECLARED index on a label this pattern requires is
/// probed against that index, SCOPED — only the label's members, the index the
/// operator declared for exactly this shape. The first conjunct is also probed
/// through the partition-wide index when nothing is declared for it, which is
/// the seek as it was (built on first use; the arity that path already pays).
/// The candidate answering the FEWEST ids wins, and only if it beats the scan
/// by `property_seek_wins`' margin.
///
/// Before this the FIRST conjunct was probed, unscoped, and that was the whole
/// decision: `MATCH (n:Alder {nodeType: 'email', userId: $u}) RETURN
/// count(n)` on the production mirror probed `nodeType` (18k of 38k ids, over
/// the cap), scanned the label, and never looked at the `userId` index the
/// catalogue had declared for it. Neo4j answered from its index in 4 ms.
/// How a seek's ids will be consumed — which decides how wide a seek is
/// still a win (`Graph::property_seek_wins_under`).
#[derive(Clone, Copy)]
enum SeekUse {
    /// One full node read per id: the default cap and selectivity.
    PerId,
    /// A WALK over the ids, its columns from the cache or one gather — about
    /// a column entry per id, so any real reduction of the label wins and a
    /// seek eight times wider is still taken.
    Walk,
}

/// The keys `ranges` bounds two or more times, each with the places of its
/// bounds, in the order the keys first appear: the windows a seek probes
/// (ledger L-2504). `ranges` holds only the conjuncts of one AND on one
/// variable (`crate::interp::prop_range_candidates`), so a member inside a
/// key's window is one every bound on it holds for: no bound under an OR, a
/// NOT, a CASE or a subquery's own WHERE is among them.
fn range_windows(ranges: &[(String, engram_cypher::BinOp, Expr)]) -> Vec<(&str, Vec<usize>)> {
    let mut out: Vec<(&str, Vec<usize>)> = Vec::new();
    for (i, (prop, _, _)) in ranges.iter().enumerate() {
        match out.iter_mut().find(|(p, _)| *p == prop.as_str()) {
            Some((_, at)) => at.push(i),
            None => out.push((prop.as_str(), vec![i])),
        }
    }
    out.retain(|(_, at)| at.len() >= 2);
    out
}

/// The bounds of a key's window ([`range_windows`]), each evaluated; `None`
/// where one raised an error of a value, which is the WHERE's to raise, so
/// its key's bounds are left to be probed one by one. A bound no range takes
/// (a null) is returned, for the window's probe to decline.
fn window_bounds(
    at: &[usize],
    ranges: &[(String, engram_cypher::BinOp, Expr)],
    scope: &Scope,
) -> Result<Option<Vec<(engram_cypher::BinOp, Value)>>, RunError> {
    let mut out = Vec::with_capacity(at.len());
    for &i in at {
        let (_, op, e) = &ranges[i];
        let Some(v) = sought_value(eval_with(e, scope, None))? else {
            return Ok(None);
        };
        out.push((*op, v));
    }
    Ok(Some(out))
}

/// The widest seek a walk over the sought ids takes.
const SEEK_WALK_CAP: usize = 8 * crate::PROPERTY_SEEK_MAX_PROBE;
/// A walk wins on halving the label.
const SEEK_WALK_SELECTIVITY: u64 = 2;

/// The four kinds of seekable conjunct a clause can offer, gathered.
///
/// One struct rather than four parameters because they always travel together
/// and are always derived from the same WHERE — and because a fifth kind would
/// otherwise mean touching every call site again, which is how the trigram
/// group arrived.
struct SeekCandidates<'a> {
    /// `prop = x` / `prop IN [...]`.
    seeks: &'a [(String, crate::interp::SeekValues)],
    /// `prop STARTS WITH x`.
    prefixes: &'a [(String, Expr)],
    /// `prop > x`, and the rest of the comparisons.
    ranges: &'a [(String, engram_cypher::BinOp, Expr)],
    /// `prop =~ / CONTAINS / STARTS WITH / ENDS WITH 'literal'` conjuncts,
    /// raw. The condition is derived in the loop, after the declared-index
    /// lookup, so an undeclared property costs no analysis at all.
    texts: &'a [(String, engram_cypher::BinOp, String)],
}

impl SeekCandidates<'_> {
    /// Nothing to seek on.
    fn is_empty(&self) -> bool {
        self.seeks.is_empty()
            && self.prefixes.is_empty()
            && self.ranges.is_empty()
            && self.texts.is_empty()
    }
}

fn columnar_seek_ids(
    graph: &Graph,
    labels: &[String],
    cands: &SeekCandidates<'_>,
    use_: SeekUse,
    scope: &Scope,
) -> Result<Option<(Vec<u64>, crate::interp::SeedWon)>, RunError> {
    use crate::interp::SeedWon;
    let SeekCandidates {
        seeks,
        prefixes,
        ranges,
        texts,
    } = *cands;
    if cands.is_empty() || labels.is_empty() || !graph.property_seek_enabled() {
        return Ok(None);
    }
    // Prefix and range candidates seek DECLARED keys only (an equality may
    // still probe an undeclared first conjunct). With no equality and no
    // declared key there is nothing to probe — and the label-size test
    // below would rebuild the stats on a cold store for nothing: a
    // whole-store pass charged to a two-node label's budgeted read
    // (`population_scan_interleaved_bare_on_a_paged_store_stops_fetching_at_the_budget`).
    if seeks.is_empty() {
        let mut declared = texts
            .iter()
            .any(|(p, _, _)| graph.declared_trigram_for(labels, p).is_some());
        for prop in prefixes
            .iter()
            .map(|(p, _)| p)
            .chain(ranges.iter().map(|(p, _, _)| p))
        {
            if declared {
                break;
            }
            if graph
                .declared_scope_for(labels, prop)
                .map_err(RunError::Graph)?
                .is_some()
            {
                declared = true;
                break;
            }
        }
        if !declared {
            return Ok(None);
        }
    }
    let floor_label = labels.first().map(|s| s.as_str());
    if !graph.property_seek_worth_probing(floor_label) {
        // A UNIQUENESS CONSTRAINT'S FULL KEY IS ANSWERED FROM ITS MARKERS
        // UNDER THE FLOOR TOO (ledger L-2248). The floor keeps a small label
        // from paying an index's probe, and the markers are no probe: one
        // point read names the node that holds the tuple, whatever the
        // label's size. Asked only past it, an application's repository lookup
        // (`MATCH (r:Cinder:Elm {repoId: $repoId}) WHERE .. r.orgId =
        // $viewerOrgId`, the keys of `(r.orgId, r.repoId) IS UNIQUE`) walked
        // A loaded server's 189 repositories from their columns. No index is probed
        // here: the markers or nothing.
        if let Some((_, ids, by)) = composite_seek(graph, labels, seeks, None, scope, true, false)? {
            counted!("interp.columnar seek took a constraint's markers under the seek's label floor");
            return Ok(Some((ids, by)));
        }
        return Ok(None);
    }
    // Fix 95: a label with no live node seeks nothing — see
    // `best_declared_seek`, the general path's rule. Behind the size test
    // above on purpose: the count is a maintained statistic the seek
    // consults anyway, never a cold-store rebuild for a two-node label.
    if labels.iter().any(|l| graph.label_holds_no_node(l)) {
        counted!("interp.seed answered empty from a label with no member");
        return Ok(Some((Vec::new(), SeedWon::NoMember)));
    }
    let (cap_n, selectivity) = match use_ {
        SeekUse::PerId => (
            crate::PROPERTY_SEEK_MAX_PROBE,
            crate::PROPERTY_SEEK_SELECTIVITY,
        ),
        SeekUse::Walk => (SEEK_WALK_CAP, SEEK_WALK_SELECTIVITY),
    };
    // A LIST ON A CONSTRAINT'S KEY, EACH VALUE FROM ITS MARKERS (ledger
    // L-2670), before any probe below, as the general path's seek asks them:
    // `k IN $ids AND s IN ['a', 'b']` probed the declared `s`, past its cap
    // or past the walk, and walked the label's columns, and a plain `k IN
    // $ids` built the undeclared index on `k`. Where this seek would read an
    // index on `k` that is held and serves with no build, the index stays.
    if let Some(ids) = list_markers_seek(graph, labels, cands, scope)? {
        if graph.property_seek_wins_under(floor_label, ids.len(), cap_n, selectivity) {
            counted!("interp.columnar seek sought a list on a constraint's key by its markers");
            return Ok(Some((ids, SeedWon::Marker)));
        }
    }
    let cap = Some(cap_n);
    let mut best: Option<(Vec<u64>, SeedWon)> = None; // (ids, the kind that answered them)
    // The declared single keys probed (a prefix, a range, an equality), and
    // whether `best` is one of them: the most selective of several (ledger
    // L-2195), as `best_declared_seek_kind` counts them.
    let mut declared_n = 0usize;
    let mut best_single_declared = false;
    // PREFIX candidates (`prop STARTS WITH 'x'`) on DECLARED keys only — a
    // prefix is a range over the index the operator declared; nothing is
    // built for an undeclared one.
    for (prop, e) in prefixes {
        let Some(l) = graph
            .declared_scope_for(labels, prop)
            .map_err(RunError::Graph)?
        else {
            continue;
        };
        declared_n += 1;
        let Some(Value::Str(prefix)) = sought_value(eval_with(e, scope, None))? else {
            // A non-string prefix: the predicate answers Null everywhere.
            // One that raised: the WHERE's (ledger L-2289).
            continue;
        };
        if let Some(ids) = graph
            .index_probe_prefix_scoped(prop, &prefix, cap, Some(&l))
            .map_err(RunError::Graph)?
        {
            counted!("interp.columnar seek probed a declared prefix");
            if best.as_ref().is_none_or(|(b, _)| ids.len() < b.len()) {
                best = Some((ids, SeedWon::Declared));
                best_single_declared = true;
            }
        }
    }
    // RANGE candidates (`prop > x`, …) on DECLARED keys — a trailing key of
    // a declared composite included (fix 47): the range of the scoped index,
    // exact within a string, integer or float bound's class (ledger L-2501;
    // `index_probe_range_scoped` says when a numeric bound declines).
    // `MATCH (s:Brook) WHERE … s.status <> 'stale'
    // AND s.acornHue > $cutoff … LIMIT 5` walked the whole label under
    // the mirror's `(status, acornHue)` index; Neo4j seeks the same
    // index in 2 ms.
    // A KEY BOUNDED TWO OR MORE TIMES (`a.k >= $lo AND a.k < $hi`) is probed
    // once, as the window its bounds leave, under the cap (ledger L-2504),
    // and competes as a range does: a narrow window between two wide bounds,
    // each past the cap alone, walked the label. A key whose window declines
    // has its bounds probed one by one below.
    let mut windowed = vec![false; ranges.len()];
    for (prop, at) in range_windows(ranges) {
        let Some(l) = graph
            .declared_scope_for(labels, prop)
            .map_err(RunError::Graph)?
        else {
            continue;
        };
        let Some(bounds) = window_bounds(&at, ranges, scope)? else {
            continue;
        };
        // `None` with the lever off, among its other declines.
        if let Some(ids) = graph
            .index_probe_window_scoped(prop, &bounds, cap, Some(&l))
            .map_err(RunError::Graph)?
        {
            counted!("interp.columnar seek probed a declared window");
            declared_n += 1;
            for i in at {
                windowed[i] = true;
            }
            if best.as_ref().is_none_or(|(b, _)| ids.len() < b.len()) {
                best = Some((ids, SeedWon::Declared));
                best_single_declared = true;
            }
        }
    }
    for (i, (prop, op, e)) in ranges.iter().enumerate() {
        if windowed[i] {
            continue;
        }
        let Some(l) = graph
            .declared_scope_for(labels, prop)
            .map_err(RunError::Graph)?
        else {
            continue;
        };
        declared_n += 1;
        let Some(v) = sought_value(eval_with(e, scope, None))? else {
            continue;
        };
        if let Some(ids) = graph
            .index_probe_range_scoped(prop, *op, &v, cap, Some(&l))
            .map_err(RunError::Graph)?
        {
            counted!("interp.columnar seek probed a declared range");
            if best.as_ref().is_none_or(|(b, _)| ids.len() < b.len()) {
                best = Some((ids, SeedWon::Declared));
                best_single_declared = true;
            }
        }
    }
    // TEXT candidates (`=~`, `CONTAINS`, `STARTS WITH`, `ENDS WITH`) on a
    // DECLARED trigram index. The answer is a CANDIDATE set that the walk's
    // own predicate re-checks, exactly as a prefix or range candidate is —
    // which is why this competes on `ids.len()` alongside them rather than
    // short-circuiting. A range index answers a prefix better than trigrams
    // do, and when one is declared it simply wins here on its merits.
    for (prop, op, text) in texts {
        let Some(l) = graph.declared_trigram_for(labels, prop) else {
            continue;
        };
        // Derived HERE, not in the recogniser: a pattern parse and a tree
        // analysis are wasted work on a property nobody indexed.
        let Some(q) = crate::interp::text_query_for(*op, text) else {
            continue;
        };
        // The cap here is the LABEL'S, not the caller's: see `text_seek_cap`.
        let text_cap =
            Some(cap.map_or(graph.text_seek_cap(&l), |c| c.min(graph.text_seek_cap(&l))));
        if let Some(ids) = graph.trigram_probe_scoped(prop, &q, text_cap, &l) {
            counted!("interp.columnar seek probed a declared trigram index");
            if best.as_ref().is_none_or(|(b, _)| ids.len() < b.len()) {
                best = Some((ids, SeedWon::Trigram));
                best_single_declared = false;
            }
        }
    }
    // Fix 115: the declared COMPOSITE the seeks cover, probed as one tuple —
    // the exact population of those keys, where a single key's index names
    // every node carrying that one value.
    if let Some((_, ids, by)) = composite_seek(graph, labels, seeks, cap, scope, false, false)? {
        counted!("interp.columnar seek probed a declared composite");
        // AT MOST ONE NODE, AND NO KEY'S OWN PROBE AFTER IT (ledger L-2167):
        // a uniqueness constraint's markers, or a composite, answered every
        // key it covers with one id or none, exact for those keys, so no
        // single key's probe can answer fewer that matter: every caller
        // re-verifies the candidates. Probed anyway, an undeclared first key
        // built a partition-wide index at the poller's first poll
        // that its markers had already answered.
        if ids.len() <= 1 {
            counted!("interp.columnar seek took a one-node answer and probed no key after it");
            let (ids, by) = match best {
                Some((b, k)) if b.len() < ids.len() => (b, k),
                _ => (ids, by),
            };
            if !graph.property_seek_wins_under(floor_label, ids.len(), cap_n, selectivity) {
                return Ok(None);
            }
            counted!("interp.columnar seek chose a declared scoped index");
            return Ok(Some((ids, by)));
        }
        if best.as_ref().is_none_or(|(b, _)| ids.len() < b.len()) {
            best = Some((ids, by));
            best_single_declared = false;
        }
    }
    // A DECLARED CANDIDATE OUTRANKS AN UNDECLARED ONE (ledger L-2206): the
    // first equality's undeclared index is probed only where nothing
    // declared is offered: no declared key among the equalities, and no
    // prefix, range, trigram or composite sought above.
    let mut declared_offered = best.is_some();
    for (prop, _) in seeks {
        if declared_offered {
            break;
        }
        declared_offered = graph.declared_scope_for(labels, prop).map_err(RunError::Graph)?.is_some();
    }
    // The equalities' values are evaluated here, in the order written, and
    // the keys probed after (ledger L-2300, below).
    let mut sought: Vec<(&String, Option<String>, Vec<Value>)> = Vec::new();
    for (i, (prop, values)) in seeks.iter().enumerate() {
        // The declared index on a label the pattern requires whose FIRST
        // property is this key — a composite is ordered by it, so an equality
        // on it is the prefix the index answers. One rule for every seek site:
        // `Graph::declared_scope_for`.
        let scoped_to = graph
            .declared_scope_for(labels, prop)
            .map_err(RunError::Graph)?;
        let scoped_to = scoped_to.as_deref();
        if scoped_to.is_none() && (i > 0 || declared_offered) {
            // Undeclared and not the first conjunct: probing it would build a
            // partition-wide index the operator never asked for. The first
            // conjunct keeps that behaviour because it always had it.
            continue;
        }
        if scoped_to.is_some() {
            declared_n += 1;
        }
        // An IN whose expression is null: no seek, the walk's WHERE answers
        // it. A value that raised an error of value likewise (ledger L-2289).
        let Some(Some(vs)) = sought_values(values.evaluated(|e| eval_with(e, scope, None).map_err(RunError::Eval)))?
        else {
            continue;
        };
        // An equality whose every value is null holds for no node, and it
        // is one of the conjuncts every candidate must pass: no candidate,
        // and no walk of the label to find none (a seek takes a number or a
        // string, so the null fell to the column scan).
        if !vs.is_empty() && vs.iter().all(|v| matches!(v, Value::Null)) {
            counted!("interp.columnar seek answered empty for an equality with null");
            return Ok(Some((Vec::new(), SeedWon::Empty)));
        }
        sought.push((prop, scoped_to.map(str::to_string), vs));
    }
    // A FIRST LOOK AT EVERY DECLARED KEY, THEN THE KEYS IN THEIR ORDER, EACH
    // BOUNDED BY THE BEST BEFORE IT (ledger L-2300), as the general path's
    // seek does (`best_declared_seek_kind`). Every key here was counted and
    // gathered up to the seek's cap, whatever a key before it had answered:
    // `MATCH (n:Alder {nodeId: $id, userId: $uid})` found its one
    // node by `nodeId` and then walked the 39,129 entries that owner holds,
    // 3.6 ms on a loaded server where `{nodeId: $id}` alone is 0.06 ms. A key
    // cannot be the best where it holds more than the best before it, so
    // it is asked for no more; and each declared key is first asked for no
    // more than `SEEK_FIRST_LOOK` ids, so a wide key written first is not
    // gathered ahead of the narrow one behind it.
    let mut first_look = true;
    let mut answered_its_first_look = false;
    loop {
        for (prop, scoped_to, vs) in &sought {
            if first_look && scoped_to.is_none() {
                continue;
            }
            let bound = best.as_ref().map_or(cap_n, |(b, _)| b.len().min(cap_n));
            let bound = Some(if first_look { bound.min(crate::interp::SEEK_FIRST_LOOK) } else { bound });
            let probed = match scoped_to.as_deref() {
                Some(l) => {
                    if first_look {
                        counted!("interp.columnar seek probed a declared scoped index");
                    }
                    graph.index_probe_in_scoped(prop, vs, bound, Some(l))
                }
                None => crate::interp::probe_in_undeclared(graph, prop, vs, bound, labels),
            }
            .map_err(RunError::Graph)?;
            let Some(ids) = probed else {
                continue; // over the bound or not index-servable
            };
            answered_its_first_look |= first_look;
            if best.as_ref().is_none_or(|(b, _)| ids.len() < b.len()) {
                let by = if scoped_to.is_some() { SeedWon::Declared } else { SeedWon::Undeclared };
                best = Some((ids, by));
                best_single_declared = scoped_to.is_some();
            }
        }
        if !first_look || answered_its_first_look {
            break;
        }
        first_look = false;
    }
    let Some((ids, won)) = best else {
        return Ok(None);
    };
    if !graph.property_seek_wins_under(floor_label, ids.len(), cap_n, selectivity) {
        return Ok(None);
    }
    if won != SeedWon::Undeclared {
        counted!("interp.columnar seek chose a declared scoped index");
    }
    let won = if best_single_declared && declared_n > 1 { SeedWon::MostSelective } else { won };
    Ok(Some((ids, won)))
}

/// A LIST ON A CONSTRAINT'S KEY among the seek's equalities, each value from
/// its markers (ledger L-2670), by the general path's rule
/// (`crate::interp::marker_seek_each`): the owners, ascending, or `None`
/// where no list is on a key a single-key constraint serves, or where the
/// index on the key is held, serves with no build and is the one this seek reads
/// today: a declared index on the key, or, where nothing declared is
/// offered beside it, the first equality's undeclared index
/// ([`columnar_seek_ids`]).
fn list_markers_seek(
    graph: &Graph,
    labels: &[String],
    cands: &SeekCandidates<'_>,
    scope: &Scope,
) -> Result<Option<Vec<u64>>, RunError> {
    let SeekCandidates { seeks, prefixes, ranges, texts } = *cands;
    if !seeks.iter().any(|(_, values)| values.single().is_none()) {
        return Ok(None);
    }
    let mut lists: Vec<(String, Vec<Value>)> = Vec::with_capacity(seeks.len());
    for (prop, values) in seeks {
        let Some(Some(vs)) = sought_values(values.evaluated(|e| eval_with(e, scope, None).map_err(RunError::from)))?
        else {
            continue;
        };
        if vs.iter().all(crate::seek_kinds::may_be_sought) {
            lists.push((prop.clone(), vs));
        }
    }
    // Whether this seek probes its first equality's undeclared index: only
    // where nothing declared is offered beside it.
    let mut declared_beside = texts.iter().any(|(p, _, _)| graph.declared_trigram_for(labels, p).is_some());
    for p in seeks.iter().map(|(p, _)| p).chain(prefixes.iter().map(|(p, _)| p)).chain(ranges.iter().map(|(p, _, _)| p)) {
        if declared_beside {
            break;
        }
        declared_beside = graph.declared_scope_for(labels, p).map_err(RunError::from)?.is_some();
    }
    let first_probed = !declared_beside && lists.first().map(|(k, _)| k) == seeks.first().map(|(k, _)| k);
    Ok(crate::interp::marker_seek_each(graph, labels, &lists, usize::MAX, first_probed)?.map(|(_, _, ids)| ids))
}

/// What a disjunction's seek found ([`columnar_disjunction_seek`]): the ids,
/// the kind that answered them, and the key and values its predicates are
/// registered by once the ids are taken.
type DisjunctionSeek = (Vec<u64>, crate::interp::SeedWon, String, Vec<Value>);

/// THE COLUMNAR PROJECTION'S SEEK OF A DISJUNCTION (ledger L-2379): the first
/// of `disjunctions` on a key declared for `labels`
/// (`crate::interp::declared_disjunction`), its union sought by
/// [`columnar_seek_ids`] exactly as an `IN` list of every arm's values is
/// (the same probe of the same declared index, `Graph::index_probe_in_scoped`,
/// at the statement's view of the graph, the same cap and the same test
/// against the label's walk). `None`, and the label's
/// columns are walked as they were, where no key is declared, an arm's list
/// is null, a value raised an error of value, the seek does not beat the
/// walk, or the union holds more values than the transaction may still
/// register as predicates: what the caller registers once it takes the ids
/// is one predicate a value (`crate::interp::disjunction_seek_taken`), all of
/// them or no seek, as the general path's seed asks.
///
/// A SUPERSET, NEVER THE ANSWER: the caller runs the whole predicate over
/// each id, and this is never asked for a covered count.
fn columnar_disjunction_seek(
    graph: &Graph,
    labels: &[String],
    disjunctions: &[(String, crate::interp::SeekValues)],
    scope: &Scope,
) -> Result<Option<DisjunctionSeek>, RunError> {
    if labels.is_empty() || !graph.property_seek_enabled() {
        return Ok(None);
    }
    let Some((key, values)) = crate::interp::declared_disjunction(graph, labels, disjunctions) else {
        return Ok(None);
    };
    let Some(Some(vs)) = sought_values(values.evaluated(|e| eval_with(e, scope, None).map_err(RunError::Eval)))? else {
        return Ok(None);
    };
    // A null equals nothing: it is no predicate, and none is registered.
    let registers: Vec<Value> = vs.into_iter().filter(|v| !matches!(v, Value::Null)).collect();
    if registers.len() > graph.restrictions_left() {
        counted!(crate::interp::DISJUNCTION_UNREGISTERED);
        return Ok(None);
    }
    let one = [(key.clone(), values)];
    let cands = SeekCandidates {
        seeks: &one,
        prefixes: &[],
        ranges: &[],
        texts: &[],
    };
    Ok(columnar_seek_ids(graph, labels, &cands, SeekUse::PerId, scope)?.map(|(ids, won)| (ids, won, key, registers)))
}

/// The ids of a population of the labels its WHERE implies (ledger L-2216),
/// each label sought by [`columnar_seek_ids`] alone and the ids put together
/// (ledger L-2372), as the general path's `implied_label_ids` finds a start
/// with no label: a label that holds no node gives none, one under the floor
/// a label is sought at gives its members, any other its own seek. `None`,
/// and the labels' members are walked as they were, where the clause offers
/// no equality, a label past the floor has no seek, or the transaction may
/// register fewer predicates than the labels need (`any_label_predicates`:
/// one a label, so that a node another transaction makes match meanwhile
/// refuses this commit under precision locking). The per-id pass that takes
/// these still holds each node to one of the labels and to the WHERE, whose
/// rewrite carries the statement's scope.
fn columnar_any_label_seek(
    graph: &Graph,
    any_of: &[String],
    cands: &SeekCandidates<'_>,
    scope: &Scope,
) -> Result<Option<(Vec<u64>, crate::interp::SeedWon)>, RunError> {
    use crate::interp::SeedWon;
    if cands.seeks.is_empty() || !graph.property_seek_enabled() {
        return Ok(None);
    }
    let mut equalities: Vec<(String, Vec<Value>)> = Vec::with_capacity(cands.seeks.len());
    for (k, values) in cands.seeks {
        if let Some(Some(vs)) = sought_values(values.evaluated(|e| eval_with(e, scope, None).map_err(RunError::Eval)))? {
            equalities.push((k.clone(), vs));
        }
    }
    let predicates = crate::interp::any_label_predicates(any_of, &equalities);
    if predicates.is_empty() || predicates.len() > graph.restrictions_left() {
        return Ok(None);
    }
    let mut ids: Vec<u64> = Vec::new();
    let mut won: Option<SeedWon> = None;
    for label in any_of {
        if graph.label_holds_no_node(label) {
            continue;
        }
        if !graph.property_seek_worth_probing(Some(label)) {
            ids.extend(graph.members(Some(label)).map_err(RunError::Graph)?.iter());
            continue;
        }
        match columnar_seek_ids(graph, std::slice::from_ref(label), cands, SeekUse::PerId, scope)? {
            Some((found, w)) => {
                ids.extend(found);
                won.get_or_insert(w);
            }
            None => return Ok(None),
        }
    }
    for (label, pairs) in &predicates {
        graph.note_restriction_values(std::slice::from_ref(label), pairs);
    }
    ids.sort_unstable();
    ids.dedup();
    counted!("interp.columnar scan sought the labels its WHERE implies, a label at a time");
    Ok(Some((ids, won.unwrap_or(SeedWon::Label))))
}

/// What the column-filtered seed's seek ([`filter_ids`] over
/// [`columnar_seek_ids`]) probes for `pred` on `var` over `labels`, as
/// attempts, from metadata alone (ledger L-2195): `true` when one always
/// answers (a label with no member, an equality with null) and nothing after
/// it is tried. Nothing where the columnar lane is off or the filter would
/// decline.
pub(crate) fn column_filter_attempts(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    out: &mut Vec<crate::interp::Attempt>,
) -> Result<bool, RunError> {
    use crate::interp::{Attempt, DeclaredSeek};
    let at_start = out.len();
    if !graph.columnar_scans_enabled() || !reads_only(pred, std::slice::from_ref(&var.to_string())) {
        return Ok(false);
    }
    let mut reads = Reads::default();
    match rewrite(pred, var, Kind::Node, &mut reads) {
        Some(rw) if !contains_opaque(&rw) => {}
        _ => return Ok(false),
    }
    let seeks = crate::interp::prop_eq_candidates(Some(pred), var);
    let prefixes = crate::interp::prop_prefix_candidates(Some(pred), var);
    let ranges = crate::interp::prop_range_candidates(Some(pred), var);
    let texts = crate::interp::prop_text_candidates(Some(pred), var);
    if (seeks.is_empty() && prefixes.is_empty() && ranges.is_empty() && texts.is_empty())
        || labels.is_empty()
        || !graph.property_seek_enabled()
    {
        return Ok(false);
    }
    // As `columnar_seek_ids`: with no equality, a declared key or trigram
    // must be there to seek.
    if seeks.is_empty() {
        let mut declared = texts
            .iter()
            .any(|(p, _, _)| graph.declared_trigram_for(labels, p).is_some());
        for prop in prefixes.iter().map(|(p, _)| p).chain(ranges.iter().map(|(p, _, _)| p)) {
            declared = declared || graph.declared_scope_for(labels, prop).map_err(RunError::Graph)?.is_some();
        }
        if !declared {
            return Ok(false);
        }
    }
    // A constraint's markers, over the single equalities (`composite_seek`).
    let single: Vec<&str> = seeks
        .iter()
        .filter(|(_, values)| values.single().is_some())
        .map(|(k, _)| k.as_str())
        .collect();
    let marker = |out: &mut Vec<Attempt>| -> Result<(), RunError> {
        if let Some(c) = graph.marker_constraint_for(labels, &single).map_err(RunError::Graph)? {
            out.push(Attempt::Marker {
                constraint: c.name.clone(),
                label: c.label.clone(),
                keys: c.props.clone(),
            });
        }
        Ok(())
    };
    if !graph.property_seek_worth_probing(labels.first().map(String::as_str)) {
        // As `columnar_seek_ids`: under the floor a uniqueness constraint's
        // full key is still answered from its markers (ledger L-2248), and
        // nothing else is probed. Without this, EXPLAIN described a label
        // walk where the run took the markers (ledger L-2394).
        marker(out)?;
        return Ok(false);
    }
    if let Some(l) = labels.iter().find(|l| graph.label_holds_no_node(l)) {
        out.push(Attempt::NoMember { label: l.clone() });
        return Ok(true);
    }
    let declared_seek = |key: &str| -> Result<Option<DeclaredSeek>, RunError> {
        Ok(graph
            .declared_index_for(labels, key)
            .map_err(RunError::Graph)?
            .map(|(index, label)| DeclaredSeek {
                built: graph.range_index_held(key, Some(&label)),
                index,
                key: key.to_string(),
                label,
            }))
    };
    let mut singles: Vec<DeclaredSeek> = Vec::new();
    for (prop, _) in &prefixes {
        singles.extend(declared_seek(prop)?);
    }
    // As `columnar_seek_ids`: a key bounded two or more times is ONE seek of
    // its index, the window its bounds leave (ledger L-2504), listed once.
    // Its bounds are probed one by one only where the window declines at
    // execution (bounds of two classes, or a null), and then each bound is
    // still a seek of that one index.
    let windowed: Vec<&str> = if graph.range_bound_window_enabled() {
        range_windows(&ranges).into_iter().map(|(p, _)| p).collect()
    } else {
        Vec::new()
    };
    let mut listed: Vec<&str> = Vec::new();
    for (prop, _, _) in &ranges {
        if windowed.contains(&prop.as_str()) {
            if listed.contains(&prop.as_str()) {
                continue;
            }
            listed.push(prop.as_str());
        }
        singles.extend(declared_seek(prop)?);
    }
    let mut others: Vec<Attempt> = Vec::new();
    for (prop, op, text) in &texts {
        if let Some(label) = graph.declared_trigram_for(labels, prop) {
            if crate::interp::text_query_for(*op, text).is_some() {
                others.push(Attempt::Trigram {
                    index: graph.declared_trigram_name(&label, prop).unwrap_or_default(),
                    label,
                    key: prop.clone(),
                });
            }
        }
    }
    // A constraint's markers, then a declared composite, over the single
    // equalities (`composite_seek`).
    marker(out)?;
    let empty_vars = VarMap::new();
    let scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    if seeks.len() >= 2 {
        let value = |key: &str| single_value(&seeks, key, &scope);
        for crate::CompositeFit { label, props, sought } in
            graph.composites_for_the_seek(labels, &single, &value)?
        {
            out.push(Attempt::Declared(DeclaredSeek {
                index: graph.declared_index_named(&label, &props).map_err(RunError::Graph)?.unwrap_or_default(),
                key: props[..sought].join(", "),
                built: graph.composite_index_held(&label, &props),
                label,
            }));
        }
    }
    // As `columnar_seek_ids`: a declared candidate outranks an undeclared
    // one (ledger L-2206).
    let mut declared_offered = !singles.is_empty() || !others.is_empty() || out.len() > at_start;
    for (prop, _) in &seeks {
        if declared_offered {
            break;
        }
        declared_offered = declared_seek(prop)?.is_some();
    }
    for (i, (prop, values)) in seeks.iter().enumerate() {
        let declared = declared_seek(prop)?;
        if declared.is_none() && (i > 0 || declared_offered) {
            continue;
        }
        let Some(Some(vs)) = sought_values(values.evaluated(|e| eval_with(e, &scope, None).map_err(RunError::Eval)))?
        else {
            continue;
        };
        if !vs.is_empty() && vs.iter().all(|v| matches!(v, Value::Null)) {
            out.push(Attempt::Empty);
            return Ok(true);
        }
        match declared {
            Some(d) => singles.push(d),
            None => others.push(crate::interp::undeclared_attempt(graph, labels, prop)),
        }
    }
    match singles.len() {
        0 => {}
        1 => out.push(Attempt::Declared(singles.remove(0))),
        _ => out.push(Attempt::MostSelectiveOf(singles)),
    }
    out.extend(others);
    Ok(false)
}

fn local_for_prop(tag: &str, p: &str) -> String {
    format!("\u{0}__col_{tag}{p}")
}
/// The local `id(var)` rewrites to — under the `__col_` prefix so the
/// vectoriser looks it up as a column and declines when a path has not
/// bound it.
fn local_for_id(tag: &str) -> String {
    format!("\u{0}__col_{tag}__id")
}
fn local_for_label(tag: &str, l: &str) -> String {
    format!("\u{0}__lbl_{tag}{l}")
}

/// The single-hop existence shape the rewrite can lift: `(var)-[:T…]->(:L…)`
/// with a bare bound start, no rel variable/props/length, and an anonymous
/// far end that may carry labels — and, when it carries
/// labels, an inline property map whose values read no variable (literals
/// and parameters: `(:Country {iso3: $a})`), returned as the fourth element.
/// An unlabelled far end with a map is refused: the map would have to be
/// resolved over every node in the graph.
///
/// THE SAME SHAPE WRITTEN FROM ITS FAR END, `(:L…)-[:T…]->(var)` with an
/// anonymous start, is the same probe with its direction turned (ledger
/// L-2301): the hop is read backwards, the pattern's start taken for the
/// far end and its end for the bound one. Left as a shape the lanes did
/// not know, it sent the whole statement to the general path, which runs
/// the pattern as a subquery a member: an application's finding projector
/// picks its batch with `.. OR (:Linden)-[:SURVEYS]->(a)`.
fn probe_shape(path: &PathPattern, var: &str) -> Option<ProbeShape> {
    if path.shortest.is_some() || path.var.is_some() || path.hops.len() != 1 {
        return None;
    }
    let (rel, last) = &path.hops[0];
    let from_far_end = path.start.var.is_none() && last.var.as_deref() == Some(var);
    let (near, end) = if from_far_end { (last, &path.start) } else { (&path.start, last) };
    if near.var.as_deref() != Some(var) || !near.labels.is_empty() || near.props.is_some() {
        return None;
    }
    if rel.var.is_some() || rel.props.is_some() || rel.length.is_some() {
        return None;
    }
    // A FAR END WITH A NAME IS THE GENERAL PATH'S (ledger L-2435), a
    // self-loop's among them. The probe asks whether the node has ANY such
    // neighbour, and a name may be one the statement bound elsewhere, the
    // hop's other end or a node carried from an earlier clause, which the
    // pattern then joins on: `EXISTS { (a)-[:STAMPED]->(b) }` over a hop
    // from `a` to `b` was answered as whether `a` had a STAMPED edge to any
    // node, and `(c)-[:STOWED_IN]->(d)` with `d` carried as whether `c` was
    // stowed anywhere. A pattern predicate cannot introduce a name, so in one
    // a named far end is always such a join.
    if end.var.is_some() {
        return None;
    }
    let end_filter = match &end.props {
        None => None,
        Some(m @ Expr::Map(entries)) => {
            if end.labels.is_empty() || entries.is_empty() || crate::interp::contains_opaque(m) {
                return None;
            }
            let mut free = Vec::new();
            crate::interp::free_vars_of(m, &mut free);
            if !free.is_empty() {
                return None; // a value reading a variable is a per-row map: the general path's
            }
            Some(m.clone())
        }
        Some(_) => return None,
    };
    // The direction from the bound end: as written from it, turned where
    // the pattern is written from the far one.
    let dir = match (rel.dir, from_far_end) {
        (RelDir::Undirected, _) => Dir::Both,
        (RelDir::Out, false) | (RelDir::In, true) => Dir::Out,
        (RelDir::In, false) | (RelDir::Out, true) => Dir::In,
    };
    Some((dir, rel.types.clone(), end.labels.clone(), end_filter))
}

/// What [`probe_shape`] recognises: direction, relationship types, far-end
/// labels, and the far end's variable-free property map when it has one.
type ProbeShape = (Dir, Vec<String>, Vec<String>, Option<Expr>);

/// Rewrite an expression over `var` into one over locals, collecting what
/// it reads. `None` if it reads `var` any other way — those shapes keep the
/// general path.
fn rewrite(e: &Expr, var: &str, kind: Kind, reads: &mut Reads) -> Option<Expr> {
    // Never one that calls `rand()` or `randomUUID()` (ledger L-2760): a filter
    // that drew for a member would have the WHERE draw for it again.
    if e.draws() {
        return None;
    }
    rewrite_drawn(e, var, kind, reads)
}

/// [`rewrite`] for an expression evaluated once for each row given out, which
/// may draw: an item of a last RETURN or of a sorted WITH, without DISTINCT or
/// an aggregate, and a sort key.
fn rewrite_drawn(e: &Expr, var: &str, kind: Kind, reads: &mut Reads) -> Option<Expr> {
    let rw = |x: &Expr, reads: &mut Reads| rewrite_drawn(x, var, kind, reads).map(Box::new);
    Some(match e {
        Expr::Prop(base, key) => match base.as_ref() {
            Expr::Var(v) if v == var => {
                reads.note_prop(key);
                Expr::Var(local_for_prop(&reads.tag, key))
            }
            _ => Expr::Prop(rw(base, reads)?, key.clone()),
        },
        // Labels and pattern probes are node reads; a relationship declines.
        Expr::HasLabels { .. }
        | Expr::ExistsSub(_)
        | Expr::CountSub(_)
        | Expr::PatternPredicate(_)
            if kind == Kind::Rel =>
        {
            return None;
        }
        // `type(r)` binds from the relationship's type token.
        Expr::Call {
            name,
            distinct: false,
            args,
            star: false,
        } if kind == Kind::Rel
            && name == "type"
            && matches!(args.as_slice(), [Expr::Var(v)] if v == var) =>
        {
            reads.type_read = true;
            Expr::Var(LOCAL_TYPE.to_string())
        }
        // A label test, probe or degree over ANOTHER variable is left for
        // that variable's pass (the hop scan rewrites a, b and r in turn);
        // a single-variable scan never gets here with one, since its free
        // variables were checked first.
        Expr::HasLabels { of, .. } if matches!(of.as_ref(), Expr::Var(v) if v != var) => e.clone(),
        Expr::ExistsSub(body) | Expr::CountSub(body)
            if matches!(crate::interp::pattern_body(body), Some((pattern, _))
                if pattern.paths.len() == 1
                    && pattern.paths[0].start.var.as_deref().is_some_and(|v| v != var)) =>
        {
            e.clone()
        }
        Expr::PatternPredicate(path) if path.start.var.as_deref().is_some_and(|v| v != var) => {
            e.clone()
        }
        Expr::HasLabels { of, labels: ls } => match of.as_ref() {
            Expr::Var(v) if v == var => {
                // One test per label, and `n:A:B:…` names as many as the
                // statement wrote: joined shallow (`Expr::join`).
                let tests: Vec<Expr> = ls
                    .iter()
                    .map(|l| {
                        reads.note_label(l);
                        Expr::Var(local_for_label(&reads.tag, l))
                    })
                    .collect();
                Expr::join(tests, Expr::And).unwrap_or(Expr::Bool(true))
            }
            _ => return None,
        },
        // A pattern-shaped body — the bare pattern or a Query whose only
        // clause is a plain MATCH of it (`pattern_body`) — lifts to a probe
        // when it has no WHERE; the two spellings are one question.
        Expr::ExistsSub(body) => match crate::interp::pattern_body(body) {
            Some((pattern, None)) if pattern.paths.len() == 1 => {
                let (dir, types, labels, end_filter) = probe_shape(&pattern.paths[0], var)?;
                Expr::Var(reads.note_probe(dir, &types, &labels, end_filter.as_ref()))
            }
            _ => return None,
        },
        // `count{(n)-[:T…]-()}` with an anonymous, unlabelled, prop-free far
        // end is the node's degree — the adjacency table has it.
        Expr::CountSub(body) => match crate::interp::pattern_body(body) {
            Some((pattern, None)) if pattern.paths.len() == 1 => {
                let (dir, types, labels, end_filter) = probe_shape(&pattern.paths[0], var)?;
                if !labels.is_empty() || end_filter.is_some() {
                    return None;
                }
                Expr::Var(reads.note_degree(dir, &types))
            }
            _ => return None,
        },
        Expr::PatternPredicate(path) => {
            let (dir, types, labels, end_filter) = probe_shape(path, var)?;
            Expr::Var(reads.note_probe(dir, &types, &labels, end_filter.as_ref()))
        }
        // Fix 46: `id(var)` is the member's own id — a local the walk binds
        // from the id it is visiting, never a record read. `RETURN id(s)` /
        // `min(id(s))` over a label ran on the general path and decoded
        // every record in full (20k Brook records, 4.5 s on the mirror
        // for an id span).
        Expr::Call {
            name,
            distinct: false,
            args,
            star: false,
        } if name.eq_ignore_ascii_case("id")
            && matches!(args.as_slice(), [Expr::Var(v)] if v == var) =>
        {
            reads.id_read = true;
            Expr::Var(local_for_id(&reads.tag))
        }
        Expr::Var(v) if v == var => return None,
        Expr::Var(_)
        | Expr::Param(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::Bool(_)
        | Expr::Null => e.clone(),
        Expr::And(a, b) => Expr::And(rw(a, reads)?, rw(b, reads)?),
        Expr::Or(a, b) => Expr::Or(rw(a, reads)?, rw(b, reads)?),
        Expr::Xor(a, b) => Expr::Xor(rw(a, reads)?, rw(b, reads)?),
        Expr::Not(a) => Expr::Not(rw(a, reads)?),
        Expr::Neg(a) => Expr::Neg(rw(a, reads)?),
        Expr::Bin(op, a, b) => Expr::Bin(*op, rw(a, reads)?, rw(b, reads)?),
        Expr::In(a, b) => Expr::In(rw(a, reads)?, rw(b, reads)?),
        Expr::Index(a, b) => Expr::Index(rw(a, reads)?, rw(b, reads)?),
        // `n.p IS [NOT] NULL` reads presence, not a value: the local is
        // bound from a keys-only column scan unless a value read elsewhere
        // loads the column anyway.
        Expr::IsNull { of, negated } if matches!(of.as_ref(), Expr::Prop(base, _) if matches!(base.as_ref(), Expr::Var(v) if v == var)) =>
        {
            let Expr::Prop(_, key) = of.as_ref() else {
                unreachable!("matched above")
            };
            reads.note_presence(key);
            Expr::IsNull {
                of: Box::new(Expr::Var(local_for_prop(&reads.tag, key))),
                negated: *negated,
            }
        }
        Expr::IsNull { of, negated } => Expr::IsNull {
            of: rw(of, reads)?,
            negated: *negated,
        },
        Expr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(rewrite_drawn(it, var, kind, reads)?);
            }
            Expr::List(out)
        }
        Expr::Map(pairs) => {
            let mut out = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                out.push((k.clone(), rewrite_drawn(v, var, kind, reads)?));
            }
            Expr::Map(out)
        }
        Expr::Case {
            subject,
            arms,
            otherwise,
        } => Expr::Case {
            subject: match subject {
                Some(s) => Some(rw(s, reads)?),
                None => None,
            },
            arms: {
                let mut out = Vec::with_capacity(arms.len());
                for (w, t) in arms {
                    out.push((rewrite_drawn(w, var, kind, reads)?, rewrite_drawn(t, var, kind, reads)?));
                }
                out
            },
            otherwise: match otherwise {
                Some(o) => Some(rw(o, reads)?),
                None => None,
            },
        },
        Expr::Call {
            name,
            distinct,
            args,
            star,
        } => {
            if is_aggregate_fn(name) {
                return None; // aggregates are sites, never nested here
            }
            let mut out = Vec::with_capacity(args.len());
            for a in args {
                out.push(rewrite_drawn(a, var, kind, reads)?);
            }
            Expr::Call {
                name: name.clone(),
                distinct: *distinct,
                args: out,
                star: *star,
            }
        }
        _ => return None,
    })
}

/// Recognise an aggregating projection's items over `var`.
fn aggregating_items(
    proj: &Projection,
    var: &str,
    kind: Kind,
    reads: &mut Reads,
) -> Option<(Vec<Item>, Vec<String>)> {
    if proj.star || proj.distinct {
        return None;
    }
    let mut items = Vec::with_capacity(proj.items.len());
    let mut columns = Vec::with_capacity(proj.items.len());
    let mut any_agg = false;
    for (i, it) in proj.items.iter().enumerate() {
        columns.push(
            it.alias
                .clone()
                .or_else(|| it.text.clone())
                .unwrap_or_else(|| column_name(&it.expr, i)),
        );
        match &it.expr {
            Expr::Call {
                name,
                distinct,
                args,
                star,
            } if is_aggregate_fn(name) => {
                any_agg = true;
                let (arg, star) = if *star {
                    if !args.is_empty() {
                        return None;
                    }
                    (None, true)
                } else {
                    match args.as_slice() {
                        // count(n): n is never null in a match — a count(*).
                        [Expr::Var(v)] if *v == var && name == "count" && !*distinct => {
                            (None, true)
                        }
                        [a] => (Some(rewrite(a, var, kind, reads)?), false),
                        _ => return None,
                    }
                };
                items.push(Item::Agg(
                    AggSite {
                        name: name.clone(),
                        distinct: *distinct,
                        args: arg.iter().cloned().collect(),
                        star,
                    },
                    arg,
                ));
            }
            other => items.push(Item::Key(rewrite(other, var, kind, reads)?)),
        }
    }
    if !any_agg {
        return None; // a plain projection streams fine already
    }
    Some((items, columns))
}

fn order_over(proj: &Projection, columns: &[String]) -> Option<Vec<(usize, bool)>> {
    let mut order = Vec::with_capacity(proj.order.len());
    for o in &proj.order {
        let ix = match &o.expr {
            Expr::Var(v) => columns.iter().position(|c| c == v),
            e => proj.items.iter().position(|it| it.expr == *e),
        }?;
        order.push((ix, o.desc));
    }
    Some(order)
}

/// A RETURN over the aggregating WITH's aliases: every variable it reads
/// must be one of them (or one of its own output aliases, in ORDER BY).
fn final_over(proj: &Projection, aliases: &[String]) -> Option<Final> {
    if proj.star || proj.distinct {
        return None;
    }
    // A FINAL PROJECTION THAT AGGREGATES AGAIN IS A SECOND GROUPING, NOT A
    // PROJECTION OF THE FIRST (ledger L-2244). `MATCH (c:L) WITH c.k AS k,
    // count(*) AS n RETURN max(n)` reads only the WITH's columns, which is
    // all this asked, so the lane took it and then evaluated `max(n)` once a
    // group as a scalar: the statement was refused, "aggregate `max()` is
    // not valid in a scalar context". Declined, it is the general path's,
    // which groups twice.
    if proj.items.iter().any(|it| crate::interp::contains_aggregate(&it.expr))
        || proj.order.iter().any(|o| crate::interp::contains_aggregate(&o.expr))
    {
        return None;
    }
    // A SUBQUERY IN THE FINAL PROJECTION HAS NO HOOKS HERE (ledger L-2443).
    // The final runs over the groups' rows with no graph, as the stage's
    // breaker and `continuation_plan` do, and nothing rewrites it: `RETURN k,
    // COUNT { (c)-[:STOWED_IN]->() }` after an aggregating WITH, whose `c`
    // is a new variable there, and a COUNT over an alias alone were refused
    // with "COUNT {} requires a graph context". Declined, as those two
    // decline, it is the general path's.
    if proj.items.iter().any(|it| contains_opaque(&it.expr))
        || proj.order.iter().any(|o| contains_opaque(&o.expr))
    {
        return None;
    }
    let mut items = Vec::with_capacity(proj.items.len());
    let mut columns = Vec::with_capacity(proj.items.len());
    for (i, it) in proj.items.iter().enumerate() {
        if !reads_only(&it.expr, aliases) {
            return None;
        }
        items.push(it.expr.clone());
        columns.push(
            it.alias
                .clone()
                .or_else(|| it.text.clone())
                .unwrap_or_else(|| column_name(&it.expr, i)),
        );
    }
    let mut allowed: Vec<String> = aliases.to_vec();
    allowed.extend(columns.iter().cloned());
    for o in &proj.order {
        if !reads_only(&o.expr, &allowed) {
            return None;
        }
    }
    Some(Final {
        items,
        columns,
        order: proj.order.clone(),
        skip: proj.skip.clone(),
        limit: proj.limit.clone(),
    })
}

/// The scanned variable, its kind, its population and the full WHERE
/// (the clause's own plus the inline property maps as equalities) of one
/// MATCH — or `None` for any pattern outside the class.
fn recognise_source(match_clause: &Clause) -> Option<(String, Kind, Source, Option<Expr>)> {
    let Clause::Match {
        optional: false,
        pattern,
        where_,
    } = match_clause
    else {
        return None;
    };
    if pattern.paths.len() != 1 {
        return None;
    }
    let path = &pattern.paths[0];
    if path.var.is_some() || path.shortest.is_some() {
        return None;
    }
    let anon = |n: &NodePattern| n.var.is_none() && n.labels.is_empty() && n.props.is_none();
    let mut conjuncts: Vec<Expr> = Vec::new();
    let (var, kind, source) = match path.hops.as_slice() {
        [] => {
            let var = path.start.var.clone()?;
            match &path.start.props {
                None => {}
                Some(Expr::Map(pairs)) => {
                    sometimes!(
                        "interp.columnar scan took an inline node property map",
                        true
                    );
                    for (k, v) in pairs {
                        conjuncts.push(Expr::Bin(
                            BinOp::Eq,
                            Box::new(Expr::Prop(Box::new(Expr::Var(var.clone())), k.clone())),
                            Box::new(v.clone()),
                        ));
                    }
                }
                Some(_) => return None,
            }
            (
                var,
                Kind::Node,
                Source::Nodes {
                    labels: path.start.labels.clone(),
                    any_of: Vec::new(),
                },
            )
        }
        // `()-[r:T…]->()` / `()<-[r:T…]-()`: anonymous, unlabelled,
        // prop-free ends and a named single relationship. Undirected would
        // match each relationship twice — declined. An inline property map
        // is the equalities it abbreviates.
        [(rel, end)] => {
            if !anon(&path.start)
                || !anon(end)
                || rel.length.is_some()
                || matches!(rel.dir, RelDir::Undirected)
            {
                return None;
            }
            let var = rel.var.clone()?;
            match &rel.props {
                None => {}
                Some(Expr::Map(pairs)) => {
                    for (k, v) in pairs {
                        conjuncts.push(Expr::Bin(
                            BinOp::Eq,
                            Box::new(Expr::Prop(Box::new(Expr::Var(var.clone())), k.clone())),
                            Box::new(v.clone()),
                        ));
                    }
                }
                Some(_) => return None,
            }
            (
                var,
                Kind::Rel,
                Source::Rels {
                    types: rel.types.clone(),
                },
            )
        }
        _ => return None,
    };
    // The inline map's equalities — one per key, as many as the statement
    // wrote — ahead of the WHERE, in the order they always were (the last
    // key first), and joined shallow (`Expr::join`): prepended one at a time
    // they were a level of tree per key.
    let full_where: Option<Expr> = Expr::join(
        conjuncts.into_iter().rev().chain(where_.clone()),
        Expr::And,
    );
    // Only the scanned variable may be read: any other name is unbound
    // here, and the general path refuses it by name.
    if let Some(w) = &full_where {
        if !reads_only(w, std::slice::from_ref(&var)) {
            return None;
        }
    }
    // An unlabelled node match whose WHERE implies a label disjunction
    // walks that union, not every node.
    let source = match source {
        Source::Nodes { labels, any_of: _ } if labels.is_empty() => Source::Nodes {
            any_of: full_where
                .as_ref()
                .and_then(|w| implied_labels(w, &var))
                .unwrap_or_default(),
            labels,
        },
        other => other,
    };
    Some((var, kind, source, full_where))
}

/// Whether `e` reads no variable outside `allowed`. Its free variables only:
/// a subquery's names are not among them, so a caller declines a subquery
/// that survives the rewrite (`contains_opaque`), and one the rewrite would
/// lift from a variable out of scope (`subquery_names`).
fn reads_only(e: &Expr, allowed: &[String]) -> bool {
    let mut free = Vec::new();
    free_vars_of(e, &mut free);
    free.iter().all(|v| allowed.contains(v))
}

/// Whether a subquery, pattern predicate or pattern comprehension in `e`
/// names `var`, or one cannot be seen through. Where a `WITH` has dropped the
/// scanned variable such a name is a new variable of the subquery, and
/// `rewrite` would lift a pattern from it into a probe of the scanned node
/// (ledger L-2443).
fn subquery_names(e: &Expr, var: &str) -> bool {
    let mut inner = Vec::new();
    crate::interp::subquery_mentions(e, &mut inner).is_none() || inner.iter().any(|v| v == var)
}

/// Whether a fold's item holds a subquery the rewrite left in place, which
/// the fold, evaluating with no graph, cannot answer.
fn item_opaque(it: &Item) -> bool {
    match it {
        Item::Key(e) => contains_opaque(e),
        Item::Agg(_, arg) => arg.as_ref().is_some_and(contains_opaque),
    }
}

fn recognise(q: &SingleQuery) -> Option<Plan> {
    let (match_clause, agg_proj, final_proj) = match q.clauses.as_slice() {
        [m @ Clause::Match { .. }, Clause::Return { proj }] => (m, proj, None),
        [
            m @ Clause::Match { .. },
            Clause::With {
                proj: wp,
                where_: None,
            },
            Clause::Return { proj: rp },
        ] => (m, wp, Some(rp)),
        _ => return None,
    };
    let (var, kind, source, full_where) = recognise_source(match_clause)?;
    // See `recognise_projection`: an identity equality stays the general
    // path's one-get seek.
    if crate::interp::id_seek_expr(full_where.as_ref(), &var).is_some() {
        return None;
    }
    let seeks = prop_eq_candidates(full_where.as_ref(), &var);
    let prefixes = crate::interp::prop_prefix_candidates(full_where.as_ref(), &var);
    let texts = crate::interp::prop_text_candidates(full_where.as_ref(), &var);
    let ranges = crate::interp::prop_range_candidates(full_where.as_ref(), &var);
    // Covered: every conjunct is a seek equality, a prefix or a range — the
    // count is then the size of the probes' intersection (`covered_count`).
    let covered = (!seeks.is_empty() || !prefixes.is_empty() || !ranges.is_empty())
        && full_where.as_ref().map(conjunct_count).unwrap_or(0)
            == seeks.len() + prefixes.len() + ranges.len();
    let mut reads = Reads::default();
    let pred = match &full_where {
        None => None,
        Some(w) => Some(rewrite(w, &var, kind, &mut reads)?),
    };
    // A graph-dependent subquery the rewrite could not lift into a probe/local
    // would reach `eval_with(.., None)` — this columnar path has no hooks, so it
    // MUST decline (a correlated `exists {…}` / `count {…}` over a var this scan
    // does not bind). The interp fallback runs it WITH hooks, identically.
    if pred.as_ref().is_some_and(contains_opaque) {
        return None;
    }
    if agg_proj
        .items
        .iter()
        .any(|it| !reads_only(&it.expr, std::slice::from_ref(&var)))
    {
        return None;
    }
    // no chain here: a member is one row
    let agg_proj = &star_distinct_counts(agg_proj, &var, true);
    let (items, columns) = aggregating_items(agg_proj, &var, kind, &mut reads)?;
    // A subquery the rewrite could not lift has no hooks in the fold either
    // (ledger L-2443): a grouping key `COUNT { (d:Depot)<-[:STOWED_IN]-(c) }`,
    // whose pattern starts from a name of its own, was refused with "COUNT {}
    // requires a graph context".
    if items.iter().any(item_opaque) {
        return None;
    }
    let order = order_over(agg_proj, &columns)?;
    let final_ = match final_proj {
        None => None,
        Some(rp) => {
            // ORDER/SKIP/LIMIT on the WITH with a RETURN after it is a rarer
            // shape: decline rather than model two pagings.
            if !agg_proj.order.is_empty() || agg_proj.skip.is_some() || agg_proj.limit.is_some() {
                return None;
            }
            Some(final_over(rp, &columns)?)
        }
    };
    Some(Plan {
        source,
        pred,
        reads,
        items,
        columns,
        order,
        seeks,
        prefixes,
        texts,
        ranges,
        covered,
        skip: agg_proj.skip.clone(),
        limit: agg_proj.limit.clone(),
        final_,
    })
}

/// Order, then page, a row set.
fn order_and_page(
    graph: &Graph,
    params: &BTreeMap<String, Value>,
    mut rows: Vec<Vec<Value>>,
    order: &[OrderItem],
    keys: Vec<Vec<Value>>,
    skip: Option<&Expr>,
    limit: Option<&Expr>,
) -> Result<Vec<Vec<Value>>, RunError> {
    if !order.is_empty() {
        let idx = sorted_indices(order, &keys);
        rows = idx
            .into_iter()
            .map(|i| std::mem::take(&mut rows[i]))
            .collect();
    }
    let skip = eval_count(graph, skip, params, "SKIP")?.unwrap_or(0);
    if skip > 0 {
        rows.drain(..skip.min(rows.len()));
    }
    if let Some(limit) = eval_count(graph, limit, params, "LIMIT")? {
        rows.truncate(limit);
    }
    Ok(rows)
}

/// The row order for an ORDER BY: a single key that is Int in every row
/// (or Str in every row) sorts a `(key, arrival)` vector unstably —
/// arrival is the tiebreak, so the result is the stable sort's — instead
/// of a comparator over `Vec<Value>` per comparison. The 163k-row
/// projection sorted on a string and the 1.79M-degree histogram both spent
/// their sort in that comparator. Anything else takes the comparator.
/// `sorted_indices` over the rows themselves: the keys are columns of the
/// rows (`order` = (column, desc)), so no key vector is built or cloned.
/// A single Int or Str column takes the primitive path.
fn sorted_indices_by_column(order: &[(usize, bool)], rows: &[Vec<Value>]) -> Vec<usize> {
    if order.len() > 1 {
        let typed: Option<Vec<(TypedKeys<'_>, bool)>> = order
            .iter()
            .map(|&(ix, desc)| typed_keys(rows.iter().map(|r| r.get(ix))).map(|t| (t, desc)))
            .collect();
        if let Some(typed) = typed {
            return sorted_by_typed_keys(&typed, rows.len());
        }
    }
    if let [(ix, desc)] = order {
        let (ix, desc) = (*ix, *desc);
        if rows.iter().all(|r| matches!(r[ix], Value::Int(_))) {
            let mut v: Vec<(i64, usize)> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| match &r[ix] {
                    Value::Int(n) => (if desc { n.wrapping_neg() } else { *n }, i),
                    _ => unreachable!("checked"),
                })
                .collect();
            if !desc || v.iter().all(|(n, _)| *n != i64::MIN) {
                v.sort_unstable();
                sometimes!("interp.columnar order sorted a primitive key", true);
                return v.into_iter().map(|(_, i)| i).collect();
            }
        }
        if rows.iter().all(|r| matches!(r[ix], Value::Str(_))) {
            let mut v: Vec<(&str, usize)> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| match &r[ix] {
                    Value::Str(t) => (t.as_str(), i),
                    _ => unreachable!("checked"),
                })
                .collect();
            if desc {
                v.sort_unstable_by(|a, b| b.0.cmp(a.0).then(a.1.cmp(&b.1)));
            } else {
                v.sort_unstable();
            }
            sometimes!("interp.columnar order sorted a primitive key", true);
            return v.into_iter().map(|(_, i)| i).collect();
        }
    }
    let items: Vec<OrderItem> = order
        .iter()
        .map(|(ix, desc)| OrderItem {
            expr: Expr::Int(*ix as i64),
            desc: *desc,
        })
        .collect();
    let mut idx: Vec<usize> = (0..rows.len()).collect();
    idx.sort_by(|&a, &b| {
        for (o, (ix, _)) in items.iter().zip(order) {
            let ord = cmp_order_keys(
                std::slice::from_ref(o),
                std::slice::from_ref(&rows[a][*ix]),
                std::slice::from_ref(&rows[b][*ix]),
            );
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    });
    idx
}

/// Order by row columns, then page.
fn order_and_page_by_column(
    graph: &Graph,
    params: &BTreeMap<String, Value>,
    mut rows: Vec<Vec<Value>>,
    order: &[(usize, bool)],
    skip: Option<&Expr>,
    limit: Option<&Expr>,
) -> Result<Vec<Vec<Value>>, RunError> {
    if !order.is_empty() {
        let idx = sorted_indices_by_column(order, &rows);
        rows = idx
            .into_iter()
            .map(|i| std::mem::take(&mut rows[i]))
            .collect();
    }
    let skip = eval_count(graph, skip, params, "SKIP")?.unwrap_or(0);
    if skip > 0 {
        rows.drain(..skip.min(rows.len()));
    }
    if let Some(limit) = eval_count(graph, limit, params, "LIMIT")? {
        rows.truncate(limit);
    }
    Ok(rows)
}

/// One ORDER BY key over every row, where it is an integer in every row or
/// a string in every row (ledger L-2323).
enum TypedKeys<'a> {
    Int(Vec<i64>),
    Str(Vec<&'a str>),
}

/// `vals` as [`TypedKeys`], or `None` where any is missing or of another
/// kind (a null, a float, a mix of the two kinds).
fn typed_keys<'a>(vals: impl Iterator<Item = Option<&'a Value>>) -> Option<TypedKeys<'a>> {
    let mut ints: Vec<i64> = Vec::new();
    let mut strs: Vec<&'a str> = Vec::new();
    for v in vals {
        match v? {
            Value::Int(n) if strs.is_empty() => ints.push(*n),
            Value::Str(s) if ints.is_empty() => strs.push(s.as_str()),
            _ => return None,
        }
    }
    Some(if strs.is_empty() {
        TypedKeys::Int(ints)
    } else {
        TypedKeys::Str(strs)
    })
}

/// THE ORDER OF SEVERAL PRIMITIVE KEYS (ledger L-2323): the indices sorted
/// by each key in turn, in its direction, ties broken by arrival, so the
/// order is the stable sort's that `cmp_order_keys` gave. Two integers
/// compare as `number_order` compares them and two strings as `lt3` does.
fn sorted_by_typed_keys(keys: &[(TypedKeys<'_>, bool)], n: usize) -> Vec<usize> {
    counted!("interp.columnar order sorted several primitive keys");
    let mut idx: Vec<usize> = (0..n).collect();
    idx.sort_unstable_by(|&a, &b| {
        for (k, desc) in keys {
            let ord = match k {
                TypedKeys::Int(v) => v[a].cmp(&v[b]),
                TypedKeys::Str(v) => v[a].cmp(v[b]),
            };
            let ord = if *desc { ord.reverse() } else { ord };
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        a.cmp(&b)
    });
    idx
}

fn sorted_indices(order: &[OrderItem], keys: &[Vec<Value>]) -> Vec<usize> {
    if order.len() > 1 {
        let typed: Option<Vec<(TypedKeys<'_>, bool)>> = order
            .iter()
            .enumerate()
            .map(|(j, o)| typed_keys(keys.iter().map(|k| k.get(j))).map(|t| (t, o.desc)))
            .collect();
        if let Some(typed) = typed {
            return sorted_by_typed_keys(&typed, keys.len());
        }
    }
    if order.len() == 1 {
        let desc = order[0].desc;
        if keys.iter().all(|k| matches!(k.as_slice(), [Value::Int(_)])) {
            let mut v: Vec<(i64, usize)> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| match &k[0] {
                    Value::Int(n) => (if desc { n.wrapping_neg() } else { *n }, i),
                    _ => unreachable!("checked"),
                })
                .collect();
            // i64::MIN negates to itself: keep the comparator for that edge.
            if !desc || v.iter().all(|(n, _)| *n != i64::MIN) {
                v.sort_unstable();
                sometimes!("interp.columnar order sorted a primitive key", true);
                return v.into_iter().map(|(_, i)| i).collect();
            }
        }
        if keys.iter().all(|k| matches!(k.as_slice(), [Value::Str(_)])) {
            let mut v: Vec<(&str, usize)> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| match &k[0] {
                    Value::Str(t) => (t.as_str(), i),
                    _ => unreachable!("checked"),
                })
                .collect();
            if desc {
                v.sort_unstable_by(|a, b| b.0.cmp(a.0).then(a.1.cmp(&b.1)));
            } else {
                v.sort_unstable();
            }
            sometimes!("interp.columnar order sorted a primitive key", true);
            return v.into_iter().map(|(_, i)| i).collect();
        }
    }
    let mut idx: Vec<usize> = (0..keys.len()).collect();
    idx.sort_by(|&a, &b| cmp_order_keys(order, &keys[a], &keys[b]));
    idx
}

/// The loaded population and columns one scan walks, and the per-id
/// binding of its locals — shared by the aggregate and projection scans.
struct Walk {
    members: std::sync::Arc<Vec<u64>>,
    rel_types: std::sync::Arc<Vec<u32>>,
    type_names: BTreeMap<u32, Value>,
    /// Each a column the walk gathered and owns, or a view of the
    /// property-column cache's column ([`WalkColumn`], ledger L-2407): one
    /// label read whole through the cache, or a column this walk gathered
    /// and the cache kept, is read through the cache's own `Arc`, and its
    /// binds clone the values they bind; a column it owns has them moved out.
    columns: Vec<WalkColumn>,
    cursors: Vec<usize>,
    /// Presence-only columns: (property, ids carrying it, cursor).
    presence: Vec<(String, Vec<u64>, usize)>,
    /// Labels served from membership: (label, members, cursor) — every
    /// label test, since fix 44 (the label-set column walk is gone).
    label_members: Vec<(String, std::sync::Arc<Vec<u64>>, usize)>,
    /// Degree probes resolved to tokens: (local, dir, tokens, never-minted).
    degrees: Vec<(String, Dir, Option<Vec<u32>>, bool)>,
    /// Per probe (aligned with `reads.probes`): the sorted far-end ids its
    /// inline map admits, resolved once at load — `None` for a probe with
    /// no map, which tests the far end's labels alone.
    probe_ends: ProbeEnds,
    /// Per probe (aligned with `reads.probes`): its answer for EVERY member,
    /// computed in one pass over the type's adjacency table at load (fix
    /// 36c) — `None` for a probe that keeps the per-member walk.
    probe_hits: Vec<Option<Vec<bool>>>,
    /// What its columns hold, charged to the statement's meter for as long
    /// as the walk is held (ledger L-2056).
    _held: crate::stmt_memory::Charge,
    /// What its binds took out of the columns it owns, and gave back of the
    /// charge for them (ledger L-2647).
    taken: TakenBack,
    /// What each of its value columns held as it was gathered from the store
    /// over part of its one label, by the measure the walk charged it at
    /// ([`column_bytes`]), aligned with the reads' properties (ledger
    /// L-2636): what a walk in batches measures its label's columns by
    /// ([`note_columns_measured`]). `None` for a column the cache served,
    /// and for every column of a walk of a whole label or of several, or of
    /// a statement no meter counts.
    measured: ColumnsMeasured,
}

/// What a walk's binds took out of the columns it owns, on the heap, and
/// gave back of its charge for them (ledger L-2647):
/// [`Walk::give_back_taken`].
#[derive(Default)]
struct TakenBack {
    /// Whether its binds give back what they let go: set by the aggregate
    /// walk's fold, which keeps of a row only what its groups and its
    /// aggregates are charged for as they keep it.
    on: bool,
    /// What the last bind took: in the scope it was bound into until the
    /// next bind rebinds its locals.
    last: u64,
    /// What the binds before it took: let go.
    let_go: u64,
    /// Of what was let go, given back of the walk's charge.
    given: u64,
    /// What its owned columns held on the heap when it was made, by the
    /// measure they were charged at: the most its binds can take.
    #[cfg(debug_assertions)]
    heap: u64,
}

impl TakenBack {
    /// For a walk of `columns`, nothing taken.
    fn over(columns: &[WalkColumn]) -> TakenBack {
        #[cfg(not(debug_assertions))]
        let _ = columns;
        TakenBack {
            #[cfg(debug_assertions)]
            heap: columns
                .iter()
                .map(|c| match c {
                    WalkColumn::Owned(v) => {
                        v.iter().map(|(_, x)| crate::stmt_memory::owned_heap_bytes(x)).fold(0u64, u64::saturating_add)
                    }
                    WalkColumn::Shared { .. } => 0,
                })
                .fold(0u64, u64::saturating_add),
            ..TakenBack::default()
        }
    }
}

/// Whether a fold of `items` charges all it keeps of a row (ledger L-2647),
/// so that its walk may give back what its binds let go: no group key — its
/// serialized copy in the group index is charged by nothing — and every
/// aggregate one known to keep nothing of a value or to charge what it
/// keeps as it keeps it: `count`, `sum`, `avg` and `collect`, DISTINCT or
/// not, a DISTINCT's set charged by its keys' bytes. A `min` or a `max`
/// keeps a value a group uncharged, which the column's charge stood for; it,
/// and any aggregate not named, keeps the walk's charge whole, as when in
/// doubt.
fn fold_charges_what_it_keeps(items: &[Item]) -> bool {
    items.iter().all(|it| match it {
        Item::Key(_) => false,
        Item::Agg(site, _) => matches!(site.name.as_str(), "count" | "sum" | "avg" | "collect"),
    })
}

/// What a walk's charge holds back of what its binds let go (ledger
/// L-2647): a mebibyte, the most a kept charge leaves untold
/// ([`crate::stmt_memory::KeptCharge`]), so that a value's copy an aggregate
/// keeps stands charged before its original's charge is given back.
const TAKEN_HELD_BACK: u64 = crate::stmt_memory::CHARGE_STEP_BYTES;

/// What a walk gives back at a time of what its binds let go: a quarter of
/// a mebibyte, one move of its meter for every few values of a text column.
const TAKEN_GIVEN_EVERY: u64 = crate::stmt_memory::CHARGE_STEP_BYTES / 4;

/// What one of a walk's value columns holds: its entries at their layout,
/// and what each value holds on the heap, a value it shares — with the
/// property-column cache, say — at its share of its holders
/// ([`crate::stmt_memory::owned_heap_bytes`]). A walk's presence columns
/// hold 8 bytes an id beside them.
fn column_bytes(col: &[(u64, Value)]) -> u64 {
    let entry = std::mem::size_of::<(u64, Value)>() as u64;
    // Each entry at what it holds of its own (ledger L-2094). The mean of the
    // first 64 entries' heap times the column's length charged a column
    // whose first entry was one wide value — a summary of megabytes — at that
    // value over 64 for every entry: on a loaded server a statement that grew the
    // process by 278 MB was refused for holding 11,687 MB. The walk built
    // every entry it sizes here, and sizes each once, as it is pushed.
    let heap = col.iter().map(|(_, v)| crate::stmt_memory::owned_heap_bytes(v)).sum::<u64>();
    (col.len() as u64).saturating_mul(entry).saturating_add(heap)
}

/// One entry per probe of a walk's reads: the resolved far-end id set of
/// a probe carrying an inline map, `None` for one without.
type ProbeEnds = Vec<Option<std::sync::Arc<Vec<u64>>>>;

/// What a walk gathered from the store of each of its reads' value columns,
/// by the measure it charged them at ([`Walk::measured`], ledger L-2636).
type ColumnsMeasured = Vec<Option<u64>>;

/// The variable a probe's far-end map is filtered under (`(:Country {iso3:
/// $a})` becomes `__probe_end.iso3 = $a` over `:Country`). Internal: no
/// statement can name it.
const PROBE_END_VAR: &str = "\u{0}__probe_end";

/// One of a walk's value columns, its entries ascending by id (ledger
/// L-2407).
///
/// A walk read every column it took through the property-column cache as a
/// copy of the cache's (`col[start..end].to_vec()`), charged that copy to
/// its statement and judged it against the statement's share: memory the
/// cache already held, charged a second time. On a loaded server a statement that
/// reads a label of 1.23M members whole every minute held a copy of about
/// 1,350 MB by its meter, and was refused whenever its share was under that,
/// at boot and beside other statements. A column gathered from the store was
/// copied once more as it was
/// kept (fix 122), since a bind moved values out of the walk's column and
/// the cache could not share it.
///
/// Every reader matches entries by id (a cursor advanced while the entry's
/// id is below the member's, a binary search, a partition point), so a view
/// whose range holds non-members between the population's ids reads as a
/// column of the members alone would.
pub(crate) enum WalkColumn {
    /// Gathered by the walk, or copied for a population it was restricted
    /// to: a bind moves each value out, the cursor never visiting an entry
    /// twice. Charged to the statement.
    Owned(Vec<(u64, Value)>),
    /// The entries `lo..hi` of the cache's column, the very `Arc` the cache
    /// holds: a bind clones the value it binds, and nothing is charged for
    /// the entries, which the cache holds and the memory line counts.
    Shared {
        col: std::sync::Arc<Vec<(u64, Value)>>,
        lo: usize,
        hi: usize,
    },
}

impl WalkColumn {
    /// A view of the whole of `col`.
    fn view(col: std::sync::Arc<Vec<(u64, Value)>>) -> WalkColumn {
        let hi = col.len();
        WalkColumn::Shared { col, lo: 0, hi }
    }

    /// A view of `col`'s entries within `[lo, hi)` of ids: the population's
    /// id range. A population that is a SUBSET of the label gets the entries
    /// of the non-members between its ids too, exactly as a span scan would;
    /// the readers id-match and never consult them.
    fn within(col: std::sync::Arc<Vec<(u64, Value)>>, lo: u64, hi: Option<u64>) -> WalkColumn {
        let start = col.partition_point(|(id, _)| *id < lo);
        let end = match hi {
            Some(h) => col.partition_point(|(id, _)| *id < h),
            None => col.len(),
        };
        WalkColumn::Shared {
            col,
            lo: start,
            hi: end.max(start),
        }
    }

    /// Its entries, ascending by id.
    pub(crate) fn entries(&self) -> &[(u64, Value)] {
        match self {
            WalkColumn::Owned(v) => v,
            WalkColumn::Shared { col, lo, hi } => &col[*lo..*hi],
        }
    }

    /// The value of entry `at` of [`WalkColumn::entries`], for a bind: moved
    /// out of a column the walk owns, whose cursor never visits it again;
    /// cloned from a view, which the cache serves to every statement after.
    fn take_or_clone(&mut self, at: usize) -> Value {
        match self {
            WalkColumn::Owned(v) => std::mem::replace(&mut v[at].1, Value::Null),
            WalkColumn::Shared { col, lo, .. } => {
                let v = col[*lo + at].1.clone();
                #[cfg(test)]
                view_bound_for_test(col);
                v
            }
        }
    }

    /// What it holds that the walk charges its statement: a column it owns,
    /// as [`column_bytes`] sizes it; none for a view, whose entries the cache
    /// holds and charges to its own budget.
    fn held_bytes(&self) -> u64 {
        match self {
            WalkColumn::Owned(v) => column_bytes(v),
            WalkColumn::Shared { .. } => 0,
        }
    }

    /// Restricted to the population `ids` (ascending): a column the walk owns
    /// keeps its members' entries, moved ([`take_entries_to`]); a view narrows
    /// to the ids' range, copying nothing, where that range holds no more
    /// than [`WHOLE_LABEL_SHARE`] entries a member, and is otherwise copied to
    /// its members' entries ([`restrict_entries_to`]). Whether it now holds a
    /// copy its walk has not charged.
    fn restrict_to(&mut self, ids: &[u64]) -> bool {
        match self {
            WalkColumn::Owned(v) => {
                let kept = take_entries_to(v, ids);
                *v = kept;
                false
            }
            WalkColumn::Shared { col, lo, hi } => {
                let entries = &col[*lo..*hi];
                let (Some(&first), Some(&last)) = (ids.first(), ids.last()) else {
                    *hi = *lo;
                    return false;
                };
                let start = entries.partition_point(|(id, _)| *id < first);
                let end = entries.partition_point(|(id, _)| *id <= last).max(start);
                if end - start <= ids.len().saturating_mul(WHOLE_LABEL_SHARE as usize) {
                    *hi = *lo + end;
                    *lo += start;
                    return false;
                }
                let copied = restrict_entries_to(entries, ids);
                *self = WalkColumn::Owned(copied);
                true
            }
        }
    }

    /// The column as one `Arc` of its entries: a view of the whole of the
    /// cache's column is that column; anything else is put in one.
    fn into_arc(self) -> std::sync::Arc<Vec<(u64, Value)>> {
        match self {
            WalkColumn::Owned(v) => std::sync::Arc::new(v),
            WalkColumn::Shared { col, lo, hi } if lo == 0 && hi == col.len() => col,
            WalkColumn::Shared { col, lo, hi } => std::sync::Arc::new(col[lo..hi].to_vec()),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// A test's look at a walk binding from a view (ledger L-2407): run once,
    /// on the binding thread, just after the first value a walk binds from a
    /// view is cloned, and told the column the view is of. Taken as it runs.
    pub(crate) static VIEW_BIND_HOOK: std::cell::RefCell<Option<ViewBindHook>> =
        const { std::cell::RefCell::new(None) };
}

/// See [`VIEW_BIND_HOOK`].
#[cfg(test)]
pub(crate) type ViewBindHook = Box<dyn FnOnce(&std::sync::Arc<Vec<(u64, Value)>>)>;

/// Run [`VIEW_BIND_HOOK`], if one is set.
#[cfg(test)]
fn view_bound_for_test(col: &std::sync::Arc<Vec<(u64, Value)>>) {
    if let Some(hook) = VIEW_BIND_HOOK.with(|h| h.borrow_mut().take()) {
        hook(col);
    }
}

/// A cached presence column's ids within `[lo, hi)`, the population's id
/// range, copied: [`WalkColumn::within`]'s range for a presence column.
fn restrict_ids(ids: &[u64], lo: u64, hi: Option<u64>) -> Vec<u64> {
    let start = ids.partition_point(|id| *id < lo);
    let end = match hi {
        Some(h) => ids.partition_point(|id| *id < h),
        None => ids.len(),
    };
    ids[start..end].to_vec()
}

/// A cached column restricted to a POPULATION (`ids`, ascending): only the
/// population's entries are cloned, by one merge over the two sorted
/// sequences. A copy of the population's id RANGE, for a walk over a seek's
/// ids — a few thousand drawn from across a label's whole span — cloned the
/// entire column: `g.eventId STARTS WITH
/// 'edgar-8k-'` sought 3.9k of 44k events and then cloned 44k strings per
/// property to bind 3.9k (7 ms against Neo4j's 1.4 for the plain count).
/// The bind cursor id-matches, so a column holding only the members is
/// exactly what it reads.
fn restrict_entries_to(col: &[(u64, Value)], ids: &[u64]) -> Vec<(u64, Value)> {
    let mut out = Vec::with_capacity(ids.len());
    // from the first member's entry, not the column's start: a share cut from
    // the middle of a label (`parallel_stage_fold`) walked all before it
    let mut ci = ids.first().map_or(0, |&f| col.partition_point(|(id, _)| *id < f));
    for &id in ids {
        while ci < col.len() && col[ci].0 < id {
            ci += 1;
        }
        if ci < col.len() && col[ci].0 == id {
            out.push((id, col[ci].1.clone()));
        }
    }
    out
}

/// [`restrict_entries_to`] that TAKES the values out of an owned column
/// (the whole-label walk's own copy, which nothing else reads) instead of
/// cloning them — a 38k-entry column of list values restricted to 18k
/// members would otherwise clone every list.
fn take_entries_to(col: &mut [(u64, Value)], ids: &[u64]) -> Vec<(u64, Value)> {
    let mut out = Vec::with_capacity(ids.len());
    let mut ci = 0usize;
    for &id in ids {
        while ci < col.len() && col[ci].0 < id {
            ci += 1;
        }
        if ci < col.len() && col[ci].0 == id {
            out.push((id, std::mem::replace(&mut col[ci].1, Value::Null)));
        }
    }
    out
}

/// Fix 78: a population at least this share of its label (1/N) is read as
/// the whole label so the columns are kept.
pub(crate) const WHOLE_LABEL_SHARE: u64 = 8;
/// ...and only for a label up to this many members: reading a bigger label
/// whole for a fraction of it is a gamble the population read need not take.
pub(crate) const WHOLE_LABEL_READ_MAX: u64 = 262_144;

/// [`restrict_entries_to`] for a presence column (ids only).
fn restrict_ids_to(present: &[u64], ids: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(ids.len().min(present.len()));
    // from the first member's entry (see `restrict_entries_to`)
    let mut ci = ids.first().map_or(0, |&f| present.partition_point(|id| *id < f));
    for &id in ids {
        while ci < present.len() && present[ci] < id {
            ci += 1;
        }
        if ci < present.len() && present[ci] == id {
            out.push(id);
        }
    }
    out
}

/// Load the walk for a source and its reads, or decline (`None`): by the
/// relationship entry budget, or a column wider than the label. Nothing
/// is counted here — a declined scan must not count itself. `params`
/// resolve a probe's far-end map (`$a` in `(:Country {iso3: $a})`).
fn load_walk(
    graph: &Graph,
    source: &Source,
    reads: &Reads,
    params: &BTreeMap<String, Value>,
) -> Result<Option<Walk>, RunError> {
    load_walk_over(graph, source, reads, None, params)
}

/// `load_walk` with the population supplied (the distinct end ids of a
/// hop), instead of read from the source's labels.
fn load_walk_over(
    graph: &Graph,
    source: &Source,
    reads: &Reads,
    over: Option<std::sync::Arc<Vec<u64>>>,
    params: &BTreeMap<String, Value>,
) -> Result<Option<Walk>, RunError> {
    load_walk_budgeted(graph, source, reads, over, None, params)
}

/// The far-end id sets of the probes that carry an inline map, resolved
/// ONCE for the walk: each map becomes a conjunction of `__probe_end.k = v`
/// over the far end's labels and is answered by the column filter
/// (`filter_ids`), whose survivors are exactly the nodes the pattern's own
/// `node_satisfies` would accept. A filter that declines (the columnar
/// paths are off, a column budget) declines the whole walk — the general
/// path then judges the statement, byte-identically.
fn resolve_probe_ends(
    graph: &Graph,
    reads: &Reads,
    params: &BTreeMap<String, Value>,
) -> Result<Option<ProbeEnds>, RunError> {
    let mut out: ProbeEnds = Vec::with_capacity(reads.probes.len());
    for p in &reads.probes {
        let Some(Expr::Map(entries)) = &p.end_filter else {
            // Fix 36b: a LABELLED far end with no map — `NOT EXISTS {
            // (n)-[:GROWS_NEAR]->(:Cobble) }` — resolves its
            // label membership ONCE for the walk and probes it as a set;
            // `adjacency_probe_labeled` looked the membership snapshot up
            // per member (38k snapshot lookups for an 18k-row anti-join on
            // the mirror: 66–82 ms against Neo4j's 20). An unlabelled far
            // end stays the plain adjacency probe.
            if !p.labels.is_empty() {
                let members = graph.members_all(&p.labels).map_err(RunError::Graph)?;
                counted!("interp.columnar probe resolved its labelled far end once");
                out.push(Some(members.to_arc_vec()));
            } else {
                out.push(None);
            }
            continue;
        };
        let pred = entries
            .iter()
            .map(|(k, v)| {
                Expr::Bin(
                    engram_cypher::BinOp::Eq,
                    Box::new(Expr::Prop(
                        Box::new(Expr::Var(PROBE_END_VAR.to_string())),
                        k.clone(),
                    )),
                    Box::new(v.clone()),
                )
            })
            .collect::<Vec<_>>();
        // One equality per key of the far end's map, joined shallow.
        let pred = Expr::join(pred, Expr::And).expect("probe_shape refuses an empty map");
        // SEEK the far end first when one of the map's keys has a declared
        // index on its label (`columnar_seek_ids` — the one seek rule): the
        // filter then runs over the probe's candidates rather than the whole
        // far-end label. Without it a far end of 13k `:Saffron` was walked
        // for every statement that named one (15 ms for a 10-row count).
        // An unscoped probe's ids may carry the key under another label, so
        // they are kept to the label's members first; the filter re-checks
        // the whole map per candidate either way.
        let empty_vars = VarMap::new();
        let scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
        let seeks: Vec<(String, crate::interp::SeekValues)> = entries
            .iter()
            .map(|(k, v)| (k.clone(), crate::interp::SeekValues::Each(vec![v.clone()])))
            .collect();
        let cands = SeekCandidates {
            seeks: &seeks,
            prefixes: &[],
            ranges: &[],
            texts: &[],
        };
        let over = match columnar_seek_ids(graph, &p.labels, &cands, SeekUse::PerId, &scope)? {
            Some((ids, _)) => {
                let members = graph.members_all(&p.labels).map_err(RunError::Graph)?;
                counted!("interp.columnar probe sought its far end");
                Some(std::sync::Arc::new(
                    ids.into_iter()
                        .filter(|id| graph.members_contains(&members, *id))
                        .collect::<Vec<u64>>(),
                ))
            }
            None => None,
        };
        let Some(ids) = filter_ids_in(graph, &p.labels, PROBE_END_VAR, &pred, params, over)? else {
            return Ok(None);
        };
        out.push(Some(ids));
    }
    Ok(Some(out))
}

/// `load_walk_over` with the column budget sized from `budget_rows` rather
/// than the population: the ends of a hop are a few thousand ids drawn
/// from a label whose every row carries the property, so the right bound
/// is the END LABEL's rows, not the distinct ends. Measured on the
/// production port: the hop scan declined `(s:Company)-[r:GRAFTS_ONTO]->
/// (cus:Company) … s.chestnutSwell …` silently for exactly this reason,
/// and its target statement did not move.
fn load_walk_budgeted(
    graph: &Graph,
    source: &Source,
    reads: &Reads,
    over: Option<std::sync::Arc<Vec<u64>>>,
    budget_rows: Option<usize>,
    params: &BTreeMap<String, Value>,
) -> Result<Option<Walk>, RunError> {
    // The probes' far-end sets first: a map the column filter cannot serve
    // declines the walk before any column of the population is read.
    let Some(probe_ends) = resolve_probe_ends(graph, reads, params)? else {
        return Ok(None);
    };
    // Fix 78: a SUPPLIED population that is a large share of its one label
    // is read as the WHOLE label and restricted afterwards. A population
    // read is never kept (the cache holds whole-label columns only), so a
    // listing over most of a label re-read its columns on every statement:
    // the email classification listing projected eight properties over 18k
    // of the 38k Alder emails and gathered 18k records per run
    // (1,005 ms against Neo4j's 207), and the next run did it again. The
    // whole-label read costs what the population read costs — the same
    // span when the ids spread over the label, else a gather of the label
    // instead of most of it — and the columns it assembles are KEPT, so the
    // next statement over the label reads nothing. Taken only for a
    // one-label node source with no probe or degree (their per-member
    // answers are aligned to the population), when a demanded column is
    // not already cached, the population is at least an eighth of the
    // label, and the label is not so large that reading it whole is a
    // gamble; a declined whole-label walk falls back to the population read.
    if let (Some(over_ids), Source::Nodes { labels, any_of }) = (&over, source) {
        if labels.len() == 1
            && any_of.is_empty()
            && reads.probes.is_empty()
            && reads.degrees.is_empty()
            && !reads.type_read
        {
            let label = labels[0].as_str();
            let total = graph.count_label_nodes(label);
            // A column whose fold this part of the label declined is not read
            // whole either: it may not copy the column, and the population is
            // read as it was supplied (ledger L-2626).
            let mut declined = false;
            let mut uncached_one = |p: &String, presence: bool| {
                match graph.prop_column_served(label, p, presence, crate::ColumnReader::Part) {
                    Ok(PropColumn::Values(_)) => presence,
                    Ok(PropColumn::Presence(_)) => !presence,
                    Err(crate::NotServed::Declined) => {
                        declined = true;
                        true
                    }
                    Err(crate::NotServed::Walk | crate::NotServed::Publishing) => true,
                }
            };
            let uncached = reads.props.iter().any(|p| uncached_one(p, false))
                || reads.presence_only().iter().any(|p| uncached_one(p, true));
            // Not where the label's columns are past the statement's room by
            // their estimate, nor where a whole walk of the label gave up at
            // its share earlier in the statement (ledger L-2636): a walk in
            // batches tried it once a batch, each reading to the share for
            // nothing before it read its own members. The population read
            // it takes instead holds no more than the whole read would.
            if uncached
                && !declined
                && !crate::build_budget::reclaim_active()
                && total <= graph.whole_label_read_max()
                && (over_ids.len() as u64).saturating_mul(WHOLE_LABEL_SHARE) >= total
                && !crate::stmt_memory::walk_gave_up(labels)
                && walk_past_room(graph, source, reads, usize::try_from(total).unwrap_or(usize::MAX)).is_none()
            {
                // Read whole only to keep the columns: past its statement's
                // share it gives up there and the population is read as it
                // was supplied (ledger L-2404), as a column read past its
                // share declines to its per-member read. A seek that found an
                // eighth of a label of large texts read every text of the
                // label, and its statement was refused by its share.
                let (whole, given_up) = crate::stmt_memory::give_up_at_share(|| {
                    load_walk_budgeted(graph, source, reads, None, None, params)
                });
                let whole = match crate::stmt_memory::finished_or_gave_up(whole, given_up.is_some())? {
                    Some(whole) => whole,
                    None => {
                        counted!(
                            "interp.columnar whole-label read for a population gave up at its share: the population was read"
                        );
                        crate::stmt_memory::READS_GIVEN_UP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let over = Some(std::sync::Arc::clone(over_ids));
                        return load_walk_exact(graph, source, reads, over, budget_rows, probe_ends);
                    }
                };
                if let Some(mut walk) = whole {
                    counted!("interp.columnar population read its label whole to keep the columns");
                    let mut copied = false;
                    for col in walk.columns.iter_mut() {
                        copied |= col.restrict_to(over_ids);
                    }
                    walk.cursors = vec![0; walk.columns.len()];
                    for (_, ids, cur) in walk.presence.iter_mut() {
                        *ids = restrict_ids_to(ids, over_ids);
                        *cur = 0;
                    }
                    // A view copied to its members' entries is charged as a
                    // column the walk gathered is.
                    if copied && walk._held.counting() {
                        let bytes = walk_bytes(&walk);
                        walk._held.set(bytes)?;
                    }
                    walk.taken = TakenBack::over(&walk.columns);
                    for (_, _, cur) in walk.label_members.iter_mut() {
                        *cur = 0;
                    }
                    walk.members = std::sync::Arc::clone(over_ids);
                    return Ok(Some(walk));
                }
                counted!("interp.columnar whole-label read for a population declined");
            }
        }
    }
    load_walk_exact(graph, source, reads, over, budget_rows, probe_ends)
}

/// Who a walk reads its label's cached columns as (ledger L-2626): the
/// whole label, or part of it where it walks a population (`over`).
fn walk_reader(over: &Option<std::sync::Arc<Vec<u64>>>) -> crate::ColumnReader {
    if over.is_some() {
        crate::ColumnReader::Part
    } else {
        crate::ColumnReader::Whole
    }
}

/// [`load_walk_budgeted`] over exactly the population supplied: never
/// widened to its label whole (fix 78), so a window of a streamed filter
/// ([`stream_capped_filter`]) holds that window's columns and no more.
///
/// Where gathers take turns ([`Graph::set_gathers_in_turn`], off by default), a
/// walk of a whole label whose columns the cache holds nothing of gathers them
/// in its turn (ledger L-2708, `gather_gate`): one gather a column, and what
/// the gathers in flight hold together bounded. It asks before its first read, so
/// one that waited for another's gather reads the column that one kept.
///
/// A COLUMN HELD IS NOT ALWAYS SERVED: a commit publishes as it is asked for, or
/// has retired it. Where the cache holds every column, the walk reads from the
/// cache or not at all ([`HeldOnly`]); one not served is asked for in a turn as a
/// cold one is, and looked for in the cache once more in that turn. So a moment in
/// which nobody is served sends one walk to the label, and any after it are held
/// to the room the gathers in flight share.
fn load_walk_exact(
    graph: &Graph,
    source: &Source,
    reads: &Reads,
    over: Option<std::sync::Arc<Vec<u64>>>,
    budget_rows: Option<usize>,
    probe_ends: ProbeEnds,
) -> Result<Option<Walk>, RunError> {
    let label = match source {
        Source::Nodes { labels, any_of }
            if graph.gathers_in_turn()
                && over.is_none()
                && any_of.is_empty()
                && labels.len() == 1
                && !crate::gather_gate::holds()
                && !graph.in_txn_with_writes()
                && graph.count_label_nodes(&labels[0]) >= GATHERS_IN_TURN_FROM =>
        {
            labels[0].as_str()
        }
        _ => return load_walk_of_a_part(graph, source, reads, over, budget_rows, probe_ends),
    };
    let presence = reads.presence_only();
    // What it waits, for columns it holds, for commits that publish: known once one of
    // them is not served, by the columns, and no label is counted for it.
    let mut given: Option<crate::commit_ends::Patience> = None;
    let said = crate::commit_ends::Said::default();
    // Not in a transaction, whose snapshot would age as it waits: it gathers for
    // itself, within the bound.
    let mut wait = !graph.in_txn();
    let mut warm = crate::gather_gate::WarmWait::default();
    // How often more the walk leaves its wait to look at columns it holds.
    let mut looks = LOOKS_AT_COLUMNS_HELD;
    let (turn, gathered, peak) = loop {
        let (asked, mut keys) = graph.asked_and_cold_columns(label, &reads.props, &presence);
        let all_held = keys.is_empty();
        if all_held {
            let only = HeldOnly { columns: &asked, refused: std::cell::Cell::new(false), for_a_commit: None };
            let asks = Asks { said: &said, only: Some(&only) };
            let walked = load_walk_read(graph, source, reads, over.clone(), budget_rows, probe_ends.clone(), asks)?;
            if !only.refused.get() {
                return Ok(walked);
            }
            // For the commit first: a turn is had at once where nobody gathers, and
            // reads every record of the label for columns the cache holds.
            // Only where it was a commit's: another reason stands after a wait.
            let patience = given
                .get_or_insert_with(|| crate::commit_ends::Patience::of(graph, graph.nodes_of_columns_held(&asked)));
            if wait && patience.wait(graph, &said) {
                continue;
            }
            crate::cancel::check()?;
            counted!("interp.columnar walk asks for a turn: a column the cache holds was not served");
            keys = asked;
        }
        let peak = gather_peak(graph, source, reads, label);
        #[cfg(test)]
        crate::gather_gate::looked_for_test();
        // On a clock of its own: a statement waited half a minute for its turn, and
        // its slow line named nothing (ledger L-2710).
        let waited = crate::spent::spending(crate::SpentOn::GatherTurn);
        // One that waits for columns the cache holds waits no longer than until
        // they can be served.
        let served_now = || all_held && looks > 0 && keys.iter().all(|k| graph.holds_column_current(*k));
        let stops = || crate::cancel::cancel_requested() || served_now();
        let asked = graph.ask_to_gather(&keys, peak, wait, &mut warm, &stops);
        if matches!(asked, crate::gather_gate::Asked::Stopped) {
            waited.was(crate::SpentOn::GatherTurnNotHad);
        } else {
            drop(waited);
        }
        match asked {
            // The walk looks at the cache again in its turn, before it reads:
            // another's gather may have kept them since the look above, or the
            // commit that kept them from being served have ended.
            crate::gather_gate::Asked::Turn(turn) => break (turn, keys, peak),
            crate::gather_gate::Asked::Look { its } => {
                wait = !its;
            }
            crate::gather_gate::Asked::Stopped if crate::cancel::cancel_requested() => {
                return Err(RunError::Cancelled);
            }
            crate::gather_gate::Asked::Stopped => {
                looks = looks.saturating_sub(1);
            }
        }
    };
    let asks = Asks { said: &said, only: None };
    let walked = load_walk_read(graph, source, reads, over, budget_rows, probe_ends, asks);
    let mut held = turn.gathered();
    if let Ok(Some(walk)) = &walked {
        let (_, cold) = graph.asked_and_cold_columns(label, &reads.props, &presence);
        let unkept: Vec<crate::gather_gate::ColumnKey> =
            gathered.iter().filter(|k| cold.contains(k)).copied().collect();
        turn.ended_without(&unkept);
        // Kept, or the walk's own still: a column a scan read is in no run.
        let own = walk.columns.iter().fold(0u64, |a, c| a.saturating_add(c.held_bytes()));
        held = held.max(graph.cached_columns_bytes(&gathered).saturating_add(own));
    }
    let held = held.saturating_add(gather_joined(graph, reads, label));
    crate::gather_gate::note_held(label, held, peak, graph.wall_ms());
    walked
}

/// [`load_walk_exact`] of a walk that takes no turn: of a seek's nodes or another
/// part of a label, of several labels, or where gathers take none. Where the cache
/// holds every column it reads and serves one not, as a commit publishes, it waits
/// for the commit and asks again ([`crate::commit_ends`]) before it reads the
/// nodes' records. Not served for any other reason, it reads them at once, as one
/// that never waits does.
fn load_walk_of_a_part(
    graph: &Graph,
    source: &Source,
    reads: &Reads,
    over: Option<std::sync::Arc<Vec<u64>>>,
    budget_rows: Option<usize>,
    probe_ends: ProbeEnds,
) -> Result<Option<Walk>, RunError> {
    // NO LABEL IS COUNTED FOR IT. On a store just opened the first count reads every
    // membership and relationship of it, before a read that may need neither: one
    // label is itself, and how many nodes a whole one has its columns say, once they
    // are found held.
    let label = match source {
        Source::Nodes { labels, any_of } if any_of.is_empty() => match labels.as_slice() {
            [one] => Some(one),
            _ => cache_label_of(graph, labels),
        },
        _ => None,
    };
    let said = crate::commit_ends::Said::default();
    if let Some(label) = label {
        let mut given = over.as_ref().map(|o| crate::commit_ends::Patience::of(graph, o.len()));
        while given.as_ref().is_none_or(crate::commit_ends::Patience::is_left) {
            let (asked, cold) = graph.asked_and_cold_columns(label, &reads.props, &reads.presence_only());
            if asked.is_empty() || !cold.is_empty() {
                break;
            }
            let patience = given
                .get_or_insert_with(|| crate::commit_ends::Patience::of(graph, graph.nodes_of_columns_held(&asked)));
            if !patience.is_left() {
                break;
            }
            let only =
                HeldOnly { columns: &asked, refused: std::cell::Cell::new(false), for_a_commit: Some(&said) };
            let asks = Asks { said: &said, only: Some(&only) };
            let walked = load_walk_read(graph, source, reads, over.clone(), budget_rows, probe_ends.clone(), asks)?;
            if !only.refused.get() {
                return Ok(walked);
            }
            if !patience.wait(graph, &said) {
                crate::cancel::check()?;
                // The records for that column now: it isn't asked for once more.
                said.ask_no_more();
                break;
            }
        }
    }
    load_walk_read(graph, source, reads, over, budget_rows, probe_ends, Asks { said: &said, only: None })
}

/// How a walk asks the cache for its columns.
#[derive(Clone, Copy)]
struct Asks<'a> {
    /// What its serves said, and the copies they made.
    said: &'a crate::commit_ends::Said,
    /// The columns it may read from the cache alone.
    only: Option<&'a HeldOnly<'a>>,
}

/// How often a walk that waits for columns the cache holds leaves its wait as they
/// can be served: past that it waits as one whose columns are cold, so that writes
/// that never pause do not have it look for ever.
const LOOKS_AT_COLUMNS_HELD: u32 = 2;

/// A walk that reads these columns of its label from the cache or not at all: one
/// not served ends it with nothing read of the label for that column.
struct HeldOnly<'a> {
    columns: &'a [crate::gather_gate::ColumnKey],
    /// Whether one was not served.
    refused: std::cell::Cell<bool>,
    /// Ended only where a commit was the reason, by what the serve said: not
    /// served for another, the walk goes on and reads the records for it.
    for_a_commit: Option<&'a crate::commit_ends::Said>,
}

impl HeldOnly<'_> {
    /// Whether the walk ends here, the cache not having served `prop`.
    fn ends_at(&self, graph: &Graph, prop: &str, presence: bool) -> bool {
        if self.for_a_commit.is_some_and(|said| !said.a_commit_publishes()) {
            return false;
        }
        let named = graph
            .prop_token_peek(prop)
            .is_some_and(|pt| self.columns.iter().any(|(_, p, only_presence)| *p == pt && *only_presence == presence));
        if named {
            self.refused.set(true);
        }
        named
    }
}

/// The members from which a label's cold columns are gathered in turn: those a
/// gather splits across the executor.
const GATHERS_IN_TURN_FROM: u64 = 1_024;

/// What the gather of `reads`' columns over all of `label` holds at its peak, by
/// its estimate: each value once, and each entry twice, in its run's part and in
/// the column the parts are joined into.
fn gather_peak(graph: &Graph, source: &Source, reads: &Reads, label: &str) -> u64 {
    let members = graph.count_label_nodes(label);
    if crate::interp::MEMORY_MAX_MB.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        return 0; // nothing bounds it, and an estimate samples the label
    }
    gathering_estimate(graph, source, reads, usize::try_from(members).unwrap_or(usize::MAX))
        .unwrap_or(0)
        .saturating_add(gather_joined(graph, reads, label))
}

/// Of that, the entries of the columns the parts are joined into.
fn gather_joined(graph: &Graph, reads: &Reads, label: &str) -> u64 {
    let columns = (reads.props.len() + reads.presence_only().len()) as u64;
    let entry = std::mem::size_of::<(u64, Value)>() as u64;
    graph.count_label_nodes(label).saturating_mul(columns).saturating_mul(entry)
}

/// [`load_walk_exact`] once it may read; `asks`: how it asks for its columns.
fn load_walk_read(
    graph: &Graph,
    source: &Source,
    reads: &Reads,
    over: Option<std::sync::Arc<Vec<u64>>>,
    budget_rows: Option<usize>,
    probe_ends: ProbeEnds,
    asks: Asks<'_>,
) -> Result<Option<Walk>, RunError> {
    let only = asks.only;
    // Every column read is bounded to the label's id span and budgeted at
    // `factor × |members|` entries: a property the whole graph carries is
    // a 1.79M-entry column however small the label, and nine production
    // statements went from ~0 ms to 0.4–3.2 s reading it. Past the budget
    // the scan DECLINES and the general path's per-id projection answers.
    // A WHOLE-LABEL WALK NOTES THE COLUMNS IT IS ABOUT TO GATHER (ledger
    // L-2305), before its first read, the label's members among them: a
    // commit that lands while they are read then carries them past itself
    // as it carries a kept column, and they are kept in step with it. They
    // were kept a step behind it, and the next read walked the label again.
    let noting =
        matches!(source, Source::Nodes { labels, any_of } if over.is_none() && labels.len() == 1 && any_of.is_empty());
    let gather = match source {
        Source::Nodes { labels, .. } if noting => {
            graph.begin_column_gather(&labels[0], &reads.props, &reads.presence_only())
        }
        _ => None,
    };
    // THE STAMP BEFORE THE MEMBERS (ledger L-2354), where no note gives one:
    // the re-stamp or the fold off, or a population that is not one label
    // whole. Read after the members, a commit that landed between the two
    // was counted in the stamp and missing from the members: the column was
    // kept current at the stamp without that commit's node, and the
    // committer's very next statement, served from it, did not find the node
    // it had just written (precision_locking_churn's acked DELETE that
    // deleted nothing, about one run in a hundred). Read first, a commit
    // landing during the walk moves the vintage past the stamp, and the next
    // read retires the column.
    let unnoted = if gather.is_none() { graph.column_stamp() } else { None };
    let (members, rel_types, family): (std::sync::Arc<Vec<u64>>, std::sync::Arc<Vec<u32>>, ColumnFamily) =
        match source {
            Source::Nodes { .. } if over.is_some() => (
                over.clone().expect("checked"),
                std::sync::Arc::new(Vec::new()),
                ColumnFamily::Nodes,
            ),
            Source::Nodes { any_of, .. } if !any_of.is_empty() => (
                graph
                    .members_any(any_of)
                    .map_err(RunError::Graph)?
                    .to_arc_vec(),
                std::sync::Arc::new(Vec::new()),
                ColumnFamily::Nodes,
            ),
            Source::Nodes { labels, .. } => (
                graph
                    .members_all(labels)
                    .map_err(RunError::Graph)?
                    .to_arc_vec(),
                std::sync::Arc::new(Vec::new()),
                ColumnFamily::Nodes,
            ),
            Source::Rels { types } => match graph.rel_members(types).map_err(RunError::Graph)? {
                Some((ids, toks, _ends)) => (ids, toks, ColumnFamily::Rels),
                None => {
                    sometimes!(
                        "interp.columnar rel scan declined by the entry budget",
                        true
                    );
                    return Ok(None);
                }
            },
        };
    // A commit landing here, after the members were read and before the
    // first column read, is the window the stamp must cover (ledger L-2305,
    // L-2354): where a test lands one.
    if noting {
        graph.fire_column_gather_hook(false);
    }
    // From here the statement reads columns: what of its time that takes
    // (ledger L-2710).
    let _spent = crate::spent::spending(crate::SpentOn::Columns);
    let (lo, hi) = match (members.first(), members.last()) {
        (Some(&a), Some(&b)) => (a, Some(b.saturating_add(1))),
        _ => (0, Some(0)),
    };
    let budget =
        graph.columnar_column_budget(budget_rows.unwrap_or(members.len()).max(members.len()));
    // DECLINE BEFORE WALKING when the id span is far wider than the budget.
    // The walk visits every row in `[lo, hi)` and stops at the budget, so on
    // a store whose ids are dense (the paged production mirror — every label
    // interleaved over ~5M ids) a span of more than `budget` rows can only
    // decline, and it declined AFTER visiting `factor × |members|` rows per
    // column: the 143-member Elm list walked ~4.6k rows twice on
    // every call before gathering the 143 records it wanted, and that walk
    // was the whole 2.2-vs-1.1 ms gap against Neo4j. The span is known from
    // the member ids; when it is more than eight budgets wide the walk is
    // skipped and the gather answers directly. On a store with SPARSE ids a
    // walk that would have fit is skipped for a gather of |members| point
    // reads — the direction that costs a few microseconds, not a scan.
    let span = hi.unwrap_or(lo).saturating_sub(lo) as usize;
    // The PROPERTY-COLUMN CACHE (`Graph::prop_column`): a single-label node
    // population reads a column the last walk over that label assembled,
    // restricted to this population's id range, instead of assembling it
    // again by a point read per member; a walk over the WHOLE label keeps
    // what it assembled. The stamp is read before any read, the members' too,
    // so that a commit during the gather retires the column rather than
    // being missed.
    let stamp = match &gather {
        // Noted before the members were read: the notes' stamp is the
        // columns'.
        Some(g) => g.stamp(),
        None => unnoted,
    };
    // A MULTI-LABEL source (`(r:Cinder:Elm)`) reads through its
    // SMALLEST label's cache entry, restricted to the intersection: the
    // cache is keyed per label, and every member of the intersection is a
    // member of each of its labels, so the smallest label's whole column
    // covers it. The walk KEEPS what it gathered only when the intersection
    // IS that label whole (equal counts — the intersection is a subset, so
    // equal counts are equal sets); a strict subset is not a whole-label
    // column and is not filed as one. Before this the two-label population
    // consulted no cache and re-gathered its 143 records on every statement
    // (`store.gets` 143 per run, 1.8 ms against Neo4j's 1.7) while the
    // one-label spelling of the same list was served from the cache.
    let (cache_label, multi_label): (Option<&str>, bool) = match source {
        Source::Nodes { labels, any_of } if labels.len() == 1 && any_of.is_empty() => {
            (Some(labels[0].as_str()), false)
        }
        Source::Nodes { labels, any_of } if labels.len() > 1 && any_of.is_empty() => {
            let smallest = cache_label_of(graph, labels).map(String::as_str);
            if smallest.is_some() {
                counted!("interp.columnar multi-label column read through its smallest label");
            }
            (smallest, true)
        }
        _ => (None, false),
    };
    let whole_label = cache_label.is_some()
        && over.is_none()
        && (!multi_label
            || cache_label.is_some_and(|l| graph.count_label_nodes(l) == members.len() as u64));
    // A COLUMN THE WARM IS GATHERING NOW (ledger L-2657), for a walk that did
    // not wait for its turn (ledger L-2708): the walk declines, and its
    // statement reads the rows, not gathering the column a second time beside
    // the warm. Not one that waited for the warm long enough and has a turn of
    // its own: one statement gathers it then, and the others wait for that one.
    if whole_label
        && !crate::gather_gate::beside_the_warm()
        && cache_label.is_some_and(|l| graph.warm_is_gathering(l, &reads.props, &reads.presence))
    {
        counted!("interp.columnar walk declined: the warm is gathering its column");
        return Ok(None);
    }
    // Fix 106: a walk that is NOT kept — an unlabelled population, or a
    // labelled one read over a supplied subset — is skipped as soon as the
    // span is wider than the budget: the walk visits every row of the span
    // and declines past the budget, so on a dense store it can only
    // decline, after the visits, and the gather then runs anyway (the
    // seeded MENTIONS aggregate's unlabelled ends walked twice and gathered
    // once per property: 909 ms on the hop-listing bench against the
    // labelled spelling's 139). A whole-label walk keeps the eight-budget
    // rule: served, it is KEPT as the label's column for every later read.
    let sparse_label = span > budget.saturating_mul(if whole_label { 8 } else { 1 });
    // NOR IS A WALK BEGUN THAT WOULD READ MORE THAN IT MAY HOLD: it read that
    // much on one thread, for each property over again, was given up, and the
    // records were then read all the same. The files say how much lies in the
    // span; asked once, and only for a column the cache does not serve.
    let in_files = std::cell::OnceCell::new();
    let given_up = || *in_files.get_or_init(|| graph.a_walk_is_given_up(family, lo, hi));
    let mut columns: Vec<WalkColumn> = Vec::with_capacity(reads.props.len());
    let mut declined: Vec<usize> = Vec::new();
    let mut from_cache: Vec<bool> = vec![false; reads.props.len()];
    // WHAT THE COLUMNS READ SO FAR HOLD, on the statement's meter as each is
    // pushed (the post-RC 3o review): each column read charged only its own
    // column, and gave that back as it returned, so the next read's look saw a
    // meter holding none of the columns before it, and the walk held about as
    // many shares as it read columns before its one charge refused it: the
    // `Bramble` sweep's shape, two text columns each under its
    // share. Held from the first column, the next read declines to its
    // per-member gather once the columns before it and its own pass the
    // share, and the gather is refused past it.
    let mut held = crate::stmt_memory::Charge::new();
    let counting = held.counting();
    let mut col_bytes: Vec<u64> = Vec::with_capacity(reads.props.len());
    // A view of the cache's column charges nothing ([`WalkColumn::held_bytes`]).
    let charge_columns =
        |held: &mut crate::stmt_memory::Charge, col_bytes: &mut Vec<u64>, col: Option<&WalkColumn>| {
            if !counting {
                return Ok(());
            }
            col_bytes.push(col.map_or(0, WalkColumn::held_bytes));
            held.set(col_bytes.iter().fold(0u64, |a, b| a.saturating_add(*b)))
                .inspect_err(crate::stmt_memory::note_gather_refused)
        };
    for (j, p) in reads.props.iter().enumerate() {
        if let Some(label) = cache_label {
            if let Ok(PropColumn::Values(col)) = graph.prop_column_asked(label, p, false, walk_reader(&over), asks.said) {
                counted!("interp.columnar column read served from the property-column cache");
                // A supplied population (a seek's ids, a batch) takes ONLY
                // its members' entries; the whole label takes a view of the
                // column, copying none (ledger L-2407).
                columns.push(match &over {
                    Some(o) => {
                        counted!("interp.columnar cached column restricted to the population");
                        WalkColumn::Owned(restrict_entries_to(&col, o))
                    }
                    None if multi_label => WalkColumn::Owned(restrict_entries_to(&col, members.as_slice())),
                    None => {
                        counted!("graph.a walk bound a view of a cached column");
                        WalkColumn::within(col, lo, hi)
                    }
                });
                charge_columns(&mut held, &mut col_bytes, columns.last())?;
                from_cache[j] = true;
                continue;
            }
            if only.is_some_and(|only| only.ends_at(graph, p, false)) {
                return Ok(None);
            }
        }
        if sparse_label || given_up() {
            if !sparse_label {
                counted!("interp.columnar column read skipped a span walk past the bytes it may hold");
            } else if whole_label {
                counted!("interp.columnar column read skipped the span walk for a sparse label");
            } else {
                counted!(
                    "interp.columnar column read skipped the span walk for a sparse population"
                );
            }
            declined.push(j);
            columns.push(WalkColumn::Owned(Vec::new()));
            charge_columns(&mut held, &mut col_bytes, columns.last())?;
            continue;
        }
        // The range scan over `[lo, hi)` DECLINES (Ok(None)) when the population
        // is SPARSE in the id space — its span holds more rows than the budget
        // because other node/rel types interleave with it (a label of 10,723
        // forums scattered across 546k nodes; on the paged production mirror
        // EVERY label, since the loader wrote them in id order). Such columns
        // fall back to a GATHER of exactly `members`' values below — one
        // record read per member for ALL the declined columns together,
        // byte-identical per column to what the scan would have produced (same
        // token, same tagged bytes, same decode, same settle). The gather is a
        // SUBSET of the range result — it drops the interleaved non-member
        // entries the scan also returns — but both the sequential `bind`
        // cursor (`col[cur].0 < id` advance) and `bind_random`'s binary search
        // id-MATCH, so the missing non-members are never consulted and absent
        // members bind `Null` on both paths. Mirrors `load_family_columns`.
        // A read refused past its statement's share answers as that
        // refusal (`RunError::StatementMemory`), not as a graph error.
        match graph
            .column_entries_bounded_in(family, p, lo, hi, budget)
            .map_err(RunError::from)?
        {
            Some(c) => columns.push(WalkColumn::Owned(c)),
            None => {
                declined.push(j);
                columns.push(WalkColumn::Owned(Vec::new()));
            }
        }
        charge_columns(&mut held, &mut col_bytes, columns.last())?;
    }
    // The gather's own charge of its columns, until they are the walk's to
    // charge or the cache's.
    let mut gathering = None;
    if !declined.is_empty() {
        let names: Vec<String> = declined.iter().map(|&j| reads.props[j].clone()).collect();
        let (gathered, of_it) = graph
            .column_entries_gather_held(family, &names, members.as_slice())
            .map_err(RunError::from)?;
        gathering = Some(of_it);
        // One missing would stand here as a property nothing carries.
        let gathered = crate::one_column_each(gathered, names.len()).map_err(RunError::from)?;
        for (j, col) in declined.into_iter().zip(gathered) {
            columns[j] = WalkColumn::Owned(col);
            if counting {
                col_bytes[j] = columns[j].held_bytes();
            }
        }
    }
    let mut measured: ColumnsMeasured = vec![None; reads.props.len()];
    if whole_label {
        if let Some(label) = cache_label {
            if noting && from_cache.iter().any(|served| !served) {
                graph.fire_column_gather_hook(true);
            }
            for (j, p) in reads.props.iter().enumerate() {
                if from_cache[j] {
                    continue;
                }
                // KEPT AS ITS OWN `Arc`, AND READ THROUGH IT (ledger L-2407).
                // The column was copied as it was kept (fix 122), since a bind
                // moved values out of it: a second full copy of every column a
                // whole-label read gathered. It is put in an `Arc` once, the
                // cache files that `Arc`, and the walk binds from a view of it,
                // cloning what it binds; its charge for the column is given
                // back, the cache holding it now. A keep declined (a refused
                // view, over budget, a commit publishing) leaves it the walk's,
                // charged.
                let mut gathered = match &mut columns[j] {
                    WalkColumn::Owned(v) => std::mem::take(v),
                    WalkColumn::Shared { .. } => continue,
                };
                // Its room given before the cache shares it (ledger L-2626).
                crate::give_room(&mut gathered);
                let col = std::sync::Arc::new(gathered);
                let kept = graph.keep_prop_column_gathered(
                    label,
                    p,
                    stamp,
                    PropColumn::Values(std::sync::Arc::clone(&col)),
                    gather.as_ref(),
                );
                if kept {
                    counted!("graph.a walk bound a view of a cached column");
                    columns[j] = WalkColumn::view(col);
                    if counting {
                        col_bytes[j] = columns[j].held_bytes();
                    }
                } else {
                    // The keep dropped its handle: nothing is copied here.
                    columns[j] = WalkColumn::Owned(std::sync::Arc::unwrap_or_clone(col));
                }
            }
        }
    } else if cache_label.is_some() {
        // Gathered over a subset of the label, never offered to the cache:
        // the next statement reads them again (ledger L-2580). Its bytes are
        // the ones its charge summed above, not summed again: a statement
        // that is charged for nothing counts the column and no bytes.
        for (j, served) in from_cache.iter().enumerate() {
            if !served {
                let bytes = col_bytes.get(j).copied().unwrap_or(0);
                crate::counters::note_prop_column_not_kept(crate::counters::NOT_KEPT_SUBSET, bytes);
                // Gathered over part of one label: measured (ledger L-2636).
                if counting && over.is_some() && !multi_label {
                    measured[j] = Some(bytes);
                }
            }
        }
    }
    // Handed over: the columns kept are the cache's, the rest the walk's.
    if let Some(of_it) = gathering {
        drop(of_it);
        if counting {
            held.set(col_bytes.iter().fold(0u64, |a, b| a.saturating_add(*b)))
                .inspect_err(crate::stmt_memory::note_gather_refused)?;
        }
    }
    let mut presence: Vec<(String, Vec<u64>, usize)> = Vec::new();
    for p in reads.presence_only() {
        if let Some(label) = cache_label {
            if let Ok(PropColumn::Presence(ids)) = graph.prop_column_asked(label, &p, true, walk_reader(&over), asks.said) {
                counted!("interp.columnar column read served from the property-column cache");
                let kept = match &over {
                    Some(o) => {
                        counted!("interp.columnar cached column restricted to the population");
                        restrict_ids_to(&ids, o)
                    }
                    None if multi_label => restrict_ids_to(&ids, members.as_slice()),
                    None => restrict_ids(&ids, lo, hi),
                };
                presence.push((p, kept, 0));
                continue;
            }
            if only.is_some_and(|only| only.ends_at(graph, &p, true)) {
                return Ok(None);
            }
        }
        // A presence read (`IS [NOT] NULL`) reads only the column KEYS and
        // never decodes a value. Its gather is `column_presence_gather` — a
        // point read per member asking only whether the property is there —
        // which tolerates an undecodable value exactly as the scan does, so
        // the two are byte-identical in what they answer AND in what they
        // refuse. Before it existed a declined presence scan took the whole
        // stage to the general path, which materialised every member in
        // full: the production Basin enrichment count grew the
        // resident set by 6.75 GB per execution for a `count(a)`.
        let ids: Vec<u64> = if sparse_label || given_up() {
            if !sparse_label {
                counted!("interp.columnar column read skipped a span walk past the bytes it may hold");
            } else if whole_label {
                counted!("interp.columnar column read skipped the span walk for a sparse label");
            } else {
                counted!(
                    "interp.columnar column read skipped the span walk for a sparse population"
                );
            }
            graph
                .column_presence_gather(family, &p, members.as_slice())
                .map_err(RunError::Graph)?
        } else {
            match graph
                .column_presence_bounded_in(family, &p, lo, hi, budget)
                .map_err(RunError::Graph)?
            {
                Some(ids) => ids,
                None => {
                    sometimes!(
                        "interp.columnar scan declined a column wider than its label",
                        true
                    );
                    graph
                        .column_presence_gather(family, &p, members.as_slice())
                        .map_err(RunError::Graph)?
                }
            }
        };
        if whole_label {
            if let Some(label) = cache_label {
                if noting {
                    graph.fire_column_gather_hook(true);
                }
                graph.keep_prop_column_gathered(
                    label,
                    &p,
                    stamp,
                    PropColumn::Presence(std::sync::Arc::new(crate::with_room(&ids))),
                    gather.as_ref(),
                );
            }
        }
        presence.push((p, ids, 0));
    }
    // Fix 44: EVERY label test is answered from the label's MEMBERSHIP
    // snapshot — a cursor over its sorted ids beside the population — as
    // the population's own `any_of` labels always were. The rest used to
    // read the LABEL-SET column over the population's id span: the mirror's
    // ids interleave labels, so `(a:Damson OR a:EmailSource)` over 55
    // KnowledgeArticles walked millions of ids per statement and was
    // budget-bound (2.1–3.1 ms against Neo4j's 0.7 for the count).
    let mut label_members: Vec<(String, std::sync::Arc<Vec<u64>>, usize)> = Vec::new();
    for l in &reads.labels {
        label_members.push((
            l.clone(),
            graph
                .members(Some(l))
                .map_err(RunError::Graph)?
                .to_arc_vec(),
            0,
        ));
    }
    if !label_members.is_empty() {
        counted!("interp.columnar label test answered from membership");
    }
    // `type(r)` per relationship: token → name, resolved once per token.
    let mut type_names: BTreeMap<u32, Value> = BTreeMap::new();
    if reads.type_read {
        for t in rel_types.iter() {
            if !type_names.contains_key(t) {
                let name = graph.type_name(*t).map_err(RunError::Graph)?;
                type_names.insert(*t, Value::Str(name));
            }
        }
    }
    let mut degrees = Vec::with_capacity(reads.degrees.len());
    for d in &reads.degrees {
        // A read never mints: a named type never minted has no edges.
        let live: Vec<String> = d
            .types
            .iter()
            .filter(|t| graph.type_exists(t))
            .cloned()
            .collect();
        let dead = !d.types.is_empty() && live.is_empty();
        let tokens = if live.is_empty() {
            None
        } else {
            let mut v: Vec<u32> = live
                .iter()
                .filter_map(|t| graph.type_token_peek(t))
                .collect();
            v.sort_unstable();
            v.dedup(); // a type named twice is one type (ledger L-2290)
            Some(v)
        };
        degrees.push((d.local.clone(), d.dir, tokens, dead));
    }
    // Fix 36c: a DIRECTED probe is answered for the WHOLE population in one
    // pass over the (side, types) adjacency table — the table borrowed once
    // (`Graph::with_hop_table`), the far-end set or label memberships
    // resolved once, each member's row walked in place — instead of
    // `adjacency_probe_*` per member with its token lookup, membership
    // lookup, per-node Vec and per-visit bookkeeping (~0.9 µs a member: the
    // email revival backlog's `NOT EXISTS {(n)-[:GROWS_NEAR]->
    // (:Cobble)}` cost 16 ms over 18k emails on the mirror, the pick 93 ms
    // against Neo4j's 74). An undirected probe, an id past the table's
    // range, a writing transaction or an absent table keep the per-member
    // probe; a type never minted has no edges.
    let mut probe_hits: Vec<Option<Vec<bool>>> = Vec::with_capacity(reads.probes.len());
    let in_table_range = members
        .last()
        .is_none_or(|&m| m <= crate::DEGREE_TABLE_MAX_ID);
    for (pi, p) in reads.probes.iter().enumerate() {
        let tag = match p.dir {
            Dir::Out => b'O',
            Dir::In => b'I',
            Dir::Both => {
                probe_hits.push(None);
                continue;
            }
        };
        if !in_table_range {
            probe_hits.push(None);
            continue;
        }
        let tokens = graph.type_tokens_peek(&p.types);
        if matches!(&tokens, Some(t) if t.is_empty()) {
            probe_hits.push(Some(vec![false; members.len()]));
            continue;
        }
        let end_set: Option<&[u64]> = probe_ends
            .get(pi)
            .and_then(|s| s.as_deref())
            .map(|v| v.as_slice());
        let mut label_sets: Vec<crate::MembersView> = Vec::new();
        if end_set.is_none() {
            for l in &p.labels {
                label_sets.push(graph.members(Some(l)).map_err(RunError::Graph)?);
            }
        }
        let hits = graph.with_hop_table(tag, &tokens, members.len(), |tbl| {
            let t = tbl?;
            let mut out = Vec::with_capacity(members.len());
            for &id in members.iter() {
                let hit = t.slice(id).iter().any(|e| match end_set {
                    Some(set) => set.binary_search(&e.peer).is_ok(),
                    None => label_sets.iter().all(|m| graph.members_contains(m, e.peer)),
                });
                out.push(hit);
            }
            Some(out)
        });
        if hits.is_some() {
            counted!("interp.columnar probes answered over the population");
        }
        probe_hits.push(hits);
    }
    let cursors = vec![0usize; columns.len()];
    if counting {
        let presence_bytes = presence.iter().fold(0u64, |a, (_, ids, _)| a.saturating_add(ids.len() as u64 * 8));
        held.set(col_bytes.iter().fold(presence_bytes, |a, b| a.saturating_add(*b)))?;
    }
    let taken = TakenBack::over(&columns);
    Ok(Some(Walk {
        members,
        rel_types,
        type_names,
        columns,
        cursors,
        presence,
        label_members,
        degrees,
        probe_ends,
        probe_hits,
        _held: held,
        taken,
        measured,
    }))
}

/// The walk's own events, once the scan has committed to running.
fn note_walk_events(source: &Source, reads: &Reads, walk: &Walk) {
    if walk.probe_ends.iter().any(Option::is_some) {
        counted!("interp.columnar probe resolved its far-end map once");
    }
    if !walk.degrees.is_empty() {
        sometimes!(
            "interp.columnar scan bound a degree from the adjacency table",
            true
        );
    }
    if !walk.presence.is_empty() {
        sometimes!("interp.columnar scan read a column for presence only", true);
    }
    if matches!(source, Source::Nodes { any_of, .. } if !any_of.is_empty()) {
        sometimes!(
            "interp.columnar scan narrowed an unlabelled match to a label disjunction",
            true
        );
    }
    if !walk.label_members.is_empty() {
        sometimes!("interp.columnar scan bound a label from membership", true);
    }
    let _ = reads;
}

/// The locals one walk binds, named once for a stage's every row (ledger
/// L-2324) rather than formatted per row and per column.
struct WalkLocals {
    id: String,
    props: Vec<String>,
    presence: Vec<String>,
    labels: Vec<String>,
}

impl Walk {
    /// The names [`Walk::bind_named`] binds under `reads`: made once a walk,
    /// before its rows, by every loop that binds one (ledger L-2673). Counted,
    /// so that a loop naming them a row again is seen.
    fn locals_for(&self, reads: &Reads) -> WalkLocals {
        counted!("interp.columnar walk named its locals");
        WalkLocals {
            id: local_for_id(&reads.tag),
            props: reads.props.iter().map(|p| local_for_prop(&reads.tag, p)).collect(),
            presence: self.presence.iter().map(|(p, _, _)| local_for_prop(&reads.tag, p)).collect(),
            labels: self.label_members.iter().map(|(l, _, _)| local_for_label(&reads.tag, l)).collect(),
        }
    }

    /// The values the local `name` has at the members of `batch`, or at those of
    /// them at `rows` (ascending, from the batch's first), as
    /// [`Walk::bind_named`] binds them: copied, no cursor moved and nothing taken
    /// out of a column. `None` for a name that is no column's, and past
    /// [`BATCH_COPIES_AT_MOST`].
    fn lined_up(
        &self,
        names: &WalkLocals,
        name: &str,
        batch: std::ops::Range<usize>,
        rows: Option<&[usize]>,
    ) -> Option<Vec<Value>> {
        let of_batch = &self.members[batch];
        let some: Vec<u64>;
        let ids: &[u64] = match rows {
            None => of_batch,
            Some(rows) => {
                some = rows.iter().map(|&at| of_batch[at]).collect();
                &some
            }
        };
        let first = *ids.first()?;
        if let Some(ci) = names.props.iter().position(|n| n == name) {
            let entries = self.columns[ci].entries();
            let lo = entries.partition_point(|e| e.0 < first);
            let places = match rows {
                None => places_by_merge(entries, &|e: &(u64, Value)| e.0, ids, lo),
                Some(_) => places_by_search(entries, &|e: &(u64, Value)| e.0, ids, lo),
            };
            let mut copied = 0u64;
            let mut out = Vec::with_capacity(ids.len());
            for place in places {
                let value = place.map_or(&Value::Null, |at| &entries[at].1);
                copied = copied.saturating_add(crate::stmt_memory::owned_heap_bytes(value));
                if copied > BATCH_COPIES_AT_MOST {
                    return None;
                }
                out.push(value.clone());
            }
            return Some(out);
        }
        let pi = names.presence.iter().position(|n| n == name)?;
        let present = &self.presence[pi].1;
        let lo = present.partition_point(|id| *id < first);
        let places = places_by_search(present, &|id: &u64| *id, ids, lo);
        Some(places.into_iter().map(|at| at.map_or(Value::Null, |_| Value::Bool(true))).collect())
    }

    /// Bind an arbitrary `id` into `scope` by binary search — for the ends
    /// of a hop, whose ids arrive in relationship order, not id order.
    fn bind_random(
        &self,
        graph: &Graph,
        reads: &Reads,
        scope: &mut Scope<'_>,
        id: u64,
    ) -> Result<(), RunError> {
        if reads.id_read {
            scope.bind(&local_for_id(&reads.tag), Value::Int(id as i64));
        }
        for (ci, col) in self.columns.iter().enumerate() {
            let col = col.entries();
            let v = match col.binary_search_by_key(&id, |(i, _)| *i) {
                Ok(at) => col[at].1.clone(),
                Err(_) => Value::Null,
            };
            scope.bind(&local_for_prop(&reads.tag, &reads.props[ci]), v);
        }
        for (p, ids, _) in &self.presence {
            let present = ids.binary_search(&id).is_ok();
            scope.bind(
                &local_for_prop(&reads.tag, p),
                if present {
                    Value::Bool(true)
                } else {
                    Value::Null
                },
            );
        }
        for (l, members, _) in &self.label_members {
            scope.bind(
                &local_for_label(&reads.tag, l),
                Value::Bool(members.binary_search(&id).is_ok()),
            );
        }
        // A probe answered over the population is read at the id's member
        // position; an id outside the population (never, for a walk over
        // its own members) or a probe kept per member asks the adjacency.
        let member_pos = self.members.binary_search(&id).ok();
        for (pi, p) in reads.probes.iter().enumerate() {
            let hit = match (self.probe_hits.get(pi), member_pos, self.probe_ends.get(pi)) {
                (Some(Some(hits)), Some(pos), _) => hits[pos],
                (_, _, Some(Some(set))) => graph
                    .adjacency_probe_in_set(id, p.dir, &p.types, set)
                    .map_err(RunError::Graph)?,
                _ => graph
                    .adjacency_probe_labeled(id, p.dir, &p.types, &p.labels)
                    .map_err(RunError::Graph)?,
            };
            scope.bind(&p.local, Value::Bool(hit));
        }
        for (local, dir, tokens, dead) in &self.degrees {
            let n = if *dead {
                0
            } else {
                graph.count_adjacent_memo(id, *dir, tokens)
            };
            scope.bind(local, Value::Int(n as i64));
        }
        Ok(())
    }

    /// Every degree the walk reads is about to be asked of `nodes` of its
    /// members, whatever they turn out to be ([`Graph::degrees_asked_of`]).
    fn asks_the_degrees_of(&self, graph: &Graph, nodes: usize) {
        for (_, dir, tokens, dead) in &self.degrees {
            if !*dead {
                graph.degrees_asked_of(nodes, *dir, tokens);
            }
        }
    }

    /// Fix 109: place every sequential cursor at the first entry of id `id`
    /// or above — for a walk whose members are visited in CHUNKS out of id
    /// order (fix 82's both-ends order for a bare LIMIT). The bind's cursors
    /// only advance, so a later chunk of LOWER ids found them already past
    /// its entries and bound Null: the production `MATCH (a:Basin)
    /// RETURN a.cedarWhorl AS id LIMIT 5000` — two chunks, the last visited
    /// first — answered 4,096 rows of `id: null`. Within a chunk the ids
    /// ascend and chunks never overlap, so a value is still taken once.
    fn seek_cursors(&mut self, id: u64) {
        for (ci, col) in self.columns.iter().enumerate() {
            self.cursors[ci] = col.entries().partition_point(|(cid, _)| *cid < id);
        }
        for (_, ids, cur) in self.presence.iter_mut() {
            *cur = ids.partition_point(|&cid| cid < id);
        }
        for (_, members, cur) in self.label_members.iter_mut() {
            *cur = members.partition_point(|&cid| cid < id);
        }
    }

    /// Bind member `mi` (id `id`) into `scope`: the columns (absent →
    /// Null), the label booleans, the probes, `type(r)`, under names made
    /// once ([`Walk::locals_for`]). It binds the same locals on every row, so
    /// a caller that keeps them from row to row has each rebound in place
    /// (ledger L-2324). There is no bind that makes its own names: one did,
    /// and every loop that called it named every column again for every
    /// member (ledger L-2673).
    fn bind_named(
        &mut self,
        graph: &Graph,
        reads: &Reads,
        names: &WalkLocals,
        scope: &mut Scope<'_>,
        mi: usize,
        id: u64,
    ) -> Result<(), RunError> {
        if reads.type_read {
            let v = self
                .type_names
                .get(&self.rel_types[mi])
                .cloned()
                .unwrap_or(Value::Null);
            scope.bind(LOCAL_TYPE, v);
        }
        if reads.id_read {
            counted!("interp.columnar id bound from the walk");
            scope.bind(&names.id, Value::Int(id as i64));
        }
        let giving = self.taken.on;
        let mut took = 0u64;
        for (ci, col) in self.columns.iter_mut().enumerate() {
            let cur = &mut self.cursors[ci];
            let entries = col.entries();
            while *cur < entries.len() && entries[*cur].0 < id {
                *cur += 1;
            }
            // The cursor never revisits an entry (members ascend, ids are
            // unique), so a value of a column the walk owns is TAKEN, not
            // cloned — a 163k-row string projection cloned every string
            // here, again into its row, and again into its sort key. A view
            // of the cache's column clones the one value it binds (ledger
            // L-2407). What a value taken holds on the heap, by the measure
            // its column was charged at, is the charge's to give back once
            // it is let go (ledger L-2647).
            let v = if *cur < entries.len() && entries[*cur].0 == id {
                let owned = matches!(*col, WalkColumn::Owned(_));
                let v = col.take_or_clone(*cur);
                if giving && owned {
                    took = took.saturating_add(crate::stmt_memory::owned_heap_bytes(&v));
                }
                v
            } else {
                Value::Null
            };
            scope.bind(&names.props[ci], v);
        }
        for ((_, ids, cur), local) in self.presence.iter_mut().zip(&names.presence) {
            while *cur < ids.len() && ids[*cur] < id {
                *cur += 1;
            }
            let present = *cur < ids.len() && ids[*cur] == id;
            scope.bind(
                local,
                if present {
                    Value::Bool(true)
                } else {
                    Value::Null
                },
            );
        }
        for ((_, members, cur), local) in self.label_members.iter_mut().zip(&names.labels) {
            while *cur < members.len() && members[*cur] < id {
                *cur += 1;
            }
            let has = *cur < members.len() && members[*cur] == id;
            scope.bind(local, Value::Bool(has));
        }
        for (pi, p) in reads.probes.iter().enumerate() {
            // Answered over the population at load (fix 36c), else asked of
            // the adjacency per member.
            let hit = match (self.probe_hits.get(pi), self.probe_ends.get(pi)) {
                (Some(Some(hits)), _) => hits[mi],
                (_, Some(Some(set))) => graph
                    .adjacency_probe_in_set(id, p.dir, &p.types, set)
                    .map_err(RunError::Graph)?,
                _ => graph
                    .adjacency_probe_labeled(id, p.dir, &p.types, &p.labels)
                    .map_err(RunError::Graph)?,
            };
            scope.bind(&p.local, Value::Bool(hit));
        }
        for (local, dir, tokens, dead) in &self.degrees {
            let n = if *dead {
                0
            } else {
                graph.count_adjacent_memo(id, *dir, tokens)
            };
            scope.bind(local, Value::Int(n as i64));
        }
        // A degree may be read from the node's own rows, member after member.
        if !self.degrees.is_empty() {
            crate::cancel::check()?;
        }
        if giving {
            self.give_back_taken(took);
        }
        Ok(())
    }

    /// What this bind took out of the columns the walk owns, `took`, stands
    /// in the scope it bound it into until the next bind; what the bind
    /// before took is let go, as this one rebound its locals (ledger
    /// L-2647). The walk's charge falls by what is let go, by the measure
    /// its columns were charged at ([`column_bytes`]): a value's heap, never
    /// its slot, which the column keeps until it is dropped. A copy an
    /// aggregate keeps is charged there as it is kept, told a mebibyte at a
    /// time, so a mebibyte of what is let go is held back, and the rest
    /// given back a quarter of a mebibyte at a time: what was let go is
    /// given back only once its copy stands charged. Never more than the
    /// charge; what is left goes as the walk is dropped, however its walk
    /// ends.
    fn give_back_taken(&mut self, took: u64) {
        let t = &mut self.taken;
        t.let_go = t.let_go.saturating_add(t.last);
        t.last = took;
        let due = t.let_go.saturating_sub(TAKEN_HELD_BACK);
        if due >= t.given.saturating_add(TAKEN_GIVEN_EVERY) {
            self._held.lower_by(due - t.given);
            t.given = due;
        }
        #[cfg(debug_assertions)]
        debug_assert!(
            t.given <= t.let_go && t.let_go.saturating_add(t.last) <= t.heap,
            "a walk gave back {} of {} let go, {} taken in its scope, its owned columns holding {}",
            t.given,
            t.let_go,
            t.last,
            t.heap
        );
    }
}

/// Run the statement through the columnar scan, or `None` when it is not
/// in the class (the general path takes it).
/// Default member-batch size for the columnar aggregate scan: the scan folds this
/// many members before discarding their materialised column, bounding peak memory
/// to one batch rather than the whole label's column.
pub(crate) const COLUMNAR_AGG_BATCH: usize = 131072;

#[cfg_attr(
    not(any(test, feature = "race-hooks-for-test")),
    allow(dead_code, reason = "EXPLAIN names the recogniser that may claim a statement (ledger L-2195)")
)]
/// Whether [`try_columnar_aggregate`] recognises `q` by its shape (ledger
/// L-2195: [`crate::interp::may_claim`]).
pub(crate) fn recognises_aggregate(q: &SingleQuery) -> bool {
    recognise(q).is_some()
}

#[cfg_attr(
    not(any(test, feature = "race-hooks-for-test")),
    allow(dead_code, reason = "EXPLAIN names the recogniser that may claim a statement (ledger L-2195)")
)]
/// Whether [`try_columnar_projection`] recognises `q` by its shape.
pub(crate) fn recognises_projection(q: &SingleQuery) -> bool {
    recognise_projection(q).is_some()
}

#[cfg_attr(
    not(any(test, feature = "race-hooks-for-test")),
    allow(dead_code, reason = "EXPLAIN names the recogniser that may claim a statement (ledger L-2195)")
)]
/// Whether [`try_columnar_hop_aggregate`] recognises `q` by its shape.
pub(crate) fn recognises_hop_aggregate(q: &SingleQuery) -> bool {
    recognise_hop(q).is_some()
}

pub(crate) fn try_columnar_aggregate(
    graph: &Graph,
    q: &SingleQuery,
    params: &BTreeMap<String, Value>,
) -> Result<Option<QueryResult>, RunError> {
    if !graph.columnar_scans_enabled() {
        sometimes!("interp.columnar paths switched off", true);
        return Ok(None);
    }
    // elementId() over imported identities is the graph's to answer, and
    // this lane evaluates without it (ledger L-2348).
    if graph.element_id_declines_query(q) {
        return Ok(None);
    }
    let Some(plan) = recognise(q) else {
        return Ok(None);
    };

    let mut fold = Fold::new(&plan.items);
    let empty_vars = VarMap::new();
    let mut scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    // A selective property-equality SEEKS the derived range index and folds
    // over the matches - `WHERE c.chestnutSwell = 'USA' RETURN count(c)`
    // probes the ids, keeps those under the label, and pushes each into the
    // fold, instead of decoding the column over the whole label. Taken only
    // when the probe BEATS the label scan and the aggregate lifts no probe/
    // degree (the per-id path binds neither). The single `reads` set covers
    // both the predicate and the items, so one bind suffices.
    let mut sought = false;
    // A COVERED COUNT: the predicate is nothing but string equalities on keys
    // with declared indexes for the one label, and the projection is nothing
    // but `count(*)` — the answer is the size of the probes' intersection
    // (within the label's membership), and no record is read.
    if plan.covered && covered_count_applies(&plan) {
        if let Source::Nodes { labels, any_of } = &plan.source {
            if any_of.is_empty() && labels.len() == 1 {
                if let Some(n) = covered_count(
                    graph,
                    &labels[0],
                    &plan.seeks,
                    &plan.prefixes,
                    &plan.ranges,
                    &scope,
                )? {
                    sought = true;
                    counted!("interp.statements run");
                    counted!("interp.columnar aggregate scans");
                    sometimes!(
                        "interp.columnar aggregate counted an index intersection",
                        true
                    );
                    for _ in 0..n {
                        fold.push(graph, &scope)?;
                    }
                }
            }
        }
    }
    if !sought && plan.reads.probes.is_empty() && plan.reads.degrees.is_empty() {
        if let Source::Nodes { labels, any_of } = &plan.source {
            {
                let cands = SeekCandidates {
                    seeks: &plan.seeks,
                    prefixes: &plan.prefixes,
                    ranges: &plan.ranges,
                    texts: &plan.texts,
                };
                // A population of the labels the WHERE implies (ledger
                // L-2216) is sought a label at a time (ledger L-2372).
                let found = if any_of.is_empty() {
                    columnar_seek_ids(graph, labels, &cands, SeekUse::PerId, &scope)?
                } else {
                    columnar_any_label_seek(graph, any_of, &cands, &scope)?
                };
                if let Some((ids, won)) = found {
                    sought = true;
                    won.count();
                    counted!("interp.statements run");
                    counted!("interp.columnar aggregate scans");
                    sometimes!("interp.columnar aggregate sought a property index", true);
                    // A PROJECTED decode per sought id (fix 34): only the
                    // properties the plan reads, labels always along. The
                    // full decode this was cost the whole record — 37
                    // Alder records with their raw bodies for a
                    // `count(n)` over a `{nodeType, userId}` seek.
                    let want: std::collections::BTreeSet<String> = plan
                        .reads
                        .props
                        .iter()
                        .chain(plan.reads.presence.iter())
                        .cloned()
                        .collect();
                    // The rows from the label's cached columns where they are
                    // current (ledger L-2502), else a record read for each.
                    let from_columns = sought_rows_from_columns(graph, &plan.source, &[&plan.reads], &ids, false)?;
                    let mut records = SoughtRecords::new(graph, &ids, &want);
                    for i in 0..ids.len() {
                        let node = match &from_columns {
                            Some(columns) => columns.node(graph, i),
                            None => records.node(i)?,
                        };
                        let Some(Value::Node { labels: nl, .. }) = &node else {
                            continue;
                        };
                        // The value carries this prop under another label: a
                        // labelled population's every label, or one of the
                        // implied ones.
                        let carries = if any_of.is_empty() {
                            labels.iter().all(|l| nl.contains(l))
                        } else {
                            any_of.iter().any(|l| nl.contains(l))
                        };
                        if !carries {
                            continue;
                        }
                        scope.locals.clear();
                        bind_from_projected(&plan.reads, &mut scope, node.as_ref());
                        if let Some(pred) = &plan.pred {
                            let v = eval_with(pred, &scope, None).map_err(RunError::Eval)?;
                            match v.truth() {
                                Some(Truth::True) => {}
                                Some(_) => continue,
                                None => {
                                    return Err(RunError::Semantic(format!(
                                        "WHERE takes a boolean, got {}",
                                        v.type_name()
                                    )));
                                }
                            }
                        }
                        fold.push(graph, &scope)?;
                    }
                }
            }
        }
    }
    // A seek whose ids a WALK would consume (`SeekUse::Walk`), computed ONCE
    // here and driven below. When it names fewer than an EIGHTH of the label
    // it is taken BEFORE the column-at-a-time count: that count evaluates
    // every conjunct over every member with no short-circuit, and
    // `g.eventId STARTS WITH 'edgar-8k-' AND … datetime(g.startAt) >=
    // datetime($since)` parsed 44k datetimes (20 ms on the mirror, Neo4j
    // 11) to answer for the 3.9k the prefix names; a walk over the sought
    // ids binds 3.9k rows from the cached columns and short-circuits.
    let mut walk_seek: Option<(Vec<u64>, crate::interp::SeedWon)> = None;
    let mut prefer_walk = false;
    if !sought {
        if let Source::Nodes { labels, any_of } = &plan.source {
            if any_of.is_empty() {
                let cands = SeekCandidates {
                    seeks: &plan.seeks,
                    prefixes: &plan.prefixes,
                    ranges: &plan.ranges,
                    texts: &plan.texts,
                };
                walk_seek = columnar_seek_ids(graph, labels, &cands, SeekUse::Walk, &scope)?;
                if let (Some((ids, _)), Some(l)) = (&walk_seek, labels.first()) {
                    prefer_walk = (ids.len() as u64).saturating_mul(8) < graph.count_label_nodes(l);
                }
            }
        }
    }
    // A plain count over ONE label with every column CACHED: evaluated over
    // the columns as vectors, no per-member scope (`count_over_cached_columns`).
    if !sought
        && !prefer_walk
        && count_star_only(&plan.items)
        && plan.reads.probes.is_empty()
        && plan.reads.degrees.is_empty()
        && plan.reads.labels.is_empty()
        && !plan.reads.type_read
    {
        if let Source::Nodes { labels, any_of } = &plan.source {
            if labels.len() == 1 && any_of.is_empty() {
                if let Some(n) = count_over_cached_columns(graph, &labels[0], &plan, &scope)? {
                    sought = true;
                    counted!("interp.statements run");
                    counted!("interp.columnar aggregate scans");
                    counted!("interp.columnar aggregate counted over cached columns");
                    for _ in 0..n {
                        fold.push(graph, &scope)?;
                    }
                }
            }
        }
    }
    // Fix 108: any other aggregate over ONE label with every column CACHED —
    // grouped, DISTINCT, a non-star argument — folded over the columns as
    // vectors, no per-member scope (`fold_over_cached_columns`).
    if !sought
        && !prefer_walk
        && plan.reads.probes.is_empty()
        && plan.reads.degrees.is_empty()
        && plan.reads.labels.is_empty()
        && !plan.reads.type_read
    {
        if let Source::Nodes { labels, any_of } = &plan.source {
            if labels.len() == 1
                && any_of.is_empty()
                && fold_over_cached_columns(graph, &labels[0], &plan, &scope, &mut fold)?
            {
                sought = true;
                counted!("interp.statements run");
                counted!("interp.columnar aggregate scans");
                counted!("interp.columnar aggregate folded over cached columns");
            }
        }
    }
    if !sought {
        // Fold every member of one loaded walk: bind, apply the WHERE, push into the
        // running fold. Shared by the whole-walk path and each batch below.
        // What its binds take and let go is given back of the walk's charge
        // where its fold keeps of a row nothing it does not charge (ledger
        // L-2647, [`fold_charges_what_it_keeps`]).
        let gives_back = fold_charges_what_it_keeps(&plan.items);
        let fold_walk =
            |walk: &mut Walk, scope: &mut Scope, fold: &mut Fold| -> Result<(), RunError> {
                if gives_back {
                    counted!("interp.columnar aggregate's walk gave back what its fold let go");
                }
                walk.taken.on = gives_back;
                // The walk's locals are named once and kept from row to row
                // (ledger L-2673): nothing else is bound into this scope, and
                // each bind rebinds every one. The first row drops what the
                // walk before left.
                let names = walk.locals_for(&plan.reads);
                walk.asks_the_degrees_of(graph, walk.members.len());
                let mut walk_slots = 0;
                for mi in 0..walk.members.len() {
                    let id = walk.members[mi];
                    scope.locals.truncate(walk_slots);
                    walk.bind_named(graph, &plan.reads, &names, scope, mi, id)?;
                    walk_slots = scope.locals.len();
                    if let Some(pred) = &plan.pred {
                        let v = eval_with(pred, scope, None).map_err(RunError::Eval)?;
                        match v.truth() {
                            Some(Truth::True) => {}
                            Some(_) => continue,
                            None => {
                                return Err(RunError::Semantic(format!(
                                    "WHERE takes a boolean, got {}",
                                    v.type_name()
                                )));
                            }
                        }
                    }
                    fold.push(graph, scope)?;
                }
                Ok(())
            };
        // Fold `members` in batches of `bsize` or fewer, keeping nothing
        // (ledger L-2636): each batch's walk read giving up past its
        // statement's share, where a share bounds it, and a batch that gives
        // up halved and read again — a sample can mislead the batches' size,
        // and the room shrink as they are read — down to one member, read
        // without giving up: one member past the room is past it on every
        // road. `None` where a walk declined; else what its batches gathered
        // of each value column, summed where every batch gathered it
        // ([`Walk::measured`]).
        let fold_in_batches =
            |members: &[u64], mut bsize: usize, scope: &mut Scope, fold: &mut Fold| -> Result<Option<ColumnsMeasured>, RunError> {
                let mut first = true;
                let mut at = 0usize;
                let mut measured: ColumnsMeasured = vec![Some(0); plan.reads.props.len()];
                // Each batch under an eighth of its label: a batch of an
                // eighth or more is read as the whole label to keep its
                // columns (`load_walk_budgeted`, fix 78), and past the room
                // every batch would read the label to its share and give it
                // up again before it read its own members. Not while the
                // memory reclaim is active, when no batch is read as the
                // whole label (ledger L-2055): cut to an eighth then, a small
                // label's batches would be smaller than the batch size for
                // nothing, and its statement would peak below what a large
                // label's full batches hold.
                if !crate::build_budget::reclaim_active() {
                    bsize = bsize.min((members.len().saturating_sub(1) / WHOLE_LABEL_SHARE as usize).max(1));
                }
                while at < members.len() {
                    let end = members.len().min(at.saturating_add(bsize.max(1)));
                    let over = std::sync::Arc::new(members[at..end].to_vec());
                    let loaded = if end - at > 1 && crate::stmt_memory::gives_up_for_its_room() {
                        let (walked, given_up) = crate::stmt_memory::give_up_at_share(|| {
                            load_walk_over(graph, &plan.source, &plan.reads, Some(std::sync::Arc::clone(&over)), params)
                        });
                        crate::stmt_memory::finished_or_gave_up(walked, given_up.is_some())?
                    } else {
                        Some(load_walk_over(graph, &plan.source, &plan.reads, Some(over), params)?)
                    };
                    match loaded {
                        None => {
                            counted!("interp.columnar aggregate batch gave up past its room: halved");
                            crate::stmt_memory::note_gathering_given_up(crate::stmt_memory::GATHER_AGGREGATE);
                            bsize = ((end - at) / 2).max(1);
                        }
                        Some(None) => return Ok(None),
                        Some(Some(mut walk)) => {
                            if first {
                                note_walk_events(&plan.source, &plan.reads, &walk);
                                if plan.reads.type_read {
                                    sometimes!("interp.columnar scan bound type(r) from its token", true);
                                }
                                first = false;
                            }
                            for (sum, bytes) in measured.iter_mut().zip(&walk.measured) {
                                *sum = sum.zip(*bytes).map(|(a, b)| a.saturating_add(b));
                            }
                            fold_walk(&mut walk, &mut *scope, &mut *fold)?;
                            at = end;
                        }
                    }
                }
                Ok(Some(measured))
            };

        // A seek WITH a probe or degree: the per-id path above binds neither,
        // but a WALK over the sought ids binds everything a whole-label walk
        // does — columns by gather, probes from adjacency, degrees from the
        // table — so the seek's ids become the walk's population instead of
        // the label. `MATCH (n:Alder {nodeType: 'email', userId: $u})
        // WHERE exists((n)-[:SPROUTS_FROM]->(:Saffron)) RETURN count(n)` walked
        // all 38k emails probing each (96 ms on the mirror, Neo4j 2 ms) to
        // answer for the 10 the declared index named. An UNSCOPED probe's
        // ids may carry the property under another label, so the ids are
        // kept to the label's members first; the walk then re-evaluates the
        // whole predicate per id, exactly as the whole-label walk would.
        // Taken for ANY reads now — the per-id seek above declined (a probe
        // or degree read, or a seek wider than its cap), and a walk over
        // the sought ids costs about a column entry per id, so it takes a
        // seek up to eight times wider that still halves the label
        // (`SeekUse::Walk`): `g.eventId STARTS WITH 'edgar-8k-'` names 3.9k
        // of 44k events, past the per-id cap and well inside this one.
        let mut seek_walked = false;
        {
            if let Source::Nodes { labels, any_of } = &plan.source {
                if any_of.is_empty() {
                    if let Some((ids, won)) = walk_seek.take() {
                        if prefer_walk {
                            counted!(
                                "interp.columnar aggregate walked a selective seek instead of vectorising"
                            );
                        }
                        let members = graph.members_all(labels).map_err(RunError::Graph)?;
                        let over: Vec<u64> = ids
                            .into_iter()
                            .filter(|id| graph.members_contains(&members, *id))
                            .collect();
                        if let Some(mut walk) = load_walk_over(
                            graph,
                            &plan.source,
                            &plan.reads,
                            Some(std::sync::Arc::new(over)),
                            params,
                        )? {
                            seek_walked = true;
                            won.count();
                            counted!("interp.statements run");
                            counted!("interp.columnar aggregate scans");
                            counted!("interp.columnar aggregate walked its probes over a seek");
                            note_walk_events(&plan.source, &plan.reads, &walk);
                            fold_walk(&mut walk, &mut scope, &mut fold)?;
                        }
                    }
                }
            }
        }

        // A LARGE Nodes label is scanned in member BATCHES: `load_walk_over` supplies
        // one contiguous batch's members, so only that batch's column is materialised
        // (BI3's ~1.5M-row language column drops to one batch); the fold accumulates
        // across batches and the members arrive in the SAME sorted order, so the
        // result is byte-identical to a single whole-walk fold. Rels and small labels
        // take the whole-walk path unchanged.
        //
        // AND A LABEL WHOSE COLUMNS WOULD PASS ITS STATEMENT'S ROOM, WHATEVER
        // ITS SIZE (ledger L-2636). A whole walk holds every member's columns
        // at once, charged to its statement: past the room a sizing refused
        // it for the gathering alone, where its own answer — a `max`, a
        // count, a filter that keeps nothing — fitted its share, and on every
        // run after, as a refused walk kept nothing. Estimated from each
        // column's width, sampled or measured, such a walk is given up before
        // it begins, and the label is walked in batches the room holds,
        // keeping nothing. Within the room the walk is as before, and keeps
        // its columns. The batches measure what they gather, and the next
        // run's estimate is the measure: a column the sample put past the
        // room that the room holds is walked whole on the next run, and kept.
        let mut room_batch: Option<usize> = None;
        let batch_members = match &plan.source {
            _ if seek_walked => None,
            Source::Nodes { labels, any_of } if graph.columnar_agg_batch_enabled() => {
                let m = if !any_of.is_empty() {
                    graph.members_any(any_of).map_err(RunError::Graph)?
                } else {
                    graph.members_all(labels).map_err(RunError::Graph)?
                };
                let past_room = walk_past_room(graph, &plan.source, &plan.reads, m.len());
                // A single label whose columns are NOT all cached yet walks
                // WHOLE once, so the columns it assembles are kept
                // (`Graph::prop_column` keeps only whole-label columns); the
                // next read batches against the cache. Only when the whole
                // column would fit the cache budget — a column wider than
                // the budget is never kept, so it keeps batching for memory.
                // Not while the server's memory reclaim is active (ledger
                // L-2055): a whole-label walk holds every member's columns at
                // once, twice over while it keeps them, and the reclaim lets
                // what it kept go again; batched, the statement holds one
                // batch, whatever the label's size.
                let populate_first = past_room.is_none()
                    && labels.len() == 1
                    && any_of.is_empty()
                    && !crate::build_budget::reclaim_active()
                    && m.len().saturating_mul(crate::COLUMN_MEMBER_BYTES) <= graph.prop_column_budget()
                    && !graph.prop_columns_current(
                        &labels[0],
                        &plan.reads.props,
                        &plan.reads.presence_only(),
                    );
                if populate_first {
                    counted!("interp.columnar aggregate walked whole to keep its columns");
                }
                match past_room {
                    Some((estimate, room)) => {
                        counted!(
                            "interp.columnar aggregate walked in batches its room holds: its columns were estimated past it"
                        );
                        crate::stmt_memory::AGGREGATE_WALKS_BATCHED_FOR_ROOM
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        room_batch = Some(members_for_room(graph, room, estimate, m.len()));
                        Some(m)
                    }
                    None => (!populate_first && m.len() > graph.columnar_agg_batch_size()).then_some(m),
                }
            }
            _ => None,
        };

        if seek_walked {
            // Folded above, over the seek's ids.
        } else if let Some(members) = batch_members {
            counted!("interp.statements run");
            counted!("interp.columnar aggregate scans");
            counted!("interp.columnar aggregate batched");
            sometimes!("interp.columnar aggregate scan ran", true);
            let bsize = room_batch.unwrap_or_else(|| graph.columnar_agg_batch_size());
            let members = members.to_arc_vec();
            let Some(measured) = fold_in_batches(members.as_slice(), bsize, &mut scope, &mut fold)? else {
                return Ok(None);
            };
            note_columns_measured(graph, &plan.source, &plan.reads, members.len(), &measured);
        } else {
            // THE BACKSTOP (ledger L-2636): a whole walk the estimate let
            // through — a sample can mislead it, and the room shrink as other
            // statements grow or a smaller pool is published while it reads —
            // gives up past its share rather than being refused, and the
            // label is walked in batches the room then holds. A walk of
            // relationships has no batches: it is read as before.
            let batchable = matches!(plan.source, Source::Nodes { .. })
                && graph.columnar_agg_batch_enabled()
                && crate::stmt_memory::gives_up_for_its_room();
            let whole = if batchable {
                let (walked, given_up) =
                    crate::stmt_memory::give_up_at_share(|| load_walk(graph, &plan.source, &plan.reads, params));
                crate::stmt_memory::finished_or_gave_up(walked, given_up.is_some())?
            } else {
                Some(load_walk(graph, &plan.source, &plan.reads, params)?)
            };
            match whole {
                Some(walked) => {
                    let Some(mut walk) = walked else {
                        return Ok(None);
                    };
                    counted!("interp.statements run");
                    counted!("interp.columnar aggregate scans");
                    sometimes!("interp.columnar aggregate scan ran", true);
                    if !plan.reads.probes.is_empty() {
                        sometimes!("interp.columnar scan lifted an exists probe", true);
                    }
                    if matches!(plan.source, Source::Rels { .. }) {
                        counted!("interp.columnar rel aggregate scans");
                        sometimes!("interp.columnar scan ran over relationships", true);
                    }
                    note_walk_events(&plan.source, &plan.reads, &walk);
                    if plan.reads.type_read {
                        sometimes!("interp.columnar scan bound type(r) from its token", true);
                    }
                    fold_walk(&mut walk, &mut scope, &mut fold)?;
                }
                None => {
                    counted!("interp.columnar aggregate's whole walk gave up past its room: walked in batches");
                    crate::stmt_memory::note_gathering_given_up(crate::stmt_memory::GATHER_AGGREGATE);
                    let Some(members) = walk_members(graph, &plan.source)? else {
                        return Ok(None);
                    };
                    let room = crate::stmt_memory::gathering_room();
                    let estimate = gathering_estimate(graph, &plan.source, &plan.reads, members.len());
                    let bsize = match (room, estimate) {
                        (Some(room), Some(estimate)) if estimate > room => {
                            members_for_room(graph, room, estimate, members.len())
                        }
                        _ => (members.len() / 2).max(1),
                    };
                    counted!("interp.statements run");
                    counted!("interp.columnar aggregate scans");
                    counted!("interp.columnar aggregate batched");
                    let Some(measured) = fold_in_batches(members.as_slice(), bsize, &mut scope, &mut fold)? else {
                        return Ok(None);
                    };
                    note_columns_measured(graph, &plan.source, &plan.reads, members.len(), &measured);
                }
            }
        }
    }
    let spec = FoldSpec {
        items: &plan.items,
        columns: &plan.columns,
        order: &plan.order,
        skip: plan.skip.as_ref(),
        limit: plan.limit.as_ref(),
        final_: plan.final_.as_ref(),
    };
    fold.finish(graph, params, &spec, &mut scope).map(Some)
}

/// The aggregating fold shared by the node, relationship and hop scans:
/// groups keyed on the canonical key in first-seen order, one accumulator
/// per aggregate site.
struct Fold<'p> {
    sites: Vec<(&'p AggSite, Option<&'p Expr>)>,
    key_exprs: Vec<&'p Expr>,
    group_index: BTreeMap<Vec<u8>, usize>,
    groups: Vec<(Vec<Value>, Vec<SiteAcc>)>,
    nonce: u64,
    /// A share's PARTIAL fold (`parallel_stage_fold`): its sums and averages
    /// keep their float addends in arrival order (`SiteAcc::defer_floats`).
    partial: bool,
    /// What its groups hold, charged to the statement's meter (ledger
    /// L-2056).
    held: crate::stmt_memory::Charge,
    /// What the values its aggregates keep hold — a collect's list, a
    /// DISTINCT's seen set — told every 1,024 values or every mebibyte
    /// ([`crate::stmt_memory::KeptCharge`]).
    kept: crate::stmt_memory::KeptCharge,
    /// What `push` and `push_n` keep, counted by road (ledger L-2622, b0).
    uncharged: crate::stmt_memory::UnchargedCount,
    /// What `push` and `push_n` keep, charged as it is kept (ledger
    /// L-2622b1): before it, nothing charged their values, and no row budget
    /// bounded them.
    pushed: crate::stmt_memory::KeptCharge,
    /// The member whose rows the columnar stage is pushing (ledger L-2414),
    /// set before its chain is walked: what a member count counts. `None`
    /// in every other lane, where a member count is an error.
    member: Option<u64>,
}

/// What the fold projects at the end.
struct FoldSpec<'p> {
    items: &'p [Item],
    columns: &'p [String],
    order: &'p [(usize, bool)],
    skip: Option<&'p Expr>,
    limit: Option<&'p Expr>,
    final_: Option<&'p Final>,
}

impl<'p> Fold<'p> {
    fn new(items: &'p [Item]) -> Self {
        let sites = items
            .iter()
            .filter_map(|it| match it {
                Item::Agg(s, a) => Some((s, a.as_ref())),
                Item::Key(_) => None,
            })
            .collect();
        let key_exprs = items
            .iter()
            .filter_map(|it| match it {
                Item::Key(e) => Some(e),
                Item::Agg(..) => None,
            })
            .collect();
        Fold {
            sites,
            key_exprs,
            group_index: BTreeMap::new(),
            groups: Vec::new(),
            nonce: 0,
            partial: false,
            held: crate::stmt_memory::Charge::new(),
            kept: crate::stmt_memory::KeptCharge::new(),
            uncharged: crate::stmt_memory::UnchargedCount::new(crate::stmt_memory::BATCH_ROAD),
            pushed: crate::stmt_memory::KeptCharge::new(),
            member: None,
        }
    }

    /// Count `bytes` an aggregate kept of a value pushed into it
    /// ([`SiteAcc::kept_since`], ledger L-2624); the meter told every 1,024
    /// values or every mebibyte ([`crate::stmt_memory::KeptCharge`]).
    fn note_kept(&mut self, bytes: u64) -> Result<(), RunError> {
        self.kept.add(bytes)
    }

    /// The group the bound row belongs to — its key evaluated, the group
    /// made on first sight.
    fn group_of(&mut self, graph: &Graph, scope: &Scope<'_>) -> Result<usize, RunError> {
        let mut key = Vec::with_capacity(self.key_exprs.len());
        for k in &self.key_exprs {
            key.push(eval_with(k, scope, None).map_err(RunError::Eval)?);
        }
        self.group_for(graph, key)
    }

    /// Fold one row from PRE-EVALUATED key values and site arguments (fix
    /// 108): the group by its key, each site pushed its argument — `None`
    /// for a star site — exactly as `push` folds a bound row.
    fn push_values(
        &mut self,
        graph: &Graph,
        key: Vec<Value>,
        args: impl Iterator<Item = Option<Value>>,
    ) -> Result<(), RunError> {
        let gi = self.group_for(graph, key)?;
        for (i, v) in args.enumerate() {
            let Some(acc) = self.groups[gi].1.get(i) else {
                break;
            };
            // a pre-evaluated row names no member (ledger L-2414)
            debug_assert!(
                !matches!(acc, SiteAcc::CountMembers { .. }),
                "a member count fed pre-evaluated values"
            );
            // What the push keeps, charged once it is kept (ledger L-2624).
            let keeps = v.is_some() && acc.keeps_values() && self.kept.counting();
            let seen = if keeps { acc.distinct_kept() } else { None };
            let whole = match &v {
                Some(v) if keeps && acc.keeps_values_whole() => crate::stmt_memory::value_bytes(v),
                _ => 0,
            };
            let acc = &mut self.groups[gi].1[i];
            acc.push(v)?;
            if keeps {
                let kept = acc.kept_since(seen, whole);
                self.note_kept(kept)?;
            }
        }
        Ok(())
    }

    /// The group an evaluated key belongs to, made on first sight.
    fn group_for(&mut self, graph: &Graph, key: Vec<Value>) -> Result<usize, RunError> {
        let ser = agg_key_of(&key, &mut self.nonce);
        Ok(match self.group_index.get(&ser) {
            Some(&i) => i,
            None => {
                let mut accs: Vec<SiteAcc> =
                    self.sites.iter().map(|(s, _)| SiteAcc::for_site(s)).collect();
                if self.partial {
                    accs.iter_mut().for_each(SiteAcc::defer_floats);
                }
                self.groups.push((key, accs));
                self.group_index.insert(ser, self.groups.len() - 1);
                held_check(graph, &mut self.held, self.groups.len(), || {
                    self.groups.last().map_or(0, |(k, a)| {
                        crate::stmt_memory::values_bytes(k) + (a.len() * std::mem::size_of::<SiteAcc>()) as u64
                    })
                })?;
                self.groups.len() - 1
            }
        })
    }

    /// Merge a LATER share's partial into this one (`parallel_stage_fold`):
    /// what folding its rows after this one's would have made. Its groups
    /// follow in its own first-seen order; a group both saw merges its
    /// accumulators ([`SiteAcc::merge_in_order`]); NaN keys never meet, as
    /// they never do in one fold (each partial numbers its own apart).
    /// `Ok(false)` when an accumulator cannot merge exactly — the caller
    /// then folds on its own thread.
    fn merge_later(&mut self, graph: &Graph, later: Fold<'p>) -> Result<bool, RunError> {
        let mut sers: Vec<Vec<u8>> = vec![Vec::new(); later.groups.len()];
        for (ser, i) in later.group_index {
            sers[i] = ser;
        }
        for ((key, accs), ser) in later.groups.into_iter().zip(sers) {
            match self.group_index.get(&ser) {
                Some(&gi) => {
                    for (acc, part) in self.groups[gi].1.iter_mut().zip(accs) {
                        if !acc.merge_in_order(part)? {
                            return Ok(false);
                        }
                    }
                }
                None => {
                    self.groups.push((key, accs));
                    self.group_index.insert(ser, self.groups.len() - 1);
                    held_check(graph, &mut self.held, self.groups.len(), || {
                    self.groups.last().map_or(0, |(k, a)| {
                        crate::stmt_memory::values_bytes(k) + (a.len() * std::mem::size_of::<SiteAcc>()) as u64
                    })
                })?;
                }
            }
        }
        Ok(true)
    }

    /// Fold one bound row (its locals already in `scope`).
    fn push(&mut self, graph: &Graph, scope: &Scope<'_>) -> Result<(), RunError> {
        let gi = self.group_of(graph, scope)?;
        let member = self.member;
        let accs = &mut self.groups[gi].1;
        for ((site, arg), acc) in self.sites.iter().zip(accs.iter_mut()) {
            // The columnar stage's member count (ledger L-2414): the member
            // the stage set before walking its chain, once per group.
            if let (SiteAcc::CountMembers { .. }, Some(m)) = (&*acc, member) {
                acc.count_member(m)?;
                continue;
            }
            let v = if site.star {
                None
            } else {
                let a = arg.expect("non-star site has an argument");
                Some(eval_with(a, scope, None).map_err(RunError::Eval)?)
            };
            // What it keeps, counted by road (ledger L-2622, b0) and charged
            // (L-2622b1).
            let keeps = v.is_some() && acc.keeps_values();
            let seen = if keeps { acc.distinct_kept() } else { None };
            let whole = match &v {
                Some(v) if keeps && acc.keeps_values_whole() => crate::stmt_memory::value_bytes(v),
                _ => 0,
            };
            acc.push(v)?;
            if keeps {
                let kept = acc.kept_since(seen, whole);
                self.uncharged.add(kept);
                self.pushed.add(kept)?;
            }
        }
        Ok(())
    }

    /// Fold `n` rows alike in one push (fix 81): the key evaluated once, a
    /// star count advanced by `n`, any other site pushed `n` times. The
    /// seeded hop walk folds a seed's whole degree, or a far end's edge
    /// count, this way.
    fn push_n(&mut self, graph: &Graph, scope: &Scope<'_>, n: u64) -> Result<(), RunError> {
        if n == 0 {
            return Ok(());
        }
        let gi = self.group_of(graph, scope)?;
        let accs = &mut self.groups[gi].1;
        for ((site, arg), acc) in self.sites.iter().zip(accs.iter_mut()) {
            // the seeded hop walk's rows name no member (ledger L-2414)
            debug_assert!(
                !matches!(acc, SiteAcc::CountMembers { .. }),
                "a member count fed n rows alike"
            );
            if site.star {
                match acc {
                    SiteAcc::CountStar(c) => *c += n as i64,
                    _ => {
                        for _ in 0..n {
                            acc.push(None)?;
                        }
                    }
                }
            } else {
                let a = arg.expect("non-star site has an argument");
                let v = eval_with(a, scope, None).map_err(RunError::Eval)?;
                // What the `n` pushes keep, counted by road (ledger L-2622,
                // b0) and charged (L-2622b1): a DISTINCT keeps the value once,
                // any other that keeps its values `n` times.
                let keeps = acc.keeps_values();
                let seen = if keeps { acc.distinct_kept() } else { None };
                let whole = if keeps && acc.keeps_values_whole() { crate::stmt_memory::value_bytes(&v) } else { 0 };
                for _ in 0..n {
                    acc.push(Some(v.clone()))?;
                }
                if keeps {
                    let kept = if seen.is_some() { acc.kept_since(seen, whole) } else { whole.saturating_mul(n) };
                    self.uncharged.add(kept);
                    self.pushed.add(kept)?;
                }
            }
        }
        Ok(())
    }

    /// Finish: the zero-rows rule, the group rows, ORDER/SKIP/LIMIT, and
    /// the RETURN over the WITH's aliases when there is one.
    fn finish(
        mut self,
        graph: &Graph,
        params: &BTreeMap<String, Value>,
        spec: &FoldSpec<'_>,
        scope: &mut Scope<'_>,
    ) -> Result<QueryResult, RunError> {
        if self.groups.is_empty() && self.key_exprs.is_empty() {
            self.groups.push((
                Vec::new(),
                self.sites
                    .iter()
                    .map(|(s, _)| SiteAcc::for_site(s))
                    .collect(),
            ));
        }
        let mut rows: Vec<Vec<Value>> = Vec::with_capacity(self.groups.len());
        for (key, accs) in self.groups {
            let mut keys = key.into_iter();
            let mut accs = accs.into_iter();
            let mut out = Vec::with_capacity(spec.items.len());
            for it in spec.items {
                out.push(match it {
                    Item::Key(_) => keys.next().expect("key per key item"),
                    Item::Agg(site, _) => accs.next().expect("acc per site").finish(site)?,
                });
            }
            rows.push(out);
        }
        rows = order_and_page_by_column(graph, params, rows, spec.order, spec.skip, spec.limit)?;
        let Some(fin) = spec.final_ else {
            return Ok(QueryResult {
                columns: spec.columns.to_vec(),
                rows,
            });
        };
        // The RETURN over the WITH's aliases: one evaluation per group row
        // with the aliases bound as locals (and the RETURN's own aliases
        // for ORDER).
        let mut out_rows = Vec::with_capacity(rows.len());
        let mut order_keys = Vec::with_capacity(rows.len());
        for r in &rows {
            scope.locals.clear();
            for (c, v) in spec.columns.iter().zip(r) {
                scope.bind(c, v.clone());
            }
            let mut out = Vec::with_capacity(fin.items.len());
            for e in &fin.items {
                out.push(eval_with(e, scope, None).map_err(RunError::Eval)?);
            }
            for (c, v) in fin.columns.iter().zip(&out) {
                scope.bind(c, v.clone());
            }
            let mut k = Vec::with_capacity(fin.order.len());
            for o in &fin.order {
                k.push(eval_with(&o.expr, scope, None).map_err(RunError::Eval)?);
            }
            out_rows.push(out);
            order_keys.push(k);
        }
        let out_rows = order_and_page(
            graph,
            params,
            out_rows,
            &fin.order,
            order_keys,
            fin.skip.as_ref(),
            fin.limit.as_ref(),
        )?;
        Ok(QueryResult {
            columns: fin.columns.clone(),
            rows: out_rows,
        })
    }
}

/// A projected item: a rewritten expression over the locals, or the bare
/// scanned node — materialised LATE, for the rows that survive the filter,
/// the order and the page.
enum ProjItemPlan {
    Expr(Expr),
    Bare,
    /// A plain property of the variable read after the page, for the page's
    /// rows alone (ledger L-2333): a `Null` placeholder until then.
    Late(String),
}

/// The most rows a page may hold for its wide values to be read for its rows
/// alone (ledger L-2333): a projection's plain property items whose columns
/// would be wide ([`Graph::prop_column_would_be_wide`]), and a stage's
/// continuation that reads one, whose survivors are then hydrated from their
/// records. Past it the columns are read as before (the story rankings page
/// 25,000, ledger L-2318).
const LATE_PAGE_ROWS: usize = 1_024;

/// A non-aggregating projection over the population: `MATCH (n:L…) [WHERE
/// p] RETURN <exprs over n.props | n> [ORDER BY …] [SKIP s] [LIMIT k]`.
struct ProjPlan {
    source: Source,
    pred: Option<Expr>,
    /// What the predicate reads — loaded FIRST, over the population; the
    /// items' reads (`reads`) are loaded over the survivors only. A
    /// projection that keeps 136 of thousands read the whole `context`
    /// column (blobs) for everyone before filtering.
    pred_reads: Reads,
    reads: Reads,
    items: Vec<ProjItemPlan>,
    columns: Vec<String>,
    /// `RETURN DISTINCT`: deduplicate on the output (a bare node by its
    /// id) in scan order, BEFORE the ordering and the page.
    distinct: bool,
    /// ORDER BY over output aliases (bound as locals) or rewritten
    /// expressions over the variable.
    order: Vec<OrderItem>,
    /// When every ORDER BY item names a projected (non-bare) column — by
    /// alias or by the same expression — the columns themselves are the
    /// keys: no key vector, no clone.
    order_by_column: Option<Vec<(usize, bool)>>,
    /// Two phases (the predicate's reads over the population, the items'
    /// reads over the survivors) — a node source WITH a predicate. Without
    /// one every member survives and the second pass would only repeat
    /// the first; a relationship source cannot be narrowed to survivors.
    two_phase: bool,
    /// Every property-equality the WHERE carries - `var.prop = x` with `x`
    /// reading no variable - that the derived range index could SEEK instead
    /// of scanning the label. `columnar_seek_ids` picks among them; a seek is
    /// taken only when the probe beats the label scan, else the columnar walk
    /// runs untouched.
    seeks: Vec<(String, crate::interp::SeekValues)>,
    /// `var.prop STARTS WITH x` candidates — see `Plan::prefixes`.
    prefixes: Vec<(String, Expr)>,
    /// `var.prop =~ / CONTAINS / STARTS WITH / ENDS WITH 'literal'` conjuncts,
    /// recorded RAW. The trigram condition is derived later, in the seek, and
    /// only once a declared index is known to exist — see
    /// `crate::interp::text_query_for`.
    texts: Vec<(String, engram_cypher::BinOp, String)>,
    /// `var.prop < / <= / > / >= x` candidates — see `Plan::ranges`.
    ranges: Vec<(String, engram_cypher::BinOp, Expr)>,
    /// The disjunctions every arm of which pins one property of the variable,
    /// each with every arm's values put together (ledger L-2379,
    /// `crate::interp::disjunction_seek_candidates`), gathered only where the
    /// WHERE offers no other candidate. A SUPERSET of the rows: the sought
    /// path below runs the whole predicate over each id it takes, so it may
    /// take one. The aggregate plan's `seeks` never hold one, since its
    /// covered count answers from the indexes alone.
    disjunctions: Vec<(String, crate::interp::SeekValues)>,
    skip: Option<Expr>,
    limit: Option<Expr>,
    /// The items that may be read after the page (ledger L-2333), by index
    /// and property: plain properties of the variable that the WHERE, the
    /// ORDER BY and every other item leave alone, under a LIMIT and no
    /// DISTINCT. Whether they are is asked when the page is known
    /// ([`LATE_PAGE_ROWS`]).
    late_candidates: Vec<(usize, String)>,
}

fn recognise_projection(q: &SingleQuery) -> Option<ProjPlan> {
    let [m @ Clause::Match { .. }, Clause::Return { proj }] = q.clauses.as_slice() else {
        return None;
    };
    if proj.star || proj.items.is_empty() {
        return None;
    }
    let (var, kind, source, full_where) = recognise_source(m)?;
    // An identity equality (`id(n) = $x` / `elementId(n) = $x`) is the
    // general path's one-get seek; with `id(var)` a walk local (fix 46) this
    // scan would otherwise claim it and read the label.
    if crate::interp::id_seek_expr(full_where.as_ref(), &var).is_some() {
        return None;
    }
    let seeks = prop_eq_candidates(full_where.as_ref(), &var);
    let prefixes = crate::interp::prop_prefix_candidates(full_where.as_ref(), &var);
    let texts = crate::interp::prop_text_candidates(full_where.as_ref(), &var);
    let ranges = crate::interp::prop_range_candidates(full_where.as_ref(), &var);
    // A DISJUNCTION WHOSE EVERY ARM PINS ONE PROPERTY (ledger L-2379), where
    // nothing else is offered: an application's chit sweep, `MATCH
    // (e:Bramble) WHERE e.cinder_dew IS NOT NULL AND … AND
    // (e.status = 'running' OR (e.status = 'failed' AND …)) RETURN … ORDER BY
    // lastActive LIMIT …`, is this lane's, and walked the label's columns for
    // all 1.13M brambles on a loaded server where Neo4j seeks `status`.
    let disjunctions = if kind == Kind::Node
        && seeks.is_empty()
        && prefixes.is_empty()
        && texts.is_empty()
        && ranges.is_empty()
    {
        crate::interp::disjunction_seek_candidates(full_where.as_ref(), &var, &[])
    } else {
        Vec::new()
    };
    let mut pred_reads = Reads::default();
    let pred = match &full_where {
        None => None,
        Some(w) => Some(rewrite(w, &var, kind, &mut pred_reads)?),
    };
    // See `recognise`: a surviving graph-dependent subquery has no hooks here.
    if pred.as_ref().is_some_and(contains_opaque) {
        return None;
    }
    // The items' reads are named after the predicate's (ledger L-2326), and
    // hold its patterns and degrees: a pattern both read is one local, and
    // the items' binding binds the predicate's too.
    let mut reads = Reads::naming_after(&pred_reads);
    let mut items = Vec::with_capacity(proj.items.len());
    let mut columns = Vec::with_capacity(proj.items.len());
    for (i, it) in proj.items.iter().enumerate() {
        if !reads_only(&it.expr, std::slice::from_ref(&var)) {
            return None;
        }
        columns.push(
            it.alias
                .clone()
                .or_else(|| it.text.clone())
                .unwrap_or_else(|| column_name(&it.expr, i)),
        );
        items.push(match &it.expr {
            // The bare node: materialised late. A bare relationship has
            // no late path yet — declined.
            Expr::Var(v) if *v == var && kind == Kind::Node => ProjItemPlan::Bare,
            e => {
                let re = if proj.distinct {
                    rewrite(e, &var, kind, &mut reads)?
                } else {
                    rewrite_drawn(e, &var, kind, &mut reads)?
                };
                // A surviving graph-dependent subquery has no hooks here.
                if contains_opaque(&re) {
                    return None;
                }
                ProjItemPlan::Expr(re)
            }
        });
    }
    let bare: Vec<&String> = columns
        .iter()
        .zip(&items)
        .filter(|(_, it)| matches!(it, ProjItemPlan::Bare))
        .map(|(c, _)| c)
        .collect();
    if crate::pipeline::orders_by_a_column_named_as_a_var(proj, true, |v| v == var) {
        return None;
    }
    let mut order = Vec::with_capacity(proj.order.len());
    for o in &proj.order {
        let e = match &o.expr {
            Expr::Var(v) if columns.contains(v) => {
                if bare.contains(&v) {
                    return None; // unmaterialised at sort time
                }
                Expr::Var(v.clone())
            }
            e => rewrite_drawn(e, &var, kind, &mut reads)?,
        };
        // A surviving graph-dependent subquery in an ORDER BY key has no
        // hooks here either (`ORDER BY COUNT { MATCH (parent:K)-[:HAS]->(w) }`
        // errored "COUNT {} requires a graph context").
        if contains_opaque(&e) {
            return None;
        }
        // Anything else read here is unbound: only aliases and locals.
        let mut free = Vec::new();
        free_vars_of(&e, &mut free);
        if free
            .iter()
            .any(|f| !columns.contains(f) || bare.contains(&f))
            && free.iter().any(|f| !f.starts_with("\u{0}__"))
        {
            return None;
        }
        order.push(OrderItem {
            expr: e,
            desc: o.desc,
        });
    }
    for e in [&proj.skip, &proj.limit].into_iter().flatten() {
        let mut free = Vec::new();
        free_vars_of(e, &mut free);
        if !free.is_empty() {
            return None;
        }
    }
    let order_by_column: Option<Vec<(usize, bool)>> = proj
        .order
        .iter()
        .map(|o| {
            let ix = match &o.expr {
                Expr::Var(v) => columns.iter().position(|c| c == v),
                e => proj.items.iter().position(|it| it.expr == *e),
            }?;
            if matches!(items[ix], ProjItemPlan::Bare) {
                return None;
            }
            Some((ix, o.desc))
        })
        .collect();
    // Two phases — the predicate's reads over the population, the items'
    // over the survivors — pay off only for a NODE source WITH a predicate
    // whose items read a column the predicate never touches: that column
    // is then read over the survivors alone. Otherwise one walk binds
    // both. Measured on the production port: the first cut ran every node
    // source in two phases (a 163k-row predicate-less projection paid a
    // pass that bound nothing), and the second ran them whenever there
    // was a predicate (`WHERE n.userId IS NOT NULL RETURN DISTINCT
    // n.userId` read `userId` twice — presence, then values — on top of
    // `nodeType`: 183 → 275 ms). A relationship source cannot be narrowed
    // to survivors at all.
    // The items a page may read after it (ledger L-2333): see
    // `late_candidates`. What else reads each property is asked of the other
    // items and the ORDER BY rewritten into a scratch set, and of the
    // predicate's own reads; an ORDER BY over an item's alias, or keyed by
    // its column, keeps the item.
    let late_candidates: Vec<(usize, String)> = if kind == Kind::Node && !proj.distinct && proj.limit.is_some() {
        let mut elsewhere = Reads::default();
        let mut candidates = Vec::new();
        for (i, it) in proj.items.iter().enumerate() {
            match &it.expr {
                Expr::Prop(on, p) if matches!(on.as_ref(), Expr::Var(v) if *v == var) => candidates.push((i, p.clone())),
                Expr::Var(v) if *v == var => {}
                e => {
                    rewrite_drawn(e, &var, kind, &mut elsewhere)?;
                }
            }
        }
        let mut ordered_aliases: Vec<String> = Vec::new();
        for o in &proj.order {
            let mut free = Vec::new();
            free_vars_of(&o.expr, &mut free);
            ordered_aliases.extend(free.into_iter().filter(|f| columns.contains(f)));
            if !matches!(&o.expr, Expr::Var(v) if columns.contains(v)) {
                rewrite_drawn(&o.expr, &var, kind, &mut elsewhere)?;
            }
        }
        candidates.retain(|(i, p)| {
            let read_by = |r: &Reads| r.props.contains(p) || r.presence.contains(p);
            !read_by(&pred_reads)
                && !read_by(&elsewhere)
                && !ordered_aliases.contains(&columns[*i])
                && !order_by_column.as_ref().is_some_and(|by| by.iter().any(|(ix, _)| ix == i))
        });
        candidates
    } else {
        Vec::new()
    };
    let two_phase = kind == Kind::Node && pred.is_some() && reads.has_column_beyond(&pred_reads);
    if !two_phase {
        reads.merge(std::mem::take(&mut pred_reads));
    }
    Some(ProjPlan {
        source,
        pred,
        pred_reads,
        reads,
        items,
        columns,
        distinct: proj.distinct,
        order,
        order_by_column,
        two_phase,
        seeks,
        prefixes,
        texts,
        ranges,
        disjunctions,
        skip: proj.skip.clone(),
        limit: proj.limit.clone(),
        late_candidates,
    })
}

/// Bind `probes` for the node `id` by the walk's rule for an id outside its
/// population (ledger L-2326): a far end resolved once (`ends`, from
/// [`resolve_probe_ends`], aligned with `probes`) is probed as a set, any
/// other by its labels.
fn bind_probes_of(
    graph: &Graph,
    probes: &[Probe],
    ends: &ProbeEnds,
    scope: &mut Scope<'_>,
    id: u64,
) -> Result<(), RunError> {
    for (pi, p) in probes.iter().enumerate() {
        let hit = match ends.get(pi) {
            Some(Some(set)) => graph.adjacency_probe_in_set(id, p.dir, &p.types, set).map_err(RunError::Graph)?,
            _ => graph.adjacency_probe_labeled(id, p.dir, &p.types, &p.labels).map_err(RunError::Graph)?,
        };
        scope.bind(&p.local, Value::Bool(hit));
    }
    Ok(())
}

/// Why a seek's rows were read a record at a time with
/// [`Graph::set_sought_rows_from_columns`] on (ledger L-2502): its place in
/// `crate::counters::SOUGHT_ROWS_READ_PER_ID`, whose reasons
/// `SOUGHT_ROWS_READ_PER_ID_REASONS` names in this order.
#[derive(Clone, Copy)]
enum ReadPerId {
    NotCurrent = 0,
    NotAtOneVintage = 1,
    Limit = 2,
    Encrypted = 3,
    Shape = 4,
}

impl ReadPerId {
    /// Count the reason; `None`, the record read for each sought id.
    fn counted(self) -> Option<SoughtColumns> {
        match self {
            ReadPerId::NotCurrent => {
                counted!("interp.columnar sought rows read per id: a column not current");
            }
            ReadPerId::NotAtOneVintage => {
                counted!("interp.columnar sought rows read per id: the columns not at one vintage");
            }
            ReadPerId::Limit => {
                counted!("interp.columnar sought rows read per id: a limit");
            }
            ReadPerId::Encrypted => {
                counted!("interp.columnar sought rows read per id: an encrypted property");
            }
            ReadPerId::Shape => {
                counted!("interp.columnar sought rows read per id: another shape");
            }
        }
        crate::counters::SOUGHT_ROWS_READ_PER_ID[self as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        None
    }
}

/// The sought rows read at once, the first batch and the most (ledger L-2779).
/// The first is small: a LIMIT may be filled by it, and what the records hold
/// is known only then.
const SOUGHT_FIRST: usize = 16;
const SOUGHT_MOST: usize = 256;

/// The bytes a batch of sought rows may hold before the next is halved.
const SOUGHT_BATCH_BYTES: u64 = 8 << 20;

/// A seek's rows read from their records a batch at a time (ledger L-2779).
///
/// Each was a get of its own on the statement's thread, one waiting for the
/// one before: a short list of runs by their status, each with long texts among
/// its properties, read cold took seconds for the few that passed its WHERE. A
/// batch is read in the order of its ids and over the executor
/// ([`Graph::nodes_projected`]), and handed on in the seek's order.
///
/// One row at a time still where the seek found no more than two first batches,
/// in a transaction that has written, whose own writes a batch does not see, and in
/// one that validates what it reads, whose every read is noted as it is made. Such a
/// transaction's rows are read here for a count alone, with every member of the
/// label noted before it (`constant_count_stage`): the lanes that hand on a seek's
/// rows stand aside for it (`run_single`'s `recording`). So either of the two holds
/// its read set without the other, and `d3-l2779-neither-net-notes-a-counted-row`
/// takes both.
///
/// AN AUDITED COLUMN'S READS ARE COUNTED AS THE RECORDS ARE READ, the whole
/// batch's, before a row of it is judged or handed on. A statement that stops
/// inside a batch, at its LIMIT or at an error, has up to 255 values more on the
/// trail than it was handed: too many, never too few. A row the WHERE drops
/// counted before as well, as its value was opened to judge it.
struct SoughtRecords<'a> {
    graph: &'a Graph,
    ids: &'a [u64],
    want: &'a std::collections::BTreeSet<String>,
    /// The rows of the batch in hand, from `ids[from]` on, each taken once.
    rows: Vec<Result<Option<Value>, crate::GraphError>>,
    from: usize,
    /// How many the next batch takes; 0: one row at a time.
    next: usize,
    held: crate::stmt_memory::Charge,
}

impl<'a> SoughtRecords<'a> {
    fn new(graph: &'a Graph, ids: &'a [u64], want: &'a std::collections::BTreeSet<String>) -> SoughtRecords<'a> {
        let singly = ids.len() <= 2 * SOUGHT_FIRST || graph.in_txn_with_writes() || graph.validates_reads();
        SoughtRecords {
            graph,
            ids,
            want,
            rows: Vec::new(),
            from: 0,
            next: if singly { 0 } else { SOUGHT_FIRST },
            held: crate::stmt_memory::Charge::new(),
        }
    }

    /// The node `ids[i]`, asked for `i` by `i` in order.
    fn node(&mut self, i: usize) -> Result<Option<Value>, RunError> {
        if i >= self.from + self.rows.len() && self.next > 0 {
            self.batch(i)?;
        }
        match self.rows.get_mut(i.wrapping_sub(self.from)) {
            Some(row) => std::mem::replace(row, Ok(None)).map_err(RunError::Graph),
            None => self.graph.node_projected(self.ids[i], self.want).map_err(RunError::Graph),
        }
    }

    /// Read the batch from `ids[i]` on. One its statement has no room for is let
    /// go of, and the rows are read one at a time from there: held together
    /// they would refuse a statement that held them one by one.
    fn batch(&mut self, i: usize) -> Result<(), RunError> {
        self.rows = Vec::new();
        self.from = i;
        self.held = crate::stmt_memory::Charge::new();
        let ids = &self.ids[i..self.ids.len().min(i + self.next)];
        let rows = self.graph.nodes_projected(ids, self.want);
        let bytes: u64 = rows.iter().flatten().flatten().map(crate::stmt_memory::value_bytes).sum();
        match self.held.set(bytes) {
            Ok(()) => {}
            Err(RunError::Cancelled) => return Err(RunError::Cancelled),
            Err(_) => {
                counted!("interp.columnar sought rows read one at a time: a batch passed its statement's room");
                self.held = crate::stmt_memory::Charge::new();
                self.next = 0;
                return Ok(());
            }
        }
        counted!("interp.columnar sought rows read a batch at a time");
        self.rows = rows;
        self.next = if bytes > SOUGHT_BATCH_BYTES {
            (self.next / 2).max(1)
        } else {
            (self.next * 2).min(SOUGHT_MOST)
        };
        Ok(())
    }
}

/// A cached value column a seek's rows read, and each distinct sought id's
/// place in it, in id order (ledger L-2502).
type ColumnPlaces = (crate::CachedValues, Vec<Option<usize>>);

/// A seek's rows read from its label's cached columns (ledger L-2502): the
/// columns taken at one vintage, each sought id's place in each, and the
/// label's members as read before the take.
struct SoughtColumns {
    label: String,
    members: crate::MembersView,
    /// The sought ids, in the seek's order.
    ids: Vec<u64>,
    /// Each sought id's place among the distinct ids in order, where the
    /// seek's were not: what the columns' places are indexed by.
    sorted_at: Option<Vec<usize>>,
    /// Each value column read, by property: the column and each distinct
    /// sought id's place in it, in id order; `None` for a property nothing
    /// ever wrote.
    values: Vec<(String, Option<ColumnPlaces>)>,
    /// Each presence-only column read, by property: whether each distinct
    /// sought id, in id order, holds the property; `None` for a property
    /// nothing ever wrote.
    presence: Vec<(String, Option<Vec<bool>>)>,
}

impl SoughtColumns {
    /// The `i`-th sought id's node as a projected get of the properties its
    /// rows read returns it (`Graph::node_projected`): its id, the label and
    /// those properties; for a property read only as present, `true` where
    /// the node holds it. `None` where the id is no longer a member of the
    /// label, as a get finds such a node gone or under another label.
    fn node(&self, graph: &Graph, i: usize) -> Option<Value> {
        let id = self.ids[i];
        if !graph.members_contains(&self.members, id) {
            counted!("interp.columnar sought id no longer a member was left out");
            return None;
        }
        let j = self.sorted_at.as_ref().map_or(i, |at| at[i]);
        let mut props = BTreeMap::new();
        for (name, column) in &self.values {
            if let Some((col, at)) = column {
                if let Some(p) = at[j] {
                    props.insert(name.clone(), col[p].1.clone());
                }
            }
        }
        for (name, held) in &self.presence {
            if held.as_ref().is_some_and(|h| h[j]) {
                props.insert(name.clone(), Value::Bool(true));
            }
        }
        Some(crate::materialise::node(id, vec![self.label.clone()], props))
    }
}

/// The rows of a seek's `ids` read from its one label's cached property
/// columns (ledger L-2502), or `None`: a projected record read for each, the
/// reason counted (`ReadPerId`).
///
/// A record read costs a block-index search, a decrypt at rest and a decode,
/// about 3.4 us a row; a thousand sought rows listed in 3.5 ms where the walk
/// over the same label's cached columns took 1.9. Taken where the ids come
/// from one label, no read set binds a pattern, a degree, a label or a type,
/// no transaction's own writes are buffered on the thread, the statement has
/// no LIMIT without an ORDER BY (which reads only the records it needs,
/// newest first, fix 114), no property read is encrypted, and every column
/// the rows read is current (`Graph::prop_columns_current`). The label's
/// members are read next, then the columns taken at one vintage
/// (`Graph::prop_columns_at_one_vintage`), handles only; each column is then
/// restricted to the ids outside the cache's lock (`places_of`). A row is
/// read for a sought id still a member, its values all of one vintage, and
/// the caller judges it by the statement's predicate as it judges a record:
/// a node that left the range since the seek is dropped, and one that entered
/// it is not among the ids, as before.
fn sought_rows_from_columns(
    graph: &Graph,
    source: &Source,
    read_sets: &[&Reads],
    ids: &[u64],
    limited: bool,
) -> Result<Option<SoughtColumns>, RunError> {
    if !graph.sought_rows_from_columns_enabled() {
        return Ok(None);
    }
    let label = match source {
        Source::Nodes { labels, any_of } if labels.len() == 1 && any_of.is_empty() => labels[0].clone(),
        _ => return Ok(ReadPerId::Shape.counted()),
    };
    let plain = read_sets
        .iter()
        .all(|r| r.probes.is_empty() && r.degrees.is_empty() && r.labels.is_empty() && !r.type_read);
    if !plain || graph.in_txn_with_writes() {
        return Ok(ReadPerId::Shape.counted());
    }
    if limited {
        return Ok(ReadPerId::Limit.counted());
    }
    let mut values: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for r in read_sets {
        values.extend(r.props.iter().cloned());
    }
    let mut presence: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for r in read_sets {
        presence.extend(r.presence.iter().filter(|p| !values.contains(*p)).cloned());
    }
    let values: Vec<String> = values.into_iter().collect();
    let presence: Vec<String> = presence.into_iter().collect();
    if values.iter().chain(&presence).any(|p| graph.is_encrypted_property(p)) {
        return Ok(ReadPerId::Encrypted.counted());
    }
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    crate::sought_columns_seam(graph, crate::SoughtColumnsAt::Sought);
    if !graph.prop_columns_current(&label, &values, &presence) {
        return Ok(ReadPerId::NotCurrent.counted());
    }
    let members = graph.members_all(std::slice::from_ref(&label)).map_err(RunError::Graph)?;
    let Some(taken) = graph.prop_columns_at_one_vintage(&label, &values, &presence) else {
        return Ok(ReadPerId::NotAtOneVintage.counted());
    };
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    crate::sought_columns_seam(graph, crate::SoughtColumnsAt::Taken);
    // The columns are restricted to the distinct ids in order; a seek's ids
    // out of order (an IN list's values, a union) are placed through them.
    let (sorted, sorted_at) = if ids.windows(2).all(|w| w[0] < w[1]) {
        (std::borrow::Cow::Borrowed(ids), None)
    } else {
        let mut sorted = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let at = ids.iter().map(|id| sorted.partition_point(|s| s < id)).collect();
        (std::borrow::Cow::Owned(sorted), Some(at))
    };
    let values = values
        .into_iter()
        .zip(taken.values)
        .map(|(name, col)| {
            let column = col.map(|c| {
                let at = places_of(&c[..], |e| e.0, &sorted);
                (c, at)
            });
            (name, column)
        })
        .collect();
    let presence = presence
        .into_iter()
        .zip(taken.presence)
        .map(|(name, col)| (name, col.map(|c| places_of(&c[..], |id| *id, &sorted).iter().map(Option::is_some).collect())))
        .collect();
    counted!("interp.columnar sought rows read from the cached columns");
    crate::counters::SOUGHT_ROWS_FROM_COLUMNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(Some(SoughtColumns {
        label,
        members,
        ids: ids.to_vec(),
        sorted_at,
        values,
        presence,
    }))
}

/// Where each of `ids` (ascending) sits in `col` (ascending by `key`), `None`
/// where it does not (ledger L-2502): by a merge across the entries the ids
/// span, or by a galloping search for each from the place of the one before,
/// whichever takes fewer steps, the span's entries and the ids against the
/// ids times the column's depth. A few ids spread over a wide label cost
/// their searches, never the label.
fn places_of<T>(col: &[T], key: impl Fn(&T) -> u64, ids: &[u64]) -> Vec<Option<usize>> {
    let (Some(&first), Some(&last)) = (ids.first(), ids.last()) else {
        return Vec::new();
    };
    let lo = col.partition_point(|e| key(e) < first);
    let hi = col.partition_point(|e| key(e) <= last);
    let depth = (usize::BITS - col.len().leading_zeros()) as usize;
    if (hi - lo).saturating_add(ids.len()) <= ids.len().saturating_mul(depth.max(1)) {
        counted!("interp.columnar sought columns restricted by a merge");
        places_by_merge(&col[..hi], &key, ids, lo)
    } else {
        counted!("interp.columnar sought columns restricted by a galloping search");
        places_by_search(&col[..hi], &key, ids, lo)
    }
}

/// [`places_of`] by a merge from `lo`.
fn places_by_merge<T>(col: &[T], key: &impl Fn(&T) -> u64, ids: &[u64], lo: usize) -> Vec<Option<usize>> {
    let mut c = lo;
    ids.iter()
        .map(|&id| {
            while c < col.len() && key(&col[c]) < id {
                c += 1;
            }
            (c < col.len() && key(&col[c]) == id).then_some(c)
        })
        .collect()
}

/// [`places_of`] by a galloping search for each id from the place of the one
/// before, starting at `lo`: past 1, 2, 4, ... entries until one that is not
/// under the id, then a binary search of that last stride. An id `gap`
/// entries on costs about twice log2(gap) steps, each near the one before. A
/// binary search of the whole rest of the column took fewer steps, but its
/// first ones were far apart, and in a column larger than the processor's
/// cache each missed it.
fn places_by_search<T>(col: &[T], key: &impl Fn(&T) -> u64, ids: &[u64], lo: usize) -> Vec<Option<usize>> {
    let mut c = lo;
    ids.iter()
        .map(|&id| {
            let rest = &col[c..];
            // Every entry of rest[..under] is under the id; rest[end - 1] is
            // not, or `end` is past the column.
            let (mut under, mut end) = (0usize, 1usize);
            while end <= rest.len() && key(&rest[end - 1]) < id {
                under = end;
                end = end.saturating_mul(2);
            }
            let end = end.min(rest.len());
            c += under + rest[under..end].partition_point(|e| key(e) < id);
            (c < col.len() && key(&col[c]) == id).then_some(c)
        })
        .collect()
}

/// Bind the items' locals for one survivor from a projected node get —
/// the fallback when the survivors' span is too wide for a column read,
/// and the sought path. Probes and degrees are not bound here: the sought
/// path binds probes after it ([`bind_probes_of`]), and a plan that reads
/// a degree, or the fallback a probe, declines.
fn bind_from_projected(reads: &Reads, scope: &mut Scope<'_>, node: Option<&Value>) {
    let (labels, props): (&[String], Option<&BTreeMap<String, Value>>) = match node {
        Some(Value::Node { labels, props, .. }) => (labels, Some(props)),
        _ => (&[], None),
    };
    if reads.id_read {
        let id = match node {
            Some(Value::Node { id, .. }) => Value::Int(*id as i64),
            _ => Value::Null,
        };
        scope.bind(&local_for_id(&reads.tag), id);
    }
    for p in &reads.props {
        let v = props.and_then(|m| m.get(p)).cloned().unwrap_or(Value::Null);
        scope.bind(&local_for_prop(&reads.tag, p), v);
    }
    for p in reads.presence_only() {
        let present = props.is_some_and(|m| m.contains_key(&p));
        scope.bind(
            &local_for_prop(&reads.tag, &p),
            if present {
                Value::Bool(true)
            } else {
                Value::Null
            },
        );
    }
    for l in &reads.labels {
        scope.bind(
            &local_for_label(&reads.tag, l),
            Value::Bool(labels.contains(l)),
        );
    }
}

/// Evaluate the items (and the key vector when the order is not by
/// column) for one bound survivor, pushing the row with its id trailing.
/// Fix 94: the walk column a `RETURN DISTINCT n.p` (one item, no ORDER
/// BY) projects — `Some(column index)` — or `None` for any other shape.
/// `MATCH (n:Alder {nodeType: 'email'}) WHERE n.userId IS NOT NULL
/// RETURN DISTINCT n.userId AS userId` bound, evaluated, boxed into a row
/// and canonically re-keyed every one of 18,373 survivors to keep two
/// values (12.4 ms against Neo4j's 6.9 on the mirror); the column holds
/// the values already, in the survivors' order.
fn distinct_column_item(plan: &ProjPlan, walk: &Walk) -> Option<usize> {
    if !plan.distinct || !plan.order.is_empty() || plan.items.len() != 1 {
        return None;
    }
    let ProjItemPlan::Expr(Expr::Var(local)) = &plan.items[0] else {
        return None;
    };
    if walk.columns.len() != plan.reads.props.len() {
        return None;
    }
    plan.reads
        .props
        .iter()
        .position(|p| local_for_prop(&plan.reads.tag, p) == *local)
}

/// Fix 126: every projected item is a plain COLUMN LOCAL, so the answer is
/// the walk's columns transposed and nothing else — no `Scope`, no per-member
/// `bind`, no expression evaluation per item.
///
/// `MATCH (p:Person) RETURN p.id AS id, p.firstName AS name LIMIT 5000` spent
/// its whole per-member loop clearing a scope, binding two locals into it, and
/// evaluating two `Expr::Var` lookups back out — five thousand times, to move
/// two values it already had in hand.
///
/// Declines on anything that needs the scope: a bare `n`, DISTINCT, an ORDER
/// BY whose keys are not already the projected columns, a type or id read, a
/// probe, a degree, a presence or label test, or an expression that is not a
/// bare column local. Also declines when two items name the SAME column,
/// because the emit TAKES each value out of the column exactly as `bind` does
/// and the second reader would see the `Null` left behind.
fn all_column_items(plan: &ProjPlan, walk: &Walk) -> Option<Vec<usize>> {
    if plan.distinct || !plan.order.is_empty() || plan.items.is_empty() {
        return None;
    }
    if plan.reads.type_read || plan.reads.id_read {
        return None;
    }
    if !walk.presence.is_empty() || !walk.label_members.is_empty() || !walk.degrees.is_empty() {
        return None;
    }
    if walk.columns.len() != plan.reads.props.len() {
        return None;
    }
    let mut cis: Vec<usize> = Vec::with_capacity(plan.items.len());
    for it in &plan.items {
        let ProjItemPlan::Expr(Expr::Var(local)) = it else {
            return None;
        };
        let ci = plan
            .reads
            .props
            .iter()
            .position(|p| local_for_prop(&plan.reads.tag, p) == *local)?;
        if cis.contains(&ci) {
            return None; // the same column twice: the second read would be Null
        }
        cis.push(ci);
    }
    Some(cis)
}

/// Fix 126's emit: one row per id, each column's value taken at its own
/// cursor, then the trailing id `project_row` appends. Byte-for-byte the rows
/// the per-member loop built.
fn emit_column_rows(
    walk: &mut Walk,
    cis: &[usize],
    ids: impl Iterator<Item = u64>,
    rows: &mut Vec<Vec<Value>>,
    keys: &mut Vec<Vec<Value>>,
) {
    for id in ids {
        let mut out = Vec::with_capacity(cis.len() + 1);
        for &ci in cis {
            let col = &mut walk.columns[ci];
            let cur = &mut walk.cursors[ci];
            let entries = col.entries();
            while *cur < entries.len() && entries[*cur].0 < id {
                *cur += 1;
            }
            // TAKEN from a column the walk owns, cloned from a view — the
            // same trade `Walk::bind_named` makes, and the reason `all_column_items`
            // refuses to serve one column twice.
            out.push(if *cur < entries.len() && entries[*cur].0 == id {
                col.take_or_clone(*cur)
            } else {
                Value::Null
            });
        }
        out.push(Value::Int(id as i64));
        rows.push(out);
        keys.push(Vec::new());
    }
}

/// Fix 94: the distinct values of the walk's column `ci` over its members,
/// first occurrence first, each as the row the per-member loop would have
/// built (the value, then the trailing id placeholder) with an empty order
/// key. A member with no entry reads Null; every Null is one value, as
/// DISTINCT has it; a string dedups by its text, anything else by the same
/// canonical key the row-wise dedup uses.
fn dedup_one_column(
    walk: &Walk,
    ci: usize,
    ids: impl Iterator<Item = u64>,
    rows: &mut Vec<Vec<Value>>,
    keys: &mut Vec<Vec<Value>>,
) {
    let col = walk.columns[ci].entries();
    let mut cur = walk.cursors[ci];
    let mut seen_str: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut seen_other: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
    let mut seen_null = false;
    let mut nonce = 0u64;
    for id in ids {
        while cur < col.len() && col[cur].0 < id {
            cur += 1;
        }
        let v = if cur < col.len() && col[cur].0 == id {
            &col[cur].1
        } else {
            &Value::Null
        };
        let fresh = match v {
            Value::Null => !std::mem::replace(&mut seen_null, true),
            Value::Str(s) => seen_str.insert(s.as_str()),
            other => seen_other.insert(agg_key_of(std::slice::from_ref(other), &mut nonce)),
        };
        if fresh {
            rows.push(vec![v.clone(), Value::Int(id as i64)]);
            keys.push(Vec::new());
        }
    }
}

fn project_row(
    plan: &ProjPlan,
    scope: &mut Scope<'_>,
    id: u64,
    rows: &mut Vec<Vec<Value>>,
    keys: &mut Vec<Vec<Value>>,
) -> Result<(), RunError> {
    let mut out = Vec::with_capacity(plan.items.len() + 1);
    // What the items of one row make is held together until the row is whole
    // and charged as one (`hold_projected`): forty lists of a row, each far
    // under the share, stood past it ten times over first. A property or a
    // name makes nothing, and is most of what is read here.
    let mut made = crate::stmt_memory::Made::default();
    for it in &plan.items {
        out.push(match it {
            ProjItemPlan::Expr(e @ (Expr::Prop(..) | Expr::Var(_))) => eval_with(e, scope, None).map_err(RunError::Eval)?,
            ProjItemPlan::Expr(e) => made.keep(|| eval_with(e, scope, None).map_err(RunError::Eval))?,
            ProjItemPlan::Bare | ProjItemPlan::Late(_) => Value::Null,
        });
    }
    let mut k = Vec::new();
    if plan.order_by_column.is_none() && !plan.order.is_empty() {
        for (c, v) in plan.columns.iter().zip(&out) {
            scope.bind(c, v.clone());
        }
        k.reserve(plan.order.len());
        for o in &plan.order {
            k.push(eval_with(&o.expr, scope, None).map_err(RunError::Eval)?);
        }
    }
    out.push(Value::Int(id as i64));
    rows.push(out);
    keys.push(k);
    Ok(())
}

/// Rows an ORDER BY with a LIMIT holds at the least before it keeps its best
/// ([`hold_projected`]): so a sort of the rows held is paid once in so many.
const TOP_ROWS_AT_LEAST: usize = 1024;

/// Charge the projected rows to the statement's meter ([`held_check`]),
/// keeping first, under an ORDER BY with a LIMIT of `top` rows (its skip
/// and limit), the best `top` of them once twice that are held.
///
/// The projection held every row that passed its filter and ordered them
/// only once the scan had ended, to keep `top` (ledger L-2094): `MATCH
/// (s:Brook) WHERE … RETURN s.chestnutBark, s.title, s.summary ORDER BY
/// s.acornHue DESC LIMIT 20` held every story's title and summary. The
/// rows kept are those the sort at the end keeps, in the order it puts them:
/// a row ties with an earlier one as it arrived after it, and the best of
/// each prefix holds the best of the whole.
fn hold_projected(
    graph: &Graph,
    held: &mut crate::stmt_memory::Charge,
    plan: &ProjPlan,
    top: Option<usize>,
    rows: &mut Vec<Vec<Value>>,
    keys: &mut Vec<Vec<Value>>,
) -> Result<(), RunError> {
    if let Some(cap) = top {
        if rows.len() >= cap.saturating_mul(2).max(TOP_ROWS_AT_LEAST) && keys.len() == rows.len() {
            let order = match &plan.order_by_column {
                Some(by_col) if !by_col.is_empty() => sorted_indices_by_column(by_col, rows),
                _ => sorted_indices(&plan.order, keys),
            };
            let kept: Vec<usize> = order.into_iter().take(cap).collect();
            let kept_rows: Vec<Vec<Value>> = kept.iter().map(|&i| std::mem::take(&mut rows[i])).collect();
            let kept_keys: Vec<Vec<Value>> = kept.iter().map(|&i| std::mem::take(&mut keys[i])).collect();
            *rows = kept_rows;
            *keys = kept_keys;
            counted!("interp.columnar projection kept its best rows of an ORDER BY with a LIMIT");
        }
    }
    held_check(graph, held, rows.len(), || rows.last().map_or(0, |r| crate::stmt_memory::values_bytes(r)))
}

/// Members the first window of a streamed capped filter reads
/// ([`stream_capped_filter`]): what they hold sizes every window after.
const STREAM_FIRST_WINDOW: usize = 16;

/// What one window of a streamed capped filter's columns holds, about: each
/// window after the first is sized to it from what the window before held a
/// member.
const STREAM_WINDOW_BYTES: u64 = 2 << 20;

/// What a capped filter's columns may hold, read whole, before it streams
/// them, when the property-column cache keeps nothing.
const STREAM_ABOVE_UNCACHED: u64 = 64 << 20;

/// What a walk's value and presence columns hold that it charges: a view of
/// the cache's column none ([`WalkColumn::held_bytes`]).
fn walk_bytes(walk: &Walk) -> u64 {
    let presence = walk.presence.iter().fold(0u64, |a, (_, ids, _)| a.saturating_add(ids.len() as u64 * 8));
    walk.columns.iter().fold(presence, |a, c| a.saturating_add(c.held_bytes()))
}

/// A LIMIT over a filter whose columns are wide, STREAMED a window of
/// members at a time (ledger L-2126): each window's columns read, its
/// members judged and projected, and the window let go of before the next,
/// stopping at the limit. `None` leaves the statement to the whole-label
/// walk: no limit, no predicate, a relationship source, a probe or degree
/// to resolve over the population, columns the property-column cache holds,
/// or columns narrow enough to read whole.
///
/// The whole-label walk read the predicate's columns over every member
/// before judging one: on a loaded server (2026-11-04) `MATCH (e:Bramble)
/// WHERE e.status IN $live AND any(n IN $needles WHERE coalesce(e.context,
/// '') CONTAINS n OR coalesce(e.results, '') CONTAINS n) RETURN … LIMIT 1`
/// was refused holding 3.5 to 3.6 GB of text a pipelined scan holds one
/// record of. Wide is judged from the first window: when the columns read
/// whole would hold more than the property-column cache keeps, a whole read
/// buys no later statement anything, and when they would pass the
/// statement's share it cannot be held at all. The windows visit the
/// members in the whole walk's order (fix 82's chunks), so the rows found
/// are the ones it finds, and they come back in id order as its do.
///
/// THE CONJUNCTS THAT READ NO WIDE COLUMN ARE JUDGED FIRST (ledger L-2299):
/// a chunk's members that a narrow conjunct is False of are dropped from
/// those conjuncts' own columns ([`narrow_first`]), and the windows read
/// the wide columns for the members left. From the first chunk where the
/// cache holds those columns current, and from the second otherwise, once
/// a chunk has not filled the limit. An application's weakness
/// projector asks for the CVEs whose JSON of weaknesses is newer than its
/// projection, and where all are projected the stream read every member's
/// kilobytes of JSON to learn, from two integers, that none was wanted. The
/// rows found are the same and in the same order: a member dropped there is
/// one the full WHERE drops, and the chunks are visited as they were.
#[allow(clippy::too_many_arguments)]
fn stream_capped_filter(
    graph: &Graph,
    plan: &ProjPlan,
    reads: &Reads,
    two_phase: bool,
    cap: Option<usize>,
    top_rows: Option<usize>,
    scope: &mut Scope<'_>,
    rows: &mut Vec<Vec<Value>>,
    keys: &mut Vec<Vec<Value>>,
    held: &mut crate::stmt_memory::Charge,
) -> Result<Option<(Vec<u64>, usize)>, RunError> {
    let (Some(cap), Some(pred)) = (cap, &plan.pred) else {
        return Ok(None);
    };
    let Source::Nodes { labels, any_of } = &plan.source else {
        return Ok(None);
    };
    if !reads.probes.is_empty() || !reads.degrees.is_empty() || reads.props.is_empty() {
        return Ok(None);
    }
    if labels.len() == 1
        && any_of.is_empty()
        && graph.prop_columns_current(&labels[0], &reads.props, &reads.presence_only())
    {
        return Ok(None);
    }
    let members = if any_of.is_empty() {
        graph.members_all(labels)
    } else {
        graph.members_any(any_of)
    }
    .map_err(RunError::Graph)?
    .to_arc_vec();
    let n = members.len();
    if n <= STREAM_FIRST_WINDOW.saturating_mul(2) {
        return Ok(None);
    }
    let both_ends = scan_from_both_ends(n, Some(cap), true);
    let first_chunk = if both_ends { n.div_ceil(PRED_CHUNK) - 1 } else { 0 };
    let window_of = |at: usize, len: usize, end: usize| -> std::sync::Arc<Vec<u64>> {
        std::sync::Arc::new(members[at..end.min(at.saturating_add(len))].to_vec())
    };
    let first_end = n.min((first_chunk + 1) * PRED_CHUNK);
    let Some(first) = load_walk_exact(
        graph,
        &plan.source,
        reads,
        Some(window_of(first_chunk * PRED_CHUNK, STREAM_FIRST_WINDOW, first_end)),
        None,
        vec![None; reads.probes.len()],
    )?
    else {
        return Ok(None);
    };
    let per_member = walk_bytes(&first) / (first.members.len().max(1) as u64);
    if !too_wide_to_read_whole(graph, held, per_member.saturating_mul(n as u64)) {
        return Ok(None);
    }
    counted!("interp.columnar projection streamed its capped filter a window at a time");
    // What each value column holds a member, from the first window: which
    // of them are narrow is asked of it (`narrow_conjuncts`).
    let widths: Vec<u64> = {
        let len = first.members.len().max(1) as u64;
        first.columns.iter().map(|col| col.held_bytes() / len).collect()
    };
    // None where the predicate raises behind a False: a member they drop is asked
    // nothing else, and what the statement is refused for would not be met.
    let mut offered = narrow_conjuncts(graph, held, pred, reads, &widths, n)
        .filter(|_| !crate::vectorized::raises_behind_a_false(pred, scope));
    // WHEN THEY ARE JUDGED FIRST. Columns the property-column cache holds
    // current cost this statement nothing, and the narrow conjuncts are
    // judged from them from the first chunk: the projector's poll, once one
    // asking has kept them, reads the wide column for what they leave and
    // no more. Columns it does not hold are read whole only once a chunk
    // has not filled the limit: a limit its first chunk fills has read no
    // column whole, as before, and one it does not fill has shown the
    // filter rejects most of what it reads.
    let from_the_start = match (&offered, labels.as_slice()) {
        (Some((_, narrow)), [label]) if any_of.is_empty() => {
            graph.prop_columns_current(label, &narrow.props, &narrow.presence_only())
        }
        _ => false,
    };
    let mut narrow: Option<NarrowFirst<'_>> = None;
    let mut survivors: Vec<u64> = Vec::new();
    let mut window = STREAM_FIRST_WINDOW;
    let mut first = Some(first);
    let mut done = false;
    for (turn, c) in scan_chunk_order(n, Some(cap), true).into_iter().enumerate() {
        let (lo, hi) = (c * PRED_CHUNK, n.min((c + 1) * PRED_CHUNK));
        if turn == usize::from(!from_the_start) {
            if let Some((conjuncts, narrow_reads)) = offered.take() {
                narrow = narrow_first(graph, &plan.source, conjuncts, narrow_reads, &members)?;
                if narrow.is_some() {
                    // The first window was read for members the narrow
                    // conjuncts have not judged: let go of, unread.
                    first = None;
                }
            }
        }
        let left = match narrow.as_mut() {
            Some(narrow) => Some(narrow.left_of(graph, &members, lo, hi, scope)?),
            None => None,
        };
        let population: &[u64] = left.as_deref().unwrap_or(&members[lo..hi]);
        let (mut at, end) = (0, population.len());
        while at < end && !done {
            let mut walk = match first.take() {
                Some(w) => w,
                None => match load_walk_exact(
                    graph,
                    &plan.source,
                    reads,
                    Some(std::sync::Arc::new(population[at..end.min(at.saturating_add(window))].to_vec())),
                    None,
                    vec![None; reads.probes.len()],
                )? {
                    Some(w) => w,
                    None => return Err(RunError::Semantic("a window of a streamed filter declined its read".into())),
                },
            };
            let len = walk.members.len().max(1);
            // Sized before the binds, which move the values out.
            let per = (walk_bytes(&walk) / len as u64).max(1);
            // Named once a window (ledger L-2673). The scope is cleared for
            // each row: `project_row` binds the row's columns into it.
            let names = walk.locals_for(reads);
            for mi in 0..walk.members.len() {
                let id = walk.members[mi];
                scope.locals.clear();
                walk.bind_named(graph, reads, &names, scope, mi, id)?;
                let v = eval_with(pred, scope, None).map_err(RunError::Eval)?;
                match v.truth() {
                    Some(Truth::True) => {}
                    Some(_) => continue,
                    None => {
                        return Err(RunError::Semantic(format!("WHERE takes a boolean, got {}", v.type_name())));
                    }
                }
                if two_phase {
                    survivors.push(id);
                    done = survivors.len() >= cap;
                } else {
                    project_row(plan, scope, id, rows, keys)?;
                    hold_projected(graph, held, plan, top_rows, rows, keys)?;
                    done = rows.len() >= cap;
                }
                if done {
                    counted!("interp.columnar projection stopped at the limit");
                    break;
                }
            }
            at += len;
            // The next window sized from what this one held a member, and
            // this one's columns let go of before it is read.
            window = usize::try_from(STREAM_WINDOW_BYTES / per).unwrap_or(PRED_CHUNK).clamp(1, PRED_CHUNK);
            drop(walk);
        }
        if done {
            break;
        }
    }
    if both_ends {
        survivors.sort_unstable();
        sort_rows_by_trailing_id(rows, keys);
    }
    Ok(Some((survivors, n)))
}

/// The conjuncts of a streamed capped filter that read no wide column by
/// value, the reads that bind them, and their columns over the label whole
/// ([`narrow_first`], ledger L-2299): aligned to the label's members where
/// the property-column cache serves them, and as a walk of them otherwise.
struct NarrowFirst<'p> {
    conjuncts: Vec<&'p Expr>,
    reads: Reads,
    /// The columns aligned to the members: the conjuncts are judged a
    /// column at a time, as a filter over narrow columns alone is.
    columns: Option<AlignedColumns>,
    /// Their walk, where the cache serves no aligned columns (a source of
    /// several labels, a cache that keeps nothing): judged a member at a
    /// time, under its locals' names, made once for its every chunk (ledger
    /// L-2673).
    walk: Option<(Walk, WalkLocals)>,
}

impl NarrowFirst<'_> {
    /// The members at `lo..end` of the population that no narrow conjunct
    /// is False of, in the population's order.
    ///
    /// A member is dropped ONLY where a conjunct is False of it: the AND
    /// drops such a row whatever its other operands are, and whatever they
    /// raise of a value (ledger L-2251), so the full WHERE would have
    /// dropped it. One a conjunct is unknown of, or raises for, is kept:
    /// the full WHERE judges it over the window's columns, and answers or
    /// refuses as it always did. A conjunct the column evaluator declines
    /// for a chunk judges none of that chunk's members.
    fn left_of(
        &mut self,
        graph: &Graph,
        members: &[u64],
        lo: usize,
        end: usize,
        scope: &mut Scope<'_>,
    ) -> Result<Vec<u64>, RunError> {
        if lo >= end {
            return Ok(Vec::new());
        }
        scope.locals.clear();
        if let Some(columns) = &self.columns {
            let (view, n) = (columns.view(lo, end), end - lo);
            let mut dropped = vec![false; n];
            for conjunct in &self.conjuncts {
                let Some(answers) = crate::vectorized::eval_column(conjunct, "", n, &view, scope) else {
                    continue;
                };
                for (at, answer) in answers.iter().enumerate() {
                    if matches!(answer.truth(), Some(Truth::False)) {
                        dropped[at] = true;
                    }
                }
            }
            return Ok(members[lo..end].iter().zip(dropped).filter(|(_, d)| !d).map(|(id, _)| *id).collect());
        }
        let Some((walk, names)) = self.walk.as_mut() else {
            return Ok(members[lo..end].to_vec());
        };
        let mut left = Vec::new();
        // The chunks are visited from both ends: the cursors are placed at
        // each chunk's first member (fix 109).
        walk.seek_cursors(walk.members[lo]);
        // Kept from row to row: the conjuncts bind nothing into the scope, and
        // each bind rebinds every local of the walk's.
        let mut walk_slots = 0;
        for mi in lo..end {
            let id = walk.members[mi];
            scope.locals.truncate(walk_slots);
            walk.bind_named(graph, &self.reads, names, scope, mi, id)?;
            walk_slots = scope.locals.len();
            let dropped = self
                .conjuncts
                .iter()
                .any(|c| matches!(eval_with(c, scope, None).map(|v| v.truth()), Ok(Some(Truth::False))));
            if !dropped {
                left.push(id);
            }
        }
        Ok(left)
    }
}

/// Whether `e` reads `local` anywhere but as the operand of an `IS [NOT]
/// NULL`: for its value, that is, and not only for its presence.
fn reads_its_value(e: &Expr, local: &str) -> bool {
    match e {
        Expr::IsNull { of, .. } if matches!(of.as_ref(), Expr::Var(v) if v == local) => false,
        Expr::Var(v) => v == local,
        _ => {
            let mut found = false;
            crate::interp::for_each_child(e, &mut |c| found = found || reads_its_value(c, local));
            found
        }
    }
}

/// The most the values of one column copied for one batch may hold on the heap,
/// 16 MiB: four thousand texts of four kilobytes. Past it the batch is judged a
/// member at a time, which copies one value of each column.
const BATCH_COPIES_AT_MOST: u64 = 16 << 20;

/// A predicate a walk's members are judged by a batch at a time, over the walk's
/// own columns: the first condition of every member, each later one of those the
/// ones before it left, with only the columns it reads lined up for them.
///
/// WHERE. A walk whose members no cached column was lined up with: a column read
/// for the statement, or one the cache holds and could not serve a moment
/// before. Judged one at a time each member has every column's value copied and
/// EVERY condition asked, since an AND asks both its sides (it is to see whether
/// the other raises).
///
/// THE ANSWER IS THE ONE-AT-A-TIME ROAD'S. The conditions are asked by
/// `vectorized::judged_in_stages`, as over cached columns: a batch in which one
/// raises, or gives no boolean, for a member no condition answered False for is
/// not judged here, and its members are asked one at a time, which raises or
/// doesn't. An error of a value behind a False is hidden there as well. What no
/// False hides (a parameter that was not given, a literal that is no boolean, a
/// function there is none of) is of the statement and not of a member: each
/// condition is asked once of a member that holds nothing, and where one can't be
/// answered no batch is judged ([`Batched::of`]).
///
/// Switched by `Graph::set_judged_by_batches`, and by that of the conditions'
/// stages (`Graph::set_staged_conjuncts`), which judging over cached columns has.
struct Batched<'p> {
    stages: Vec<&'p Expr>,
}

impl<'p> Batched<'p> {
    /// `pred`'s, over a walk that binds `reads` under `names`; `None` where the
    /// walk binds what is no column, or a condition is one no column evaluates.
    fn of(graph: &Graph, pred: &'p Expr, reads: &Reads, names: &WalkLocals, scope: &Scope<'_>) -> Option<Batched<'p>> {
        let columns_alone = reads.labels.is_empty()
            && reads.probes.is_empty()
            && reads.degrees.is_empty()
            && !reads.type_read
            && !reads.id_read;
        if !graph.judged_by_batches_enabled() {
            return None;
        }
        let given = crate::vectorized::parameters_given(pred, scope.params);
        if !graph.staged_conjuncts_enabled() || !columns_alone || !given {
            return None;
        }
        let stages = crate::vectorized::conjuncts_in_stages(pred);
        let nothing = [Value::Null];
        let view: crate::vectorized::ColView<'_> =
            names.props.iter().chain(&names.presence).map(|name| (name.clone(), &nothing[..])).collect();
        let answered = |condition: &&Expr| {
            crate::vectorized::eval_column(condition, "", 1, &view, scope).is_some_and(|v| v.iter().all(|v| v.truth().is_some()))
        };
        stages.iter().all(answered).then_some(Batched { stages })
    }

    /// The members at `lo..hi` of `walk` the predicate holds for, by position,
    /// ascending; `None` where they are to be asked one at a time.
    fn hits(&self, walk: &Walk, names: &WalkLocals, lo: usize, hi: usize, scope: &Scope<'_>) -> Option<Vec<usize>> {
        let hits = crate::vectorized::judged_in_stages(&self.stages, hi - lo, &mut |condition, alive| {
            let mut reads = Vec::new();
            free_vars_of(condition, &mut reads);
            // Charged to the statement; past its room its members are asked one
            // at a time, which copies one value of each column.
            let mut held = crate::stmt_memory::Charge::new();
            let mut columns: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for name in reads {
                let column = walk.lined_up(names, &name, lo..hi, alive)?;
                if held.counting() && !held.hold_for_a_memo(crate::stmt_memory::values_bytes(&column)) {
                    return None;
                }
                columns.insert(name, column);
            }
            let view = crate::vectorized::view(&columns);
            let n = alive.map_or(hi - lo, <[usize]>::len);
            let answers = crate::vectorized::eval_column(condition, "", n, &view, scope)?;
            Some(crate::vectorized::truths(&answers))
        })?;
        counted!("interp.columnar walk judged a batch of its members");
        Some(hits.into_iter().map(|at| lo + at).collect())
    }
}

/// The conjuncts of `pred` that read no wide column by value, and the reads
/// that bind them; `None` where there is none.
///
/// `widths` is what each value column of `reads` holds a member, from the
/// stream's first window. A column is NARROW where it and the narrower
/// ones, read whole, would not have made the statement stream
/// ([`too_wide_to_read_whole`]): columns the whole-label walk reads whole
/// and the property-column cache keeps. A conjunct is narrow where every
/// property it reads the value of is; a property it only tests for presence
/// costs its keys, whatever its values hold, and labels and the id cost
/// nothing.
fn narrow_conjuncts<'p>(
    graph: &Graph,
    held: &crate::stmt_memory::Charge,
    pred: &'p Expr,
    reads: &Reads,
    widths: &[u64],
    n: usize,
) -> Option<(Vec<&'p Expr>, Reads)> {
    let mut by_width: Vec<(u64, usize)> = widths.iter().copied().zip(0..).collect();
    by_width.sort_unstable();
    let mut narrow_props: Vec<&str> = Vec::new();
    let mut together = 0u64;
    for (per_member, ci) in by_width {
        together = together.saturating_add(per_member);
        if too_wide_to_read_whole(graph, held, together.saturating_mul(n as u64)) {
            break;
        }
        narrow_props.push(reads.props.get(ci)?);
    }
    let mut narrow = Reads {
        tag: reads.tag.clone(),
        id_read: reads.id_read,
        labels: reads.labels.clone(),
        ..Reads::default()
    };
    let mut taken: Vec<&Expr> = Vec::new();
    'conjunct: for conjunct in pred.conjuncts() {
        let mut free = Vec::new();
        crate::interp::free_vars_of(conjunct, &mut free);
        let (mut values, mut tested): (Vec<&String>, Vec<&String>) = (Vec::new(), Vec::new());
        for p in reads.props.iter().chain(reads.presence.iter()) {
            let local = local_for_prop(&reads.tag, p);
            if !free.contains(&local) {
                continue;
            }
            if !reads_its_value(conjunct, &local) {
                tested.push(p);
            } else if narrow_props.contains(&p.as_str()) {
                values.push(p);
            } else {
                continue 'conjunct;
            }
        }
        values.into_iter().for_each(|p| narrow.note_prop(p));
        tested.into_iter().for_each(|p| narrow.note_presence(p));
        taken.push(conjunct);
    }
    (!taken.is_empty()).then_some((taken, narrow))
}

/// A streamed capped filter's narrow conjuncts with their columns over the
/// label whole (ledger L-2299), or `None`: their read declined, or it
/// walked another population than `members`.
///
/// Where the property-column cache serves the columns aligned to the
/// members, they are taken from it and nothing is read. Otherwise they are
/// read by the whole-label walk's own read, which keeps them in the cache
/// as a statement that read only them would, and are then taken from it
/// aligned; a source the cache serves no aligned columns for (several
/// labels) is judged from the walk itself.
fn narrow_first<'p>(
    graph: &Graph,
    source: &Source,
    conjuncts: Vec<&'p Expr>,
    narrow: Reads,
    members: &[u64],
) -> Result<Option<NarrowFirst<'p>>, RunError> {
    let label = match source {
        Source::Nodes { labels, any_of } if labels.len() == 1 && any_of.is_empty() => Some(labels[0].as_str()),
        _ => None,
    };
    let mut columns = label.and_then(|l| aligned_columns(graph, l, &narrow, members));
    let mut walk = None;
    if columns.is_none() {
        let Some(read) = load_walk_exact(graph, source, &narrow, None, None, Vec::new())? else {
            return Ok(None);
        };
        if read.members.as_slice() != members {
            return Ok(None);
        }
        columns = label.and_then(|l| aligned_columns(graph, l, &narrow, members));
        if columns.is_none() {
            let names = read.locals_for(&narrow);
            walk = Some((read, names));
        }
    }
    counted!("interp.columnar projection judged its narrow conjuncts before a window's wide columns");
    Ok(Some(NarrowFirst {
        conjuncts,
        reads: narrow,
        columns,
        walk,
    }))
}

/// The conditions of a two-phase plan's predicate that its items' own reads can
/// answer: each reads the value of a property the items read, or tests the
/// presence of one, and nothing else. `None` where there is none.
fn judged_by_its_items(plan: &ProjPlan) -> Option<Expr> {
    let tested = plan.reads.presence.iter().filter(|p| !plan.pred_reads.props.contains(p));
    let bound: std::collections::BTreeSet<String> =
        plan.reads.props.iter().chain(tested).map(|p| local_for_prop(&plan.reads.tag, p)).collect();
    let answered = |condition: &&Expr| {
        let mut reads = Vec::new();
        free_vars_of(condition, &mut reads);
        !reads.is_empty() && reads.iter().all(|name| bound.contains(name))
    };
    let conditions = plan.pred.as_ref()?.conjuncts();
    Expr::join(conditions.into_iter().filter(answered).cloned(), Expr::And)
}

/// Whether the row bound in `scope` does not pass `again` by its own values.
fn passes_no_more(again: Option<&Expr>, scope: &Scope<'_>) -> bool {
    let passes = |e: &Expr| matches!(eval_with(e, scope, None).map(|v| v.truth()), Ok(Some(Truth::True)));
    if again.is_none_or(passes) {
        return false;
    }
    counted!("interp.columnar projection left out a row that a commit had changed since it was found");
    true
}

/// The columnar PROJECTION scan with late materialisation: the filter, the
/// projected expressions and the order keys are evaluated from columns;
/// the rows are ordered and paged; only then is a bare `n` materialised,
/// for the rows that remain. `MATCH (e:Bramble) WHERE e.status
/// IN […] RETURN e ORDER BY e.started_at DESC LIMIT 500` decoded every
/// candidate in full to keep 500 (5.2 s on the production port); `MATCH
/// (s:Chestnut:Burdock) RETURN s.chestnutBurl, s.chestnutRind, s.commonName ORDER
/// BY s.commonName` (163k rows, 5.7 s) built a node and a row per member
/// to read three properties. Rows without ORDER BY come out in member
/// (id) order — the general path's order over the same population.
pub(crate) fn try_columnar_projection(
    graph: &Graph,
    q: &SingleQuery,
    params: &BTreeMap<String, Value>,
) -> Result<Option<QueryResult>, RunError> {
    if !graph.columnar_scans_enabled() {
        sometimes!("interp.columnar paths switched off", true);
        return Ok(None);
    }
    // elementId() over imported identities is the graph's to answer, and
    // this lane evaluates without it (ledger L-2348).
    if graph.element_id_declines_query(q) {
        return Ok(None);
    }
    let Some(mut plan) = recognise_projection(q) else {
        return Ok(None);
    };
    // A LIMIT with no ORDER BY and no DISTINCT is satisfied by ANY skip+limit
    // rows, so the scan stops once it holds them rather than building a row
    // per member and truncating. `MATCH (n:Chestnut) RETURN n LIMIT 100` built a
    // row for every Bio (110 ms on the production port) to keep 100.
    let early_cap: Option<usize> = if plan.order.is_empty() && !plan.distinct {
        match eval_count(graph, plan.limit.as_ref(), params, "LIMIT")? {
            Some(lim) => {
                let skip = eval_count(graph, plan.skip.as_ref(), params, "SKIP")?.unwrap_or(0);
                Some(skip.saturating_add(lim))
            }
            None => None,
        }
    } else {
        None
    };
    // An ORDER BY with a LIMIT and no DISTINCT keeps its skip and limit of
    // the rows, the best so far, holding no more than twice that at once
    // (`hold_projected`).
    let top_rows: Option<usize> = if !plan.order.is_empty() && !plan.distinct {
        match eval_count(graph, plan.limit.as_ref(), params, "LIMIT")? {
            Some(lim) => {
                let skip = eval_count(graph, plan.skip.as_ref(), params, "SKIP")?.unwrap_or(0);
                Some(skip.saturating_add(lim))
            }
            None => None,
        }
    } else {
        None
    };
    // A PAGE'S ITEMS READ FOR ITS ROWS ALONE (ledger L-2333). The inbox page
    // (`MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE ..
    // RETURN n.nodeId, n.subject, n.rawData, .. ORDER BY n.chestnutKnot DESC
    // LIMIT $limit`) read its items over every survivor before the page,
    // widened to the label whole (fix 78): the email bodies, 1.2 GB on
    // A loaded server's meter, for thirty rows. On a page of at most
    // `LATE_PAGE_ROWS`, a candidate whose column would be wide is read after
    // the ORDER BY and the LIMIT, a projected get for each row left, kept or
    // not: the page reads its rows' values, and a kept one no longer read
    // ages out of the cache. A narrow column is read as before. Without the
    // item beyond the predicate's reads the plan is one phase. An ORDER BY's
    // page only: a LIMIT without one stops at its rows, and its seed may read
    // only its first members (fix 52), where a sample of a column's width
    // would be the statement's one read of the label.
    let single_label = match &plan.source {
        Source::Nodes { labels, any_of } if labels.len() == 1 && any_of.is_empty() => Some(labels[0].clone()),
        _ => None,
    };
    if let (Some(page), Some(label)) = (top_rows, single_label) {
        if page <= LATE_PAGE_ROWS {
            let late: Vec<(usize, String)> = plan
                .late_candidates
                .iter()
                .filter(|(_, p)| graph.prop_column_would_be_wide(&label, p))
                .cloned()
                .collect();
            if !late.is_empty() {
                for (i, p) in &late {
                    plan.items[*i] = ProjItemPlan::Late(p.clone());
                }
                plan.reads.props.retain(|p| !late.iter().any(|(_, l)| l == p));
                if plan.two_phase && !plan.reads.has_column_beyond(&plan.pred_reads) {
                    plan.two_phase = false;
                    let pred_reads = std::mem::take(&mut plan.pred_reads);
                    plan.reads.merge(pred_reads);
                }
            }
        }
    }
    let two_phase = plan.two_phase;
    if !two_phase && matches!(plan.source, Source::Nodes { .. }) {
        counted!("interp.columnar projection single-phase nodes");
    }
    let empty_vars = VarMap::new();
    let mut scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    let truth_of = |v: Value| -> Result<bool, RunError> {
        match v.truth() {
            Some(Truth::True) => Ok(true),
            Some(_) => Ok(false),
            None => Err(RunError::Semantic(format!(
                "WHERE takes a boolean, got {}",
                v.type_name()
            ))),
        }
    };
    let has_bare = plan.items.iter().any(|it| matches!(it, ProjItemPlan::Bare));
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut held = crate::stmt_memory::Charge::new();
    let mut keys: Vec<Vec<Value>> = Vec::new();
    // A selective property-equality SEEKS the derived range index rather
    // than scanning the label: `WHERE c.chestnutSwell = 'USA'` probes the
    // ids carrying the value, keeps those under the label (checked per id
    // against the materialised node), and projects each - O(matches) node
    // gets, with no property column decoded over the whole label. Taken
    // only when the probe BEATS the label scan and the projection needs no
    // probe/degree bind (the per-id path supplies neither). The full node
    // binds BOTH read sets: `pred_reads` is emptied into `reads` unless the
    // plan is two-phase, so binding both is correct either way. The
    // columnar walk below is then skipped.
    let mut sought = false;
    // A sought node's patterns are bound by the walk's per-id rule, their far
    // ends resolved once (ledger L-2326): the items' reads hold every pattern
    // the predicate reads (`Reads::naming_after`). Its degrees are not bound
    // here, so a plan that reads one declines this path.
    if plan.reads.degrees.is_empty() && plan.pred_reads.degrees.is_empty() {
        if let Source::Nodes { labels, any_of } = &plan.source {
            // A population of the labels the WHERE implies is sought a label at a
            // time, as the count's is (ledger L-2712): left out here, one key
            // under an OR of labels had each label's columns read whole, and
            // read again by the next statement, as no cache entry holds them.
            if any_of.is_empty() || !plan.seeks.is_empty() {
                let cands = SeekCandidates {
                    seeks: &plan.seeks,
                    prefixes: &plan.prefixes,
                    ranges: &plan.ranges,
                    texts: &plan.texts,
                };
                let mut found = if any_of.is_empty() {
                    columnar_seek_ids(graph, labels, &cands, SeekUse::PerId, &scope)?
                } else {
                    columnar_any_label_seek(graph, any_of, &cands, &scope)?
                };
                // A disjunction's union (ledger L-2379), where the WHERE
                // offers nothing else to seek: the ids it finds are a
                // superset, and the predicate below is run over each, as over
                // any seek's. What it registers waits for the ids to be taken.
                let mut registers: Option<(String, Vec<Value>)> = None;
                if found.is_none() && !plan.disjunctions.is_empty() {
                    if let Some((ids, won, key, values)) =
                        columnar_disjunction_seek(graph, labels, &plan.disjunctions, &scope)?
                    {
                        found = Some((ids, won));
                        registers = Some((key, values));
                    }
                }
                // A far end the column filter does not resolve declines the
                // path, as it declines the walk.
                let sought_ends = match &found {
                    Some(_) if !plan.reads.probes.is_empty() => resolve_probe_ends(graph, &plan.reads, params)?,
                    _ => Some(Vec::new()),
                };
                if let (Some((ids, won)), Some(sought_ends)) = (found, sought_ends) {
                    sought = true;
                    if let Some((key, values)) = &registers {
                        crate::interp::disjunction_seek_taken(graph, labels, key, values);
                    }
                    if !plan.reads.probes.is_empty() {
                        counted!("interp.columnar projection bound a sought id's patterns");
                    }
                    won.count();
                    counted!("interp.statements run");
                    counted!("interp.columnar projection scans");
                    sometimes!("interp.columnar projection sought a property index", true);
                    // A PROJECTED decode per sought id (fix 34): the
                    // predicate's and the items' reads, labels always along.
                    // The full decode this was cost the whole record: the
                    // email listing's `{nodeType, userId}` seek decoded 37
                    // Alder records with their raw bodies to project
                    // `n.nodeId` for ten rows (2.5 ms on the mirror against
                    // Neo4j's 1.0).
                    let want: std::collections::BTreeSet<String> = plan
                        .pred_reads
                        .props
                        .iter()
                        .chain(plan.pred_reads.presence.iter())
                        .chain(plan.reads.props.iter())
                        .chain(plan.reads.presence.iter())
                        .cloned()
                        .collect();
                    // Fix 114: a bare LIMIT over a SOUGHT population visits
                    // the ids NEWEST FIRST — fix 82's rule for the label
                    // scan, which this path lacked. Ids are minted in
                    // creation order and the listings that cap without
                    // ordering are recency-filtered, so the k survivors sit
                    // at the END of id order: the production story pick
                    // (`s.chestnutLoam = $t AND s.status <> 'stale' AND
                    // s.acornHue > $cutoff … LIMIT 5`) read 1,324
                    // sought stories ascending to find five recent ones
                    // (9 ms on the mirror, Neo4j 1.1). The k found come
                    // back in id order, as the label scan's do.
                    let newest_first = early_cap.is_some() && ids.len() > 1;
                    if newest_first {
                        counted!(
                            "interp.columnar projection sought ids visited newest first for the limit"
                        );
                    }
                    let order: Vec<u64> = if newest_first {
                        ids.into_iter().rev().collect()
                    } else {
                        ids
                    };
                    // The rows from the label's cached columns where they are
                    // current (ledger L-2502), else a record read for each.
                    let from_columns = sought_rows_from_columns(
                        graph,
                        &plan.source,
                        &[&plan.pred_reads, &plan.reads],
                        &order,
                        early_cap.is_some(),
                    )?;
                    let mut records = SoughtRecords::new(graph, &order, &want);
                    for (i, &id) in order.iter().enumerate() {
                        let node = match &from_columns {
                            Some(columns) => columns.node(graph, i),
                            None => records.node(i)?,
                        };
                        let Some(Value::Node { labels: nl, .. }) = &node else {
                            continue;
                        };
                        let carries = labels.iter().all(|l| nl.contains(l))
                            && (any_of.is_empty() || any_of.iter().any(|l| nl.contains(l)));
                        if !carries {
                            continue; // the value carries this prop under another label
                        }
                        scope.locals.clear();
                        bind_from_projected(&plan.pred_reads, &mut scope, node.as_ref());
                        bind_from_projected(&plan.reads, &mut scope, node.as_ref());
                        bind_probes_of(graph, &plan.reads.probes, &sought_ends, &mut scope, id)?;
                        if let Some(pred) = &plan.pred {
                            let pv = eval_with(pred, &scope, None).map_err(RunError::Eval)?;
                            if !truth_of(pv)? {
                                continue;
                            }
                        }
                        project_row(&plan, &mut scope, id, &mut rows, &mut keys)?;
                        hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                        if early_cap.is_some_and(|c| rows.len() >= c) {
                            counted!("interp.columnar projection stopped at the limit");
                            break;
                        }
                    }
                    if newest_first {
                        sort_rows_by_trailing_id(&mut rows, &mut keys);
                    }
                }
            }
        }
    }
    if !sought {
        // Fix 40: a ONE-label node source whose predicate reads only cached
        // value / presence columns is judged COLUMN-AT-A-TIME
        // (`survivors_over_cached_columns`): no scope bound and no
        // expression walked per member, and a bare LIMIT stops at its k-th
        // survivor. A two-phase statement then goes straight to phase 2
        // with the survivors; a single-phase one loads its walk for the
        // items and binds the survivors alone. A column not yet cached, or
        // a predicate the vectoriser declines, keeps the per-member walk
        // (which assembles and keeps the columns for the next statement).
        let began = graph.column_stamp();
        let phase1_reads = if two_phase {
            &plan.pred_reads
        } else {
            &plan.reads
        };
        let vector_label: Option<&str> = match (&plan.pred, &plan.source) {
            (Some(_), Source::Nodes { labels, any_of })
                if labels.len() == 1
                    && any_of.is_empty()
                    && phase1_reads.labels.is_empty()
                    && phase1_reads.probes.is_empty()
                    && phase1_reads.degrees.is_empty()
                    && !phase1_reads.type_read =>
            {
                Some(labels[0].as_str())
            }
            _ => None,
        };
        // Single phase (relationships): the items bind from the same walk, so
        // the rows are produced here.
        let mut single_phase_rows: Vec<(u64, usize)> = Vec::new(); // (id, member index)
        let mut vector_phase1: Option<(Vec<u64>, usize)> = None; // (survivors, population)
        if two_phase {
            if let (Some(label), Some(pred)) = (vector_label, &plan.pred) {
                if let Some((members, hits)) =
                    survivors_of_the_label(graph, label, pred, &plan.pred_reads, early_cap, &scope)?
                {
                    counted!("interp.columnar projection predicate evaluated column-at-a-time");
                    if early_cap.is_some_and(|c| hits.len() >= c) {
                        counted!("interp.columnar projection stopped at the limit");
                    }
                    let survivors: Vec<u64> = hits.into_iter().map(|mi| members[mi]).collect();
                    vector_phase1 = Some((survivors, members.len()));
                }
            }
        }
        // A LIMIT over wide columns streams them a window at a time
        // (ledger L-2126).
        let streamed = match vector_phase1 {
            Some(_) => None,
            None => stream_capped_filter(
                graph,
                &plan,
                phase1_reads,
                two_phase,
                early_cap,
                top_rows,
                &mut scope,
                &mut rows,
                &mut keys,
                &mut held,
            )?,
        };
        let (survivors, population) = match vector_phase1.or(streamed) {
            Some(done) => done,
            None => {
                // Phase 1 — the predicate over the population, reading only
                // what it needs; the survivors' ids are all that goes to
                // phase 2.
                // Fix 52: a PLAIN limit over a predicate-less one-label
                // source needs only its first `skip + limit` members — the
                // walk (and the column it would assemble and keep) is cut
                // to them. `MATCH (s:Story) RETURN s.chestnutBark LIMIT 3` read
                // the whole label's column for three rows.
                // Fix 112: when the label's columns are NOT yet kept and the
                // whole label would fit the property-column cache, the walk
                // is NOT cut: it reads the label whole ONCE — the walk keeps
                // only whole-label columns — and stops at the limit in id
                // order, so this execution answers the first `cap` members
                // exactly as the cut walk did and every later one reads the
                // cache. The production `MATCH (a:Basin) RETURN
                // a.cedarWhorl AS id, a.title AS title LIMIT 5000` gathered
                // 5,000 fat records on every execution (54 ms on the mirror,
                // Neo4j 18.5) because a cut walk kept nothing. A label past
                // the budget, or a read of anything but plain properties,
                // keeps the cut.
                // A SMALL limit keeps the cut (fix 52's own case: `LIMIT 3`
                // must not read a whole label for three rows), and so does a
                // label wide enough that its one whole walk would stall the
                // first caller for seconds.
                const WIDEN_MIN_LIMIT: usize = 256;
                const WIDEN_MAX_LABEL: usize = 262_144;
                let mut widened = false;
                let capped: Option<std::sync::Arc<Vec<u64>>> = match (
                    early_cap,
                    &plan.pred,
                    &plan.source,
                ) {
                    (Some(cap), None, Source::Nodes { labels, any_of })
                        if labels.len() == 1 && any_of.is_empty() =>
                    {
                        let members = graph.members_all(labels).map_err(RunError::Graph)?;
                        let keep_whole = !plan.reads.props.is_empty()
                            && plan.reads.probes.is_empty()
                            && plan.reads.degrees.is_empty()
                            && plan.reads.labels.is_empty()
                            && !plan.reads.type_read
                            && cap >= WIDEN_MIN_LIMIT
                            && members.len() > cap
                            && members.len() <= WIDEN_MAX_LABEL
                            && members.len().saturating_mul(crate::COLUMN_MEMBER_BYTES) <= graph.prop_column_budget()
                            && !graph.prop_columns_current(
                                &labels[0],
                                &plan.reads.props,
                                &plan.reads.presence_only(),
                            );
                        if keep_whole {
                            counted!(
                                "interp.columnar projection walked its label whole to keep the columns for its limit"
                            );
                            widened = true;
                            None
                        } else {
                            let ids: Vec<u64> = members.iter().take(cap).collect();
                            counted!("interp.columnar projection walk cut at the plain limit");
                            Some(std::sync::Arc::new(ids))
                        }
                    }
                    _ => None,
                };
                // A TOP-K WHOSE PREDICATE'S COLUMNS ARE TOO WIDE TO READ WHOLE
                // IS THE GENERAL PATH'S (ledger L-2404). Its walk here read the
                // predicate's columns over every member, texts and all, before
                // judging one, to keep skip + limit rows: on a loaded server
                // (build 1079) such a statement was refused by its share
                // holding 1,348 MB. The general path cuts its seed's filter
                // down to the conjuncts over narrow columns and drives what
                // they keep a member at a time where their columns are too
                // wide to hold. Judged from the first window, as a capped
                // filter is; judged narrow, the walk gives up at its share
                // rather than being refused, and hands on the same way. With
                // the predicate's columns current it never reaches here: it
                // is judged column-at-a-time above.
                let top_k_walk = match &plan.source {
                    Source::Nodes { any_of, .. } => {
                        top_rows.is_some()
                            && capped.is_none()
                            && plan.pred.is_some()
                            && any_of.is_empty()
                            && phase1_reads.probes.is_empty()
                            && phase1_reads.degrees.is_empty()
                            && !phase1_reads.props.is_empty()
                            && graph.seed_filter_by_conjunct_enabled()
                            && !walk_columns_current(graph, &plan.source, phase1_reads)
                    }
                    Source::Rels { .. } => false,
                };
                let walked = match &plan.source {
                    Source::Nodes { labels, .. } if top_k_walk => {
                        if crate::stmt_memory::walk_gave_up(labels) {
                            counted!("interp.a lane declined a walk that gave up at its share earlier in its statement");
                            return Ok(None);
                        }
                        if walk_declined_lately(graph, &plan.source, phase1_reads) {
                            return Ok(None);
                        }
                        if first_window_too_wide(graph, labels, &plan.source, phase1_reads, None)?.is_some() {
                            counted!(
                                "interp.columnar projection declined a top-k: its predicate's columns are too wide to read whole"
                            );
                            return Ok(None);
                        }
                        let (walked, given_up) = crate::stmt_memory::give_up_at_share(|| {
                            load_walk_over(graph, &plan.source, phase1_reads, None, params)
                        });
                        match crate::stmt_memory::finished_or_gave_up(walked, given_up.is_some())? {
                            Some(walked) => walked,
                            None => {
                                counted!(
                                    "interp.columnar projection's walk judged narrow passed its share: the top-k was declined"
                                );
                                note_gave_up(graph, &plan.source, phase1_reads, given_up);
                                crate::stmt_memory::READS_GIVEN_UP
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                return Ok(None);
                            }
                        }
                    }
                    // A PREDICATE'S WALK ITS STATEMENT WOULD BE REFUSED FOR IS
                    // THE GENERAL PATH'S (ledger L-2636): read whole, its
                    // columns are held at once before a member is judged, and
                    // past its share with the pool full the statement was
                    // refused for the reading alone. The walk gives up there
                    // instead, and the general path, which drives its seed a
                    // window or a member at a time, answers.
                    _ if two_phase => load_walk_in_room(
                        graph,
                        crate::stmt_memory::GATHER_PROJECTION,
                        &plan.source,
                        phase1_reads,
                        capped,
                        None,
                        params,
                    )?,
                    _ => load_walk_over(graph, &plan.source, phase1_reads, capped, params)?,
                };
                let Some(mut pwalk) = walked else {
                    return Ok(None);
                };
                let mut survivors: Vec<u64> = Vec::new();
                // Single phase over a label: the predicate column-at-a-time
                // over the walk's own members, the items bound from the walk
                // for the survivors alone.
                let vector_hits: Option<Vec<usize>> = match (two_phase, vector_label, &plan.pred) {
                    (false, Some(label), Some(pred)) => survivors_of_the_walk(
                        graph,
                        label,
                        pred,
                        &plan.reads,
                        &plan.reads,
                        &pwalk,
                        early_cap,
                        &scope,
                    ),
                    _ => None,
                };
                if let Some(hits) = vector_hits {
                    counted!("interp.columnar projection predicate evaluated column-at-a-time");
                    if let Some(ci) = distinct_column_item(&plan, &pwalk) {
                        // Fix 94: `RETURN DISTINCT n.p` dedups the column over
                        // the survivors (no bare item, so no late row).
                        dedup_one_column(
                            &pwalk,
                            ci,
                            hits.iter().map(|&mi| pwalk.members[mi]),
                            &mut rows,
                            &mut keys,
                        );
                        counted!("interp.columnar projection deduplicated its one column");
                        hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                    } else {
                        // Named once (ledger L-2673); cleared for each row, as
                        // `project_row` binds the row's columns.
                        let names = pwalk.locals_for(&plan.reads);
                        if early_cap.is_none() {
                            pwalk.asks_the_degrees_of(graph, hits.len());
                        }
                        for mi in hits {
                            let id = pwalk.members[mi];
                            scope.locals.clear();
                            pwalk.bind_named(graph, &plan.reads, &names, &mut scope, mi, id)?;
                            single_phase_rows.push((id, mi));
                            project_row(&plan, &mut scope, id, &mut rows, &mut keys)?;
                            hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                        }
                    }
                    if early_cap.is_some_and(|c| rows.len() >= c) {
                        counted!("interp.columnar projection stopped at the limit");
                    }
                } else {
                    // The per-member walk visits the chunks in the same
                    // order as the column-at-a-time scan (fix 82), so a
                    // capped statement answers the same k rows cold and warm.
                    let n = pwalk.members.len();
                    // Fix 112: a walk widened to keep its columns visits its
                    // chunks FORWARD and stops at the limit — the first `cap`
                    // members in id order, the cut walk's own rows.
                    let has_pred = plan.pred.is_some();
                    let both_ends = !widened && scan_from_both_ends(n, early_cap, has_pred);
                    let order: Vec<usize> = if widened {
                        (0..n.div_ceil(PRED_CHUNK)).collect()
                    } else {
                        scan_chunk_order(n, early_cap, has_pred)
                    };
                    // Fix 126: a capped, predicate-less, single-phase, FORWARD
                    // walk whose every item is a bare column local is just its
                    // columns transposed — take the first `cap` members in id
                    // order and read one value per column. This is the branch
                    // `plat-limit-listing` takes; the plain-walk site below is
                    // the uncapped twin.
                    //
                    // Guarded on all four, each load-bearing: a predicate needs
                    // the scope to evaluate against, a two-phase plan defers its
                    // items to phase 2, a both-ends order visits chunks out of id
                    // order (so the cursors would have to be re-seeked per
                    // chunk), and a bare item is already refused by the
                    // recogniser.
                    let mut emitted_by_columns = false;
                    if !two_phase && plan.pred.is_none() && !both_ends {
                        if let Some(cis) = all_column_items(&plan, &pwalk) {
                            let take = early_cap.unwrap_or(n).min(n);
                            let members = std::sync::Arc::clone(&pwalk.members);
                            emit_column_rows(
                                &mut pwalk,
                                &cis,
                                members[..take].iter().copied(),
                                &mut rows,
                                &mut keys,
                            );
                            counted!(
                                "interp.columnar projection emitted its rows from the columns"
                            );
                            if early_cap.is_some_and(|c| rows.len() >= c) {
                                counted!("interp.columnar projection stopped at the limit");
                            }
                            hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                            emitted_by_columns = true;
                        }
                    }
                    let mut done = emitted_by_columns;
                    // Named once for every chunk (ledger L-2673); cleared for
                    // each row, as a single phase's `project_row` binds the
                    // row's columns.
                    let names = pwalk.locals_for(phase1_reads);
                    if early_cap.is_none() && !done {
                        pwalk.asks_the_degrees_of(graph, n);
                    }
                    let mut one_at_a_time = 0u64;
                    scope.locals.clear();
                    let batched =
                        plan.pred.as_ref().and_then(|pred| Batched::of(graph, pred, phase1_reads, &names, &scope));
                    // What a node takes so, for a statement to know what a
                    // walk is worth waiting for (`commit_ends`).
                    let from = batched.as_ref().and_then(|_| crate::spent::now_micros());
                    for c in order {
                        if done {
                            break;
                        }
                        // Fix 109: a chunk visited out of id order places
                        // the bind cursors at its first member first.
                        if both_ends {
                            pwalk.seek_cursors(pwalk.members[c * PRED_CHUNK]);
                        }
                        let batch = c * PRED_CHUNK..n.min((c + 1) * PRED_CHUNK);
                        crate::cancel::check()?;
                        scope.locals.clear();
                        let hits = batched.as_ref().and_then(|b| b.hits(&pwalk, &names, batch.start, batch.end, &scope));
                        let judged = hits.is_some();
                        // What this batch takes is told by name on a slow line.
                        let _singly = (!judged && plan.pred.is_some())
                            .then(|| crate::spent::spending(crate::SpentOn::OneAtATime));
                        for mi in hits.unwrap_or_else(|| batch.collect()) {
                            let id = pwalk.members[mi];
                            scope.locals.clear();
                            if !judged || !two_phase {
                                pwalk.bind_named(graph, phase1_reads, &names, &mut scope, mi, id)?;
                            }
                            if let (false, Some(pred)) = (judged, &plan.pred) {
                                one_at_a_time += 1;
                                let v = eval_with(pred, &scope, None).map_err(RunError::Eval)?;
                                if !truth_of(v)? {
                                    continue;
                                }
                            }
                            if two_phase {
                                survivors.push(id);
                                if early_cap.is_some_and(|c| survivors.len() >= c) {
                                    counted!("interp.columnar projection stopped at the limit");
                                    done = true;
                                    break;
                                }
                                continue;
                            }
                            single_phase_rows.push((id, mi));
                            project_row(&plan, &mut scope, id, &mut rows, &mut keys)?;
                            hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                            if early_cap.is_some_and(|c| rows.len() >= c) {
                                counted!("interp.columnar projection stopped at the limit");
                                done = true;
                                break;
                            }
                        }
                        if done {
                            break;
                        }
                    }
                    crate::counters::JUDGED_ONE_AT_A_TIME.fetch_add(one_at_a_time, std::sync::atomic::Ordering::Relaxed);
                    if let (Some(from), Some(now), false, 0) = (from, crate::spent::now_micros(), done, one_at_a_time) {
                        crate::commit_ends::note_a_walk_in_batches(n, now.saturating_sub(from));
                    }
                    if both_ends {
                        survivors.sort_unstable();
                        sort_rows_by_trailing_id(&mut rows, &mut keys);
                    }
                }
                let population = pwalk.members.len();
                drop(pwalk);
                (survivors, population)
            }
        };
        // Phase 2 — the items over the survivors: a column walk bounded to
        // their span when it fits the budget, else one projected get each
        // (the 136-of-thousands case), else decline.
        if two_phase {
            let survivors = std::sync::Arc::new(survivors);
            // A projected get costs about as much as visiting this many column
            // entries, so the walk over the survivors' span is allowed that
            // many entries per survivor before the per-get path wins. The
            // first cut used the generic 4 x survivors: tens of thousands of
            // survivors spread over a label's span declined to tens of
            // thousands of gets, and `RETURN DISTINCT n.userId` over the
            // emails went 183 -> 275 ms.
            const PER_SURVIVOR_GET_ENTRIES: usize = 8; // x the column budget factor (8)
            let over_walk = load_walk_budgeted(
                graph,
                &plan.source,
                &plan.reads,
                Some(std::sync::Arc::clone(&survivors)),
                Some(survivors.len().saturating_mul(PER_SURVIVOR_GET_ENTRIES)),
                params,
            )?;
            // THE ITEMS ARE READ AFTER THE PREDICATE WAS JUDGED. Where a commit
            // landed since, a row is judged once more by the values it is made
            // of, and left out where they no longer pass.
            let again = if began.is_some() && graph.column_stamp() == began { None } else { judged_by_its_items(&plan) };
            // A page the first phase stopped at has no other row to put in the
            // place of one left out, and one short is taken for the last page: the
            // general plan answers, which judges a row and reads it in one go.
            let a_full_page = early_cap.is_some_and(|cap| survivors.len() >= cap);
            match over_walk {
                Some(mut walk) => {
                    if survivors.len() < population {
                        sometimes!(
                            "interp.columnar projection read items over the survivors",
                            true
                        );
                    }
                    counted!("interp.statements run");
                    counted!("interp.columnar projection scans");
                    sometimes!("interp.columnar projection scan ran", true);
                    note_walk_events(&plan.source, &plan.reads, &walk);
                    if let Some(ci) = distinct_column_item(&plan, &walk).filter(|_| again.is_none()) {
                        // Fix 94: `RETURN DISTINCT n.p` dedups the column.
                        dedup_one_column(
                            &walk,
                            ci,
                            walk.members.iter().copied(),
                            &mut rows,
                            &mut keys,
                        );
                        counted!("interp.columnar projection deduplicated its one column");
                        hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                    } else if let Some(cis) = all_column_items(&plan, &walk).filter(|_| again.is_none()) {
                        // Fix 126: the rows ARE the columns, transposed.
                        let members = std::sync::Arc::clone(&walk.members);
                        emit_column_rows(
                            &mut walk,
                            &cis,
                            members.iter().copied(),
                            &mut rows,
                            &mut keys,
                        );
                        counted!("interp.columnar projection emitted its rows from the columns");
                        hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                    } else {
                        // Named once (ledger L-2673); cleared for each row, as
                        // `project_row` binds the row's columns.
                        let names = walk.locals_for(&plan.reads);
                        walk.asks_the_degrees_of(graph, walk.members.len());
                        for mi in 0..walk.members.len() {
                            let id = walk.members[mi];
                            scope.locals.clear();
                            walk.bind_named(graph, &plan.reads, &names, &mut scope, mi, id)?;
                            if passes_no_more(again.as_ref(), &scope) {
                                if a_full_page {
                                    counted!("interp.columnar projection declined a page a commit had taken a row from");
                                    return Ok(None);
                                }
                                continue;
                            }
                            project_row(&plan, &mut scope, id, &mut rows, &mut keys)?;
                            hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                        }
                    }
                }
                None => {
                    if !plan.reads.probes.is_empty() || !plan.reads.degrees.is_empty() {
                        return Ok(None); // nothing binds those without a walk
                    }
                    counted!("interp.statements run");
                    counted!("interp.columnar projection scans");
                    sometimes!("interp.columnar projection scan ran", true);
                    // (No coverage claim here: property columns now GATHER on a
                    // sparse/wide decline, so this per-survivor branch is reached only by
                    // a presence/label-set decline — a defensive residual, not a sweep state.)
                    let want: std::collections::BTreeSet<String> = plan
                        .reads
                        .props
                        .iter()
                        .chain(plan.reads.presence.iter())
                        .cloned()
                        .collect();
                    for &id in survivors.iter() {
                        let node = graph.node_projected(id, &want).map_err(RunError::Graph)?;
                        // Deleted since the filter kept it: not a row, as the
                        // general path leaves out a member it finds no record
                        // of (ledger L-2705). Nothing is ordered or paged yet,
                        // but for a LIMIT the filter has stopped at. Every
                        // survivor is a plain MATCH's own, the statement's one
                        // clause before its RETURN (`recognise_projection`): no
                        // row of an OPTIONAL MATCH, and none of a node this
                        // statement deleted.
                        if node.is_none() {
                            if early_cap.is_some() {
                                crate::interp::gone_from_its_row(graph, id)?;
                            }
                            counted!("interp.columnar projection left out a survivor whose node was gone");
                            continue;
                        }
                        scope.locals.clear();
                        bind_from_projected(&plan.reads, &mut scope, node.as_ref());
                        if passes_no_more(again.as_ref(), &scope) {
                            if a_full_page {
                                counted!("interp.columnar projection declined a page a commit had taken a row from");
                                return Ok(None);
                            }
                            continue;
                        }
                        project_row(&plan, &mut scope, id, &mut rows, &mut keys)?;
                        hold_projected(graph, &mut held, &plan, top_rows, &mut rows, &mut keys)?;
                    }
                }
            }
        } else {
            counted!("interp.statements run");
            counted!("interp.columnar projection scans");
            sometimes!("interp.columnar projection scan ran", true);
            sometimes!("interp.columnar projection ran over relationships", true);
            let _ = single_phase_rows;
        }
    } // end if !sought - the property-index seek filled rows/keys itself
    if plan.distinct {
        // First occurrence wins, in scan order; a bare node dedupes by id
        // (its placeholder is the trailing id column).
        let mut seen: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
        let mut nonce = 0u64;
        let mut kept_rows = Vec::with_capacity(rows.len());
        let mut kept_keys = Vec::with_capacity(keys.len());
        for (r, k) in rows.into_iter().zip(keys) {
            let last = r.len() - 1;
            let ident: Vec<Value> = plan
                .items
                .iter()
                .enumerate()
                .map(|(i, it)| match it {
                    ProjItemPlan::Bare => r[last].clone(),
                    ProjItemPlan::Expr(_) | ProjItemPlan::Late(_) => r[i].clone(),
                })
                .collect();
            if seen.insert(agg_key_of(&ident, &mut nonce)) {
                kept_rows.push(r);
                kept_keys.push(k);
            }
        }
        sometimes!("interp.columnar projection deduplicated", true);
        rows = kept_rows;
        keys = kept_keys;
    }
    let rows = match &plan.order_by_column {
        Some(by_col) if !by_col.is_empty() => order_and_page_by_column(
            graph,
            params,
            rows,
            by_col,
            plan.skip.as_ref(),
            plan.limit.as_ref(),
        )?,
        _ => order_and_page(
            graph,
            params,
            rows,
            &plan.order,
            keys,
            plan.skip.as_ref(),
            plan.limit.as_ref(),
        )?,
    };
    if has_bare {
        sometimes!(
            "interp.columnar projection materialised the winners late",
            true
        );
    }
    // The late items (ledger L-2333): each row left read for them alone.
    let late: Vec<(usize, &String)> = plan
        .items
        .iter()
        .enumerate()
        .filter_map(|(i, it)| match it {
            ProjItemPlan::Late(p) => Some((i, p)),
            _ => None,
        })
        .collect();
    let late_want: std::collections::BTreeSet<String> = late.iter().map(|(_, p)| (*p).clone()).collect();
    if !late.is_empty() {
        counted!("interp.columnar projection read its items' properties for the page's rows alone");
    }
    let mut out_rows = Vec::with_capacity(rows.len());
    for mut r in rows {
        let Some(Value::Int(id)) = r.pop() else {
            return Err(RunError::Semantic("projection row lost its id".into()));
        };
        if has_bare {
            let node = graph.node(id as u64).map_err(RunError::Graph)?;
            if node.is_none() {
                crate::interp::gone_from_its_row(graph, id as u64)?;
            }
            for (slot, it) in r.iter_mut().zip(&plan.items) {
                if matches!(it, ProjItemPlan::Bare) {
                    *slot = node.clone().unwrap_or(Value::Null);
                }
            }
        }
        if !late.is_empty() {
            let node = graph.node_projected(id as u64, &late_want).map_err(RunError::Graph)?;
            if node.is_none() {
                crate::interp::gone_from_its_row(graph, id as u64)?;
            }
            let props = match &node {
                Some(Value::Node { props, .. }) => Some(props),
                _ => None,
            };
            for &(i, p) in &late {
                r[i] = props.and_then(|m| m.get(p)).cloned().unwrap_or(Value::Null);
            }
        }
        out_rows.push(r);
    }
    Ok(Some(QueryResult {
        columns: plan.columns,
        rows: out_rows,
    }))
}

/// The ids of `labels` that satisfy `pred` — a column-filtered SEED for
/// the general path. `MATCH (e:Bramble) WHERE e.origin IS NULL
/// OPTIONAL MATCH (w:Hazel {cinder_reach: e.cinder_reach}) RETURN …
/// e.context …` materialised every Bramble (with its `context`
/// blob) to keep 136: the conjuncts reading only the start variable are
/// evaluated here from columns first, and only the survivors are
/// materialised. A SOUND prefilter, never a replacement: a row is dropped
/// only on a definite False or Unknown (the full WHERE could not be True),
/// and a non-boolean keeps the row so the full WHERE reproduces its own
/// error. `None` when the predicate is not rewritable over `var`, or the
/// walk declines (a column wider than the label) — the scan proceeds as
/// before.
///
/// For a seed a LIMIT bounds (`streamed` given): when no seek narrows the
/// label and the filter's columns are too wide to read whole
/// ([`too_wide_to_read_whole`]), nothing is read, `None` answers, and
/// `streamed` is set — the caller drives the label a member at a time, each
/// judged as it is read, and its projector stops at the limit (ledger
/// L-2126).
///
/// `left_out`: conjuncts of the WHERE over `var` are not in `pred` (ledger
/// L-2284). A member `pred` raises an ERROR OF A VALUE for is then KEPT, as
/// one it answers no boolean for is, and the WHERE decides it: a conjunct
/// left out may be the one that rejects that member, and an operand that is
/// False hides the other operand's error of value (ledger L-2251). Raised
/// here, the error would refuse a statement the WHERE answers. A VALUE THE
/// FILTER WOULD SEEK BY that raises one (`j.d = 10 / $zero`) is not sought
/// (ledger L-2289: every seek leaves it to the WHERE), so the members are
/// judged from their columns and each the conjunct raises for is kept.
/// With every conjunct in `pred` the AND inside it hides what is to be
/// hidden, and an error it raises is the statement's.
///
/// A member `pred` is UNKNOWN of is dropped, `left_out` or not, as a member
/// it is False of is. With conjuncts left out that member is not shown to
/// them, so one of them that would raise an error of a value for it does
/// not: the one statement the filter answers and the WHERE alone refuses
/// (ledger L-2298; `conjuncts_the_filter_takes` in the interpreter says why
/// it is kept so).
///
/// THE FILTER TAKES THE CONJUNCTS WHOSE COLUMNS IT CAN READ WHOLE (ledger
/// L-2404). Where the labels' columns would be too wide to read whole,
/// judged from a first window, the filter is cut down to its conjuncts over
/// narrow columns and the others are left to the WHERE, as here; where none
/// is narrow it declines. A walk the window judged narrow gives up at the
/// statement's share rather than being refused there: the filter is then
/// cut down to the conjuncts over columns the property-column cache holds,
/// and `gave_up` is set, so the caller drives what it keeps a member at a
/// time.
#[allow(clippy::too_many_arguments)]
pub(crate) fn filter_ids(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    streamed: Option<&mut bool>,
    won: Option<&mut crate::interp::SeedWon>,
    left_out: bool,
    gave_up: &mut bool,
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    filter_ids_mode(graph, labels, var, pred, params, None, false, streamed, won, true, left_out, Some(gave_up), Noting::Whole)
}

/// [`filter_ids`] with no seek of its own: the labels' members, every one,
/// tested from their columns. For a caller that has chosen its candidates
/// already, the walk of a label, and must ask for no index's build: the
/// materialising matcher (ledger L-2232, step 2). `filter_ids` seeks the predicate's
/// equalities first by the reading seed's rule, which probes an undeclared
/// key's partition index where the label is past an eighth of the partition
/// and builds it at its first probe. `left_out` as [`filter_ids`]'s: `pred`
/// is not every conjunct of the WHERE over `var`, so a member `pred` raises
/// an error of a value for is kept for the WHERE to decide. Each member
/// tested is noted as read at `note`'s clock, demanding `note`'s demand
/// ([`note_tested`], ledger L-2522); `None`: the caller notes them itself, as
/// far as it reads (ledger L-2682).
pub(crate) fn filter_ids_of_a_walk(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    left_out: bool,
    note: Option<(u64, ReadDemand)>,
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    let note = note.map_or(Noting::ByTheCaller, |(at, demand)| Noting::As(at, demand));
    filter_ids_mode(graph, labels, var, pred, params, None, false, None, None, false, left_out, None, note)
}

/// Note `ids`, the members a filter tested, the ones it dropped too (ledger
/// L-2334), for the transaction's commit: as read at the clock taken before
/// the walk and demanding what the statement reads of them, where the
/// caller handed that (`note`, ledger L-2522), and whole from the snapshot
/// where it did not. Noted whole first, a member's read would stand on the
/// snapshot whole whatever the caller noted of it after, as a key read twice
/// keeps its older version and what both reads demanded.
fn note_tested(graph: &Graph, ids: &[u64], note: Noting) {
    match note {
        Noting::As(at, demand) => graph.note_node_reads_demanded(ids, at, demand),
        Noting::Whole => graph.note_node_reads(ids),
        Noting::ByTheCaller => {}
    }
}

/// How the members a filter tested are noted for the transaction's commit
/// ([`note_tested`]).
#[derive(Clone, Copy)]
enum Noting {
    /// Whole, from the transaction's snapshot.
    Whole,
    /// As read at this clock or later, demanding this of each (ledger
    /// L-2522).
    As(u64, ReadDemand),
    /// Not here: the caller stops at a count of rows, and notes them as far
    /// as it goes (ledger L-2682).
    ByTheCaller,
}

/// Whether [`filter_ids`] takes `pred` as a filter over `var`: it reads
/// `var` alone and the column evaluator rewrites all of it. What a caller
/// that holds several conjuncts asks of each (ledger L-2284): the filter is
/// then made of the ones this takes, and the others are left to the WHERE.
pub(crate) fn column_filter_takes(pred: &Expr, var: &str) -> bool {
    if !reads_only(pred, std::slice::from_ref(&var.to_string())) {
        return false;
    }
    let mut reads = Reads::default();
    rewrite(pred, var, Kind::Node, &mut reads).is_some_and(|rw| !contains_opaque(&rw))
}

/// [`filter_ids`] over a SUPPLIED population (`over`, ascending) instead of
/// the labels' members — a seek's candidates, re-checked against the whole
/// predicate. `None` walks the labels as `filter_ids` does.
fn filter_ids_in(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    over: Option<std::sync::Arc<Vec<u64>>>,
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    filter_ids_mode(graph, labels, var, pred, params, over, false, None, None, true, false, None, Noting::Whole)
}

/// [`filter_ids_in`] as a VERDICT rather than a prefilter: the ids the
/// predicate holds TRUE on, or `None` the moment a row answers with a
/// non-boolean (a type error the general path raises — declining hands the
/// whole decision back rather than guessing). A caller that takes `Some`
/// may DROP the predicate: nothing remains to re-check. The pipeline's
/// seed predicates are the caller — they re-gathered the seed column per
/// statement through `load_var_columns`, which has no cache.
pub(crate) fn filter_ids_strict(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    over: Option<std::sync::Arc<Vec<u64>>>,
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    filter_ids_mode(graph, labels, var, pred, params, over, true, None, None, true, false, None, Noting::Whole)
}

/// One `(id, value)` column per requested property, each ascending by id: a
/// view of the cache's column where the cache holds it ([`WalkColumn`]).
pub(crate) type IdColumns = Vec<WalkColumn>;

/// The VALUE columns of `props` over ONE label's whole membership, each
/// ascending by id and aligned to `props` — served from the property-column
/// cache, or walked / gathered over the label and KEPT for the next
/// statement: exactly the read `load_walk_budgeted` makes for a whole-label
/// filter, so a pipeline operator reading a bound var's properties (an ORDER
/// BY key over a hop's ends, a predicate the strict filter declined) pays
/// the label once instead of a record per distinct id per statement.
/// `None` = a decline (the columnar paths are off, a rel source).
pub(crate) fn label_value_columns(
    graph: &Graph,
    label: &str,
    props: &[String],
    params: &BTreeMap<String, Value>,
) -> Result<Option<IdColumns>, RunError> {
    if !graph.columnar_scans_enabled() || props.is_empty() {
        return Ok(None);
    }
    label_value_columns_read(graph, label, props, params)
}

/// [`label_value_columns`] for the one scan a writing clause keeps of its
/// start's label (ledger L-2519): read where [`Graph::columns_usable_for`]
/// answers for `footprint`, so that a transaction's buffered writes decline
/// it only where they touch what the scan reads.
pub(crate) fn label_value_columns_of_a_kept_scan(
    graph: &Graph,
    label: &str,
    props: &[String],
    params: &BTreeMap<String, Value>,
    footprint: Option<&crate::ReadFootprint>,
) -> Result<Option<IdColumns>, RunError> {
    if !graph.columns_usable_for(footprint) || props.is_empty() {
        return Ok(None);
    }
    label_value_columns_read(graph, label, props, params)
}

/// [`label_value_columns`] past its gate.
fn label_value_columns_read(
    graph: &Graph,
    label: &str,
    props: &[String],
    params: &BTreeMap<String, Value>,
) -> Result<Option<IdColumns>, RunError> {
    let source = Source::Nodes {
        labels: vec![label.to_string()],
        any_of: Vec::new(),
    };
    let reads = Reads {
        props: props.to_vec(),
        ..Default::default()
    };
    // Where its statement would be refused for it, a decline (ledger
    // L-2636).
    let Some(walk) = load_walk_in_room(
        graph,
        crate::stmt_memory::GATHER_LABEL_COLUMNS,
        &source,
        &reads,
        None,
        None,
        params,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(walk.columns))
}

/// Whether `props` of `ids`, read whole as columns, would be too wide to
/// hold ([`too_wide_to_read_whole`]), judged from a window of the first of
/// them read as a walk reads them: a seed a LIMIT bounds then reads its
/// members' records one at a time instead (ledger L-2126). On a loaded server the
/// application's needle sweep, `MATCH (e:Bramble) WHERE e.status IN
/// $live AND any(n IN $needles WHERE coalesce(e.context, '') CONTAINS n OR
/// …) RETURN … LIMIT 1`, bound its starts from the label's columns and was
/// refused holding 3.5 to 3.6 GB of its two text columns. Columns the
/// property-column cache holds are never too wide: they are read already.
/// Held, that is, in the entry the walk reads through, the smallest label's
/// for several ([`walk_columns_current`], ledger L-2404): the walk's own entry
/// is asked, so a walk of several labels whose columns are current is spared
/// the judgement as a walk of one was. A top-k whose projector holds every
/// start is not judged at all (`StagePlan::top_k_holds_all`).
pub(crate) fn columns_too_wide_to_hold(
    graph: &Graph,
    labels: &[String],
    props: &[String],
    ids: &[u64],
) -> Result<bool, RunError> {
    if props.is_empty()
        || labels.is_empty()
        || ids.len() <= STREAM_FIRST_WINDOW.saturating_mul(2)
        || !graph.columnar_scans_enabled()
    {
        return Ok(false);
    }
    let source = Source::Nodes {
        labels: labels.to_vec(),
        any_of: Vec::new(),
    };
    let reads = Reads {
        props: props.to_vec(),
        ..Reads::default()
    };
    if walk_columns_current(graph, &source, &reads) {
        return Ok(false);
    }
    let mut window = ids[..STREAM_FIRST_WINDOW].to_vec();
    window.sort_unstable();
    window.dedup();
    let Some(walk) = load_walk_exact(graph, &source, &reads, Some(std::sync::Arc::new(window)), None, Vec::new())?
    else {
        return Ok(false);
    };
    let per_member = walk_bytes(&walk) / (walk.members.len().max(1) as u64);
    drop(walk);
    let held = crate::stmt_memory::Charge::new();
    Ok(too_wide_to_read_whole(graph, &held, per_member.saturating_mul(ids.len() as u64)))
}

/// Whether reading columns that hold `whole` bytes, whole, buys nothing:
/// more than the property-column cache keeps, so no later statement reads
/// them from it, or past the share of the statement `held` charges, so it
/// could not hold them (ledger L-2126).
fn too_wide_to_read_whole(graph: &Graph, held: &crate::stmt_memory::Charge, whole: u64) -> bool {
    // A cache that keeps nothing still has narrow columns read whole: under
    // a few dozen mebibytes a window a read costs more than it saves.
    let cache_keeps = match graph.prop_column_budget() as u64 {
        0 => STREAM_ABOVE_UNCACHED,
        b => b,
    };
    whole > cache_keeps || held.would_pass_its_share(whole)
}

#[allow(clippy::too_many_arguments)]
fn filter_ids_mode(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    over: Option<std::sync::Arc<Vec<u64>>>,
    strict: bool,
    streamed: Option<&mut bool>,
    mut won: Option<&mut crate::interp::SeedWon>,
    // Whether a population not supplied may be SOUGHT from the predicate's
    // own equalities, prefixes and ranges. Without it the labels' members
    // are the population, every one.
    seek: bool,
    // Conjuncts of the WHERE over `var` are not in `pred`: a member `pred`
    // raises an error of value for is kept for the WHERE (see `filter_ids`).
    left_out: bool,
    // Whether the filter may be cut down to its narrow conjuncts, and where
    // to say its walk gave up at its share (`filter_ids`, ledger L-2404).
    gave_up: Option<&mut bool>,
    // The clock and the demand the members tested are noted with, where the
    // caller handed them ([`note_tested`]).
    note: Noting,
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    // What the seed's ids come from, for the caller to count (ledger
    // L-2195): the labels' columns, unless a seek below narrows them.
    if let Some(w) = won.as_deref_mut() {
        *w = if labels.is_empty() {
            crate::interp::SeedWon::AllNodes
        } else {
            crate::interp::SeedWon::Label
        };
    }
    if !graph.columnar_scans_enabled() {
        sometimes!("interp.columnar paths switched off", true);
        return Ok(None);
    }
    filter_ids_open(graph, labels, var, pred, params, over, strict, streamed, won, seek, left_out, gave_up, note)
}

/// [`filter_ids_of_a_walk`] for the one scan a writing clause keeps of its
/// start's label (ledger L-2519): the columns are read where
/// [`Graph::columns_usable_for`] answers for `footprint`, so that a
/// transaction's buffered writes decline it only where they touch what the
/// scan reads. Each member tested is noted as `note` says, as
/// [`filter_ids_of_a_walk`]'s are.
pub(crate) fn filter_ids_of_a_kept_scan(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    footprint: Option<&crate::ReadFootprint>,
    note: (u64, ReadDemand),
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    if !graph.columns_usable_for(footprint) {
        return Ok(None);
    }
    filter_ids_open(graph, labels, var, pred, params, None, false, None, None, false, false, None, Noting::As(note.0, note.1))
}

/// [`filter_ids_mode`] past its gate: the columns are to be read.
#[allow(clippy::too_many_arguments)]
fn filter_ids_open(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    params: &BTreeMap<String, Value>,
    over: Option<std::sync::Arc<Vec<u64>>>,
    strict: bool,
    streamed: Option<&mut bool>,
    won: Option<&mut crate::interp::SeedWon>,
    seek: bool,
    left_out: bool,
    gave_up: Option<&mut bool>,
    note: Noting,
) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    if !reads_only(pred, std::slice::from_ref(&var.to_string())) {
        return Ok(None);
    }
    let mut reads = Reads::default();
    let Some(rw) = rewrite(pred, var, Kind::Node, &mut reads) else {
        return Ok(None);
    };
    // A surviving graph-dependent subquery has no hooks here: `rewrite`
    // passes an EXISTS/COUNT whose pattern STARTS from another variable
    // through untouched ("left for that variable's pass"), and on a
    // single-variable seed filter there is no other pass — `WHERE w.id IN
    // $ids AND EXISTS { MATCH (parent:L)-[:R]->(w) WHERE … }` reached the
    // hook-less evaluator below and errored "EXISTS {} requires a graph
    // context". Decline to the interp path, as every other stage does.
    if contains_opaque(&rw) {
        return Ok(None);
    }
    let source = Source::Nodes {
        labels: labels.to_vec(),
        any_of: Vec::new(),
    };
    let empty_vars = VarMap::new();
    let mut scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    // No population supplied: SEEK one from the predicate's own equalities
    // and prefixes on declared keys (`columnar_seek_ids`, the one rule),
    // and walk over the sought ids instead of the whole label. The general
    // path's column-filtered seed reached here for every label scan whose
    // WHERE the seed sites could not seek — the per-id `PropEq` seed
    // declines a key wider than its cap and has no prefix at all — so the
    // multi-clause `MATCH (g:Crag) WHERE g.eventId STARTS
    // WITH 'edgar-8k-' AND … datetime(g.startAt) >= datetime($since) MATCH
    // …` evaluated three conjuncts (two datetime parses) over all 44k
    // events per statement: 32 ms against Neo4j's 10.9. The walk re-checks
    // the WHOLE predicate per sought id, exactly as it did per member.
    let over = match over {
        Some(o) => Some(o),
        None if !seek => None,
        None => {
            let seeks = crate::interp::prop_eq_candidates(Some(pred), var);
            let prefixes = crate::interp::prop_prefix_candidates(Some(pred), var);
            let ranges = crate::interp::prop_range_candidates(Some(pred), var);
            // The predicate IS its one sought conjunct: every sought id
            // satisfies it by the index's contract — the contract the general
            // path's own seed relies on — so there is no column to read. The
            // walk re-checked `t.userId = $u` over the 416 ids the `userId`
            // index had just answered, one record read per id per statement
            // on the paged mirror (a population walk is never kept).
            let sole_conjunct = crate::interp::conjunct_count(pred) == 1
                && seeks.len() + prefixes.len() + ranges.len() == 1;
            let texts = crate::interp::prop_text_candidates(Some(pred), var);
            let cands = SeekCandidates {
                seeks: &seeks,
                prefixes: &prefixes,
                ranges: &ranges,
                texts: &texts,
            };
            // A VALUE THE SEEK IS BY MAY RAISE (`j.d = 10 / $zero`), before
            // any member is read. With conjuncts left out (ledger L-2284)
            // that error is the WHERE's to raise or to hide: a conjunct
            // this filter does not hold may be False of every member, and
            // hides it (ledger L-2251). The filter declines, nothing is
            // sought or dropped, and the WHERE judges every member. Since
            // ledger L-2289 a seek leaves a sought value that raises unsought
            // itself, so what reaches this arm is an error of value from
            // some other part of the seek.
            let sought = match columnar_seek_ids(graph, labels, &cands, SeekUse::Walk, &scope) {
                Err(RunError::Eval(e)) if left_out && e.is_of_a_value() => {
                    counted!("interp.seed column filter declined for a sought value that raised: the WHERE decides it");
                    return Ok(None);
                }
                sought => sought?,
            };
            match sought {
                Some((ids, kind)) => {
                    if let Some(w) = won {
                        *w = kind;
                    }
                    // What the seek answered is what the filter tests, member
                    // or not (ledger L-2334).
                    note_tested(graph, &ids, note);
                    let members = graph.members_all(labels).map_err(RunError::Graph)?;
                    counted!("interp.seed column filter walked over a seek");
                    let kept: Vec<u64> = ids
                        .into_iter()
                        .filter(|id| graph.members_contains(&members, *id))
                        .collect();
                    if sole_conjunct {
                        counted!("interp.seed column filter answered by its seek alone");
                        counted!("interp.seeds filtered by columns");
                        return Ok(Some(std::sync::Arc::new(kept)));
                    }
                    Some(std::sync::Arc::new(kept))
                }
                None => None,
            }
        }
    };
    // A seed a LIMIT bounds, over a label no seek narrowed, whose columns
    // are too wide to read whole, is not filtered from them: its caller
    // drives it a member at a time (ledger L-2126). Judged from the first
    // window of its members, read as the walk would read them.
    if let Some(streamed) = streamed {
        if over.is_none()
            && reads.probes.is_empty()
            && reads.degrees.is_empty()
            && !reads.props.is_empty()
            && !(labels.len() == 1 && graph.prop_columns_current(&labels[0], &reads.props, &reads.presence_only()))
        {
            let members = graph.members_all(labels).map_err(RunError::Graph)?.to_arc_vec();
            if members.len() > STREAM_FIRST_WINDOW.saturating_mul(2) {
                let window = std::sync::Arc::new(members[..STREAM_FIRST_WINDOW].to_vec());
                if let Some(walk) = load_walk_exact(graph, &source, &reads, Some(window), None, Vec::new())? {
                    let per_member = walk_bytes(&walk) / (walk.members.len().max(1) as u64);
                    drop(walk);
                    let held = crate::stmt_memory::Charge::new();
                    if too_wide_to_read_whole(graph, &held, per_member.saturating_mul(members.len() as u64)) {
                        counted!("interp.seed column filter declined for a limit: its columns are too wide to hold");
                        *streamed = true;
                        return Ok(None);
                    }
                }
            }
        }
    }
    // Fix 67: a WHOLE-LABEL filter whose columns are cached is evaluated
    // column-at-a-time (`survivors_over_cached_columns`, the projection
    // path's evaluator since fix 40) instead of a scope bind and an
    // expression walk per member: the Warbler listing — no
    // index on `proposalId` on either engine — evaluated 4,235 expressions
    // over its 2k cached members per statement, 3.0 ms on the mirror
    // against Neo4j's 0.7 label scan. A column not yet cached, a predicate
    // the vectoriser declines, or a row answering a non-boolean keeps the
    // per-member walk below, which assembles and keeps the columns for the
    // next statement and raises (or, as a prefilter, keeps) that row. A
    // supplied population stays on the walk: the cache's aligned columns
    // are aligned to the label's whole membership only.
    if over.is_none()
        && labels.len() == 1
        && reads.labels.is_empty()
        && reads.probes.is_empty()
        && reads.degrees.is_empty()
        && !reads.type_read
    {
        if let Some((members, hits)) = survivors_of_the_label(graph, &labels[0], &rw, &reads, None, &scope)? {
            counted!("interp.seed column filter evaluated column-at-a-time");
            // Every value column came from the cache (the aligned read
            // declines otherwise): the same reads the walk would have
            // reported, so a trace still shows the columns served.
            for _ in &reads.props {
                counted!("interp.columnar column read served from the property-column cache");
            }
            counted!("interp.seeds filtered by columns");
            sometimes!("interp.seed filtered by columns", true);
            let keep: Vec<u64> = hits.into_iter().map(|i| members[i]).collect();
            // Every member was tested, the ones the predicate dropped too
            // (ledger L-2334).
            note_tested(graph, &members, note);
            return Ok(Some(std::sync::Arc::new(keep)));
        }
    }
    // THE FILTER TAKES THE CONJUNCTS WHOSE COLUMNS IT CAN READ WHOLE (ledger
    // L-2404). A filter over a label whose columns are not all current walked
    // the label whole, assembling a column for every property its conjuncts
    // read, its texts' with the rest, charged as it grew and refused past the
    // statement's share. Judged from the first window as a LIMIT's seed is
    // (ledger L-2126): too wide to read whole, the filter is cut down to its
    // conjuncts over narrow columns, the others left to the WHERE as a
    // conjunct the filter does not take is (ledger L-2284), and it declines
    // where none is narrow. Judged narrow, the walk gives up at the share
    // instead of being refused there, and the filter is cut down to the
    // conjuncts over columns the cache holds; the caller is told.
    let cutting = match gave_up {
        Some(gave_up)
            if !strict
                && !labels.is_empty()
                && reads.probes.is_empty()
                && reads.degrees.is_empty()
                && !reads.props.is_empty()
                && graph.seed_filter_by_conjunct_enabled()
                && !walk_columns_current(graph, &source, &reads) =>
        {
            Some(gave_up)
        }
        _ => None,
    };
    let walked = match cutting {
        None => load_walk_over(graph, &source, &reads, over, params)?,
        Some(gave_up) => {
            // A walk of its labels gave up at the share earlier in the
            // statement, in a lane that handed the statement on: it is not
            // walked again, and the filter is cut down as after a give-up.
            let earlier = over.is_none() && crate::stmt_memory::walk_gave_up(labels);
            let walked = if earlier {
                counted!("interp.a lane declined a walk that gave up at its share earlier in its statement");
                None
            } else if over.is_none() && walk_declined_lately(graph, &source, &reads) {
                None
            } else {
                if let Some((widths, n)) = first_window_too_wide(graph, labels, &source, &reads, over.as_ref())? {
                    match cut_to_narrow(graph, labels, var, pred, &rw, &reads, &widths, n, over.clone(), params, note)? {
                        Cut::To(ids) => return Ok(ids),
                        Cut::Nothing => {
                            counted!(
                                "interp.seed column filter declined: its columns are too wide to read whole and none of its conjuncts is narrow"
                            );
                            return Ok(None);
                        }
                        // Every conjunct reads narrow columns: the window
                        // cannot say which to leave out, and the walk below
                        // judges it.
                        Cut::Whole => {}
                    }
                }
                let (walked, given_up) = crate::stmt_memory::give_up_at_share(|| {
                    load_walk_over(graph, &source, &reads, over.clone(), params)
                });
                match crate::stmt_memory::finished_or_gave_up(walked, given_up.is_some())? {
                    Some(walked) => Some(walked),
                    None => {
                        counted!("interp.seed column walk judged narrow passed its share: the filter was cut down");
                        crate::stmt_memory::READS_GIVEN_UP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if over.is_none() {
                            note_gave_up(graph, &source, &reads, given_up);
                        }
                        None
                    }
                }
            };
            match walked {
                Some(walked) => walked,
                None => {
                    *gave_up = true;
                    // Neither the window nor the walk says which column passed
                    // the share: only what the cache holds is read at no cost,
                    // and every other column is too wide.
                    let one = |p: &String| {
                        labels.len() == 1 && graph.prop_columns_current(&labels[0], std::slice::from_ref(p), &[])
                    };
                    let widths: Vec<u64> = reads.props.iter().map(|p| if one(p) { 0 } else { u64::MAX }).collect();
                    let n = match &over {
                        Some(over) => over.len(),
                        None => graph.members_all(labels).map_err(RunError::Graph)?.len(),
                    };
                    return match cut_to_narrow(graph, labels, var, pred, &rw, &reads, &widths, n, over.clone(), params, note)? {
                        Cut::To(ids) => Ok(ids),
                        Cut::Nothing | Cut::Whole => Ok(None),
                    };
                }
            }
        }
    };
    let Some(mut walk) = walked else {
        return Ok(None);
    };
    let mut keep = Vec::new();
    // The walk's locals are named once and kept from member to member (ledger
    // L-2673): the scope is this filter's own, nothing else is bound into it,
    // and each bind rebinds every one, a missing value as null. Naming them a
    // member was a formatted name a column a member, over a whole label.
    let names = walk.locals_for(&reads);
    walk.asks_the_degrees_of(graph, walk.members.len());
    let mut walk_slots = 0;
    // A batch at a time where every condition is of columns: `judged` members
    // on, the batch that couldn't be is asked a member at a time.
    let batched = Batched::of(graph, &rw, &reads, &names, &scope);
    let from = batched.as_ref().and_then(|_| crate::spent::now_micros());
    let (mut judged, mut one_at_a_time) = (0usize, 0u64);
    // Told by name on a slow line: from the first member asked by itself.
    let mut singly: Option<crate::spent::Spending> = None;
    for mi in 0..walk.members.len() {
        if mi < judged {
            continue;
        }
        if let Some(batched) = batched.as_ref().filter(|_| mi.is_multiple_of(PRED_CHUNK)) {
            crate::cancel::check()?;
            let end = walk.members.len().min(mi + PRED_CHUNK);
            if let Some(hits) = batched.hits(&walk, &names, mi, end, &scope) {
                keep.extend(hits.into_iter().map(|at| walk.members[at]));
                singly = None;
                judged = end;
                continue;
            }
        }
        one_at_a_time += 1;
        if singly.is_none() {
            singly = Some(crate::spent::spending(crate::SpentOn::OneAtATime));
        }
        // A label is judged whole in this loop: the statement's stop is read
        // in it, not after it.
        if crate::cancel::every(mi as u32) {
            crate::cancel::check()?;
        }
        let id = walk.members[mi];
        scope.locals.truncate(walk_slots);
        walk.bind_named(graph, &reads, &names, &mut scope, mi, id)?;
        walk_slots = scope.locals.len();
        let v = match eval_with(&rw, &scope, None) {
            Ok(v) => v,
            // The WHERE decides it: a conjunct this filter does not hold may
            // be False of this member, and hides this error (ledgers
            // L-2251, L-2284).
            Err(e) if left_out && !strict && e.is_of_a_value() => {
                counted!("interp.seed column filter kept a member its conjuncts raised for: the WHERE decides it");
                keep.push(id);
                continue;
            }
            Err(e) => return Err(RunError::Eval(e)),
        };
        match v.truth() {
            Some(Truth::True) => keep.push(id),
            // A prefilter keeps a non-boolean row for the full WHERE to
            // raise on; a verdict declines instead.
            None if !strict => keep.push(id),
            None => return Ok(None),
            Some(_) => {}
        }
    }
    // Every member the walk tested, the ones the predicate dropped too
    // (ledger L-2334).
    note_tested(graph, &walk.members, note);
    drop(singly);
    if let (Some(from), Some(now), 0) = (from, crate::spent::now_micros(), one_at_a_time) {
        crate::commit_ends::note_a_walk_in_batches(walk.members.len(), now.saturating_sub(from));
    }
    crate::counters::JUDGED_ONE_AT_A_TIME.fetch_add(one_at_a_time, std::sync::atomic::Ordering::Relaxed);
    counted!("interp.seeds filtered by columns");
    sometimes!("interp.seed filtered by columns", true);
    Ok(Some(std::sync::Arc::new(keep)))
}

/// The label whose cache entry a walk over nodes carrying every one of
/// `labels` reads through: the SMALLEST of them, the first of equal sizes
/// (ledger L-2404). [`load_walk_exact`] reads through it, and
/// [`walk_columns_current`] asks its currency, so that the two pick alike.
fn cache_label_of<'a>(graph: &Graph, labels: &'a [String]) -> Option<&'a String> {
    labels.iter().min_by_key(|l| graph.count_label_nodes(l))
}

/// Whether every column `reads` demands is current in the cache entry a walk
/// of `source` reads through, so that the walk reads none and there is
/// nothing to judge too wide to read whole ([`first_window_too_wide`], ledger
/// L-2404): the label itself, or the SMALLEST of several labels, which a
/// multi-label walk reads through restricted to the intersection
/// ([`load_walk_exact`], picked by the same rule). Asked only where the walk
/// had one label, a walk of several whose columns were current was judged,
/// its first window read, on every run.
/// A source with `any_of` labels is read through no cache entry, as one with
/// several labels and `any_of` is; one label is asked as before, `any_of` or
/// not.
///
/// The label is [`cache_label_of`]'s, the walk's own pick.
fn walk_columns_current(graph: &Graph, source: &Source, reads: &Reads) -> bool {
    let Source::Nodes { labels, any_of } = source else {
        return false;
    };
    let label = match labels.as_slice() {
        [] => return false,
        [one] => one,
        many if any_of.is_empty() => match cache_label_of(graph, many) {
            Some(l) => l,
            None => return false,
        },
        _ => return false,
    };
    graph.prop_columns_current(label, &reads.props, &reads.presence_only())
}

/// What a walk of `source` would gather of `reads`' columns over
/// `population` members, estimated (ledger L-2636): each value column the
/// property-column cache does not hold current at the width of a member,
/// measured or sampled ([`Graph::prop_member_bytes`]) — of a population
/// under several labels, the widest — and each presence column at eight
/// bytes a member.
/// A column no member stores counts nothing. `None` for a walk of
/// relationships or of no label, for which none is made.
fn gathering_estimate(graph: &Graph, source: &Source, reads: &Reads, population: usize) -> Option<u64> {
    let Source::Nodes { labels, any_of } = source else {
        return None;
    };
    let named: &[String] = if labels.is_empty() { any_of } else { labels };
    if named.is_empty() {
        return None;
    }
    let one = (labels.len() == 1 && any_of.is_empty()).then(|| labels[0].as_str());
    let current = |props: &[String], presence: &[String]| one.is_some_and(|l| graph.prop_columns_current(l, props, presence));
    let n = population as u64;
    let mut total = 0u64;
    for p in &reads.props {
        if current(std::slice::from_ref(p), &[]) {
            continue;
        }
        let member = named.iter().filter_map(|l| graph.prop_member_bytes(l, p)).max().unwrap_or(0);
        total = total.saturating_add(member.saturating_mul(n));
    }
    for p in reads.presence_only() {
        if current(&[], std::slice::from_ref(&p)) {
            continue;
        }
        total = total.saturating_add(n.saturating_mul(8));
    }
    Some(total)
}

/// Whether a walk of `source` reading `reads` over `population` members
/// would gather past the room its statement has
/// ([`crate::stmt_memory::gathering_room`], ledger L-2636): the estimate and
/// the room where it would; `None` where it would not, or where no room or
/// no estimate can be told.
fn walk_past_room(graph: &Graph, source: &Source, reads: &Reads, population: usize) -> Option<(u64, u64)> {
    let room = crate::stmt_memory::gathering_room()?;
    let estimate = gathering_estimate(graph, source, reads, population)?;
    (estimate > room).then_some((estimate, room))
}

/// Correct the estimate of the columns a walk of `source` gathers by what a
/// walk in batches of all its `population` members gathered of each
/// (ledger L-2636): `measured`, aligned with `reads`' properties, where
/// every batch gathered the column ([`Graph::note_prop_member_bytes_held`]).
/// A walk the estimate put past its room keeps nothing, so a column its
/// room holds that the sample put past it was walked in batches on every
/// run, and never kept; measured, it is walked whole on the next run, and
/// kept. A measure a write outgrew is given up at the share, never
/// refused, and its batches measure it again. Only a walk of one label,
/// whose columns the cache keeps.
fn note_columns_measured(graph: &Graph, source: &Source, reads: &Reads, population: usize, measured: &[Option<u64>]) {
    let Source::Nodes { labels, any_of } = source else {
        return;
    };
    let [label] = labels.as_slice() else {
        return;
    };
    if !any_of.is_empty() {
        return;
    }
    for (p, bytes) in reads.props.iter().zip(measured) {
        if let Some(bytes) = bytes {
            graph.note_prop_member_bytes_held(label, p, *bytes, population);
        }
    }
}

/// The members a batch of a walk of `population` members, its columns
/// estimated at `estimate` bytes, holds within half of `room` (ledger
/// L-2636): the other half is left for what its statement holds beside the
/// batch. At least one, and at most the batch the aggregate walk takes over
/// a large label.
fn members_for_room(graph: &Graph, room: u64, estimate: u64, population: usize) -> usize {
    let member = (estimate / (population.max(1) as u64)).max(1);
    usize::try_from((room / 2) / member)
        .unwrap_or(usize::MAX)
        .clamp(1, graph.columnar_agg_batch_size().max(1))
}

/// The members of a walk of `source`, or `None` for a walk of
/// relationships.
fn walk_members(graph: &Graph, source: &Source) -> Result<Option<std::sync::Arc<Vec<u64>>>, RunError> {
    Ok(match source {
        Source::Nodes { labels, any_of } if labels.is_empty() && !any_of.is_empty() => {
            Some(graph.members_any(any_of).map_err(RunError::Graph)?.to_arc_vec())
        }
        Source::Nodes { labels, .. } => Some(graph.members_all(labels).map_err(RunError::Graph)?.to_arc_vec()),
        Source::Rels { .. } => None,
    })
}

/// The labels and the members of a walk of `source` — over `over`, where
/// given — by which its gathering is noted on its statement (ledger
/// L-2636): `None` for a walk of relationships, or of no label, or of any of
/// several.
fn walk_noted_as(graph: &Graph, source: &Source, over: Option<&std::sync::Arc<Vec<u64>>>) -> Option<(Vec<String>, usize)> {
    let Source::Nodes { labels, any_of } = source else {
        return None;
    };
    if labels.is_empty() || !any_of.is_empty() {
        return None;
    }
    let members = match over {
        Some(over) => over.len(),
        None => labels.iter().map(|l| graph.count_label_nodes(l)).min().map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX)),
    };
    Some((labels.clone(), members))
}

/// A walk of `source` reading `reads` — over `over`, where given — and
/// `None`, the general path left to answer, where its statement would have
/// been refused for what it gathered (ledger L-2636): past its share with the
/// pool full, it gives up there instead, counted by `road`, and is noted on
/// its statement. Never by an estimate before it reads: the general path may
/// hold more than this walk, so a statement whose walk would have been
/// answered walks as before. A walk of the same columns over members that
/// would reach the room again by what a noted one reached declines before it
/// reads ([`crate::stmt_memory::gathering_gave_up_before`]): only after a
/// give-up, so only in a statement its share would have refused. A statement
/// no share bounds, or a walk inside a read that gives up at its share
/// already ([`crate::stmt_memory::gives_up_for_its_room`]), walks as
/// before.
fn load_walk_in_room(
    graph: &Graph,
    road: usize,
    source: &Source,
    reads: &Reads,
    over: Option<std::sync::Arc<Vec<u64>>>,
    budget_rows: Option<usize>,
    params: &BTreeMap<String, Value>,
) -> Result<Option<Walk>, RunError> {
    if !crate::stmt_memory::gives_up_for_its_room() {
        return load_walk_budgeted(graph, source, reads, over, budget_rows, params);
    }
    let noted = walk_noted_as(graph, source, over.as_ref());
    if let Some((labels, members)) = &noted {
        if crate::stmt_memory::gathering_gave_up_before(labels, &reads.props, *members) {
            counted!("interp.columnar walk declined: its columns gave up past its statement's room before");
            crate::stmt_memory::note_gathering_declined(road);
            return Ok(None);
        }
    }
    let (walked, given_up) =
        crate::stmt_memory::give_up_at_share(|| load_walk_budgeted(graph, source, reads, over, budget_rows, params));
    match crate::stmt_memory::finished_or_gave_up(walked, given_up.is_some())? {
        Some(walked) => Ok(walked),
        None => {
            counted!("interp.columnar walk gave up past its statement's room: the general path answers");
            crate::stmt_memory::note_gathering_given_up(road);
            if let Some((labels, members)) = &noted {
                crate::stmt_memory::note_gathering_gave_up(labels, &reads.props, *members, given_up.unwrap_or(0));
            }
            Ok(None)
        }
    }
}

/// The key a walk of `source` reading `reads` is noted by on its graph
/// when it gives up at its share ([`crate::WalkKey`], ledger L-2404); `None`
/// for a walk of relationships.
fn walk_key(source: &Source, reads: &Reads) -> Option<crate::WalkKey> {
    let Source::Nodes { labels, any_of } = source else {
        return None;
    };
    Some(crate::WalkKey::of(labels, any_of, &reads.props, &reads.presence_only()))
}

/// Whether a walk of `source` reading `reads` gave up in a statement before
/// this one having reached at least the room this statement has under its
/// share ([`Graph::walk_gave_up_lately`], ledger L-2404): it needs more than
/// it reached, so it would read to the share and give up again, and the lane
/// declines it, as after a give-up in its own statement, and notes so on the
/// statement, whose later lanes decline it at once. Asked after the walk's
/// columns' currency: a walk whose columns are current reads nothing. A
/// statement no share bounds walks, as it cannot give up.
fn walk_declined_lately(graph: &Graph, source: &Source, reads: &Reads) -> bool {
    let (Some(room), Some(key)) = (crate::stmt_memory::current_room(), walk_key(source, reads)) else {
        return false;
    };
    if !graph.walk_gave_up_lately(&key, room) {
        return false;
    }
    counted!("interp.a lane declined a walk that gave up at its share in an earlier statement");
    if let Source::Nodes { labels, .. } = source {
        crate::stmt_memory::note_walk_gave_up(labels);
    }
    true
}

/// Note that a walk of `source` reading `reads` gave up at its share (ledger
/// L-2404): on its statement, whose later lanes decline it
/// ([`crate::stmt_memory::note_walk_gave_up`]), and on its graph, with how
/// far it reached when it gave up (`reached`, from
/// [`crate::stmt_memory::give_up_at_share`]), for the statements after it
/// ([`walk_declined_lately`]).
fn note_gave_up(graph: &Graph, source: &Source, reads: &Reads, reached: Option<u64>) {
    if let Source::Nodes { labels, .. } = source {
        crate::stmt_memory::note_walk_gave_up(labels);
    }
    if let (Some(reached), Some(key)) = (reached, walk_key(source, reads)) {
        graph.note_walk_gave_up(key, reached);
    }
}

/// What each value column of `reads` holds a member, from the first window
/// of the labels' members (or of the population `over` supplied) read as the
/// walk reads them, and how many members there are, where the walk of every
/// member would be too wide to read whole ([`too_wide_to_read_whole`], ledger
/// L-2126). `None` where it would not, or where the members are too few to
/// judge from a window.
fn first_window_too_wide(
    graph: &Graph,
    labels: &[String],
    source: &Source,
    reads: &Reads,
    over: Option<&std::sync::Arc<Vec<u64>>>,
) -> Result<Option<(Vec<u64>, usize)>, RunError> {
    // The members' count and their first window, read from the view: no
    // copy of a label's members is made to take sixteen of them.
    let (n, window): (usize, Vec<u64>) = match over {
        Some(over) => (over.len(), over.iter().take(STREAM_FIRST_WINDOW).copied().collect()),
        None => {
            let members = graph.members_all(labels).map_err(RunError::Graph)?;
            (members.len(), members.iter().take(STREAM_FIRST_WINDOW).collect())
        }
    };
    if n <= STREAM_FIRST_WINDOW.saturating_mul(2) {
        return Ok(None);
    }
    let window = std::sync::Arc::new(window);
    let Some(first) = load_walk_exact(graph, source, reads, Some(window), None, Vec::new())? else {
        return Ok(None);
    };
    let len = first.members.len().max(1) as u64;
    let held = crate::stmt_memory::Charge::new();
    if !too_wide_to_read_whole(graph, &held, (walk_bytes(&first) / len).saturating_mul(n as u64)) {
        return Ok(None);
    }
    Ok(Some((first.columns.iter().map(|col| col.held_bytes() / len).collect(), n)))
}

/// What [`cut_to_narrow`] made of a seed's filter (ledger L-2404).
enum Cut {
    /// The ids its narrow conjuncts keep, or `None` where the filter made of
    /// them declined.
    To(Option<std::sync::Arc<Vec<u64>>>),
    /// None of its conjuncts is narrow.
    Nothing,
    /// Every one of them is: there is nothing to cut.
    Whole,
}

/// A seed's filter cut down to its conjuncts over narrow columns (ledger
/// L-2404): those [`narrow_conjuncts`] takes by `widths`, what each value
/// column of `reads` holds a member, over `n` members. The conjuncts left out
/// are the WHERE's, which judges every start the filter keeps, as it judges
/// one a conjunct the filter does not take is left to (ledger L-2284). The cut
/// filter's ids are [`filter_ids_mode`]'s over `over`, the population the
/// filter was supplied, where it was: column-at-a-time over the columns the
/// cache holds current, and a walk of the labels otherwise, which keeps what
/// it reads for the next statement. `pred` is the filter as written and
/// `rw` as the column evaluator rewrote it: each conjunct of the one is a run
/// of the other's (a label test of several labels is one test per label).
#[allow(clippy::too_many_arguments)]
fn cut_to_narrow(
    graph: &Graph,
    labels: &[String],
    var: &str,
    pred: &Expr,
    rw: &Expr,
    reads: &Reads,
    widths: &[u64],
    n: usize,
    over: Option<std::sync::Arc<Vec<u64>>>,
    params: &BTreeMap<String, Value>,
    note: Noting,
) -> Result<Cut, RunError> {
    let held = crate::stmt_memory::Charge::new();
    let Some((narrow, _)) = narrow_conjuncts(graph, &held, rw, reads, widths, n) else {
        return Ok(Cut::Nothing);
    };
    let rewritten = rw.conjuncts();
    let written = pred.conjuncts();
    let mut kept: Vec<Expr> = Vec::new();
    let mut at = 0usize;
    for c in &written {
        let Some(one) = rewrite(c, var, Kind::Node, &mut Reads::default()) else {
            return Ok(Cut::Nothing);
        };
        let Some(run) = rewritten.get(at..at.saturating_add(one.conjuncts().len())) else {
            return Ok(Cut::Nothing);
        };
        at += run.len();
        if run.iter().all(|r| narrow.iter().any(|t| std::ptr::eq(*t, *r))) {
            kept.push((*c).clone());
        }
    }
    if at != rewritten.len() || kept.is_empty() {
        return Ok(Cut::Nothing);
    }
    if kept.len() == written.len() {
        return Ok(Cut::Whole);
    }
    counted!("interp.seed column filter cut to its narrow conjuncts: its columns are too wide to read whole");
    crate::stmt_memory::SEED_FILTERS_CUT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let cut = Expr::join(kept, Expr::And).expect("non-empty");
    Ok(Cut::To(filter_ids_mode(graph, labels, var, &cut, params, over, false, None, None, false, true, None, note)?))
}

/// One intermediate, non-breaking WITH of a columnar stage: its items
/// rewritten over the scanned variable and the aliases before it, plus
/// its WHERE.
struct ChainWith {
    items: Vec<Expr>,
    columns: Vec<String>,
    where_: Option<Expr>,
}

/// One step of the chain: a WITH, or an UNWIND — a per-row list product
/// (`UNWIND [{self: br.chestnutSpread, peer: br.chestnutSeason}, {…}] AS pair`), each
/// element bound as the alias before the rest of the chain runs.
enum ChainStep {
    With(ChainWith),
    Unwind { list: Expr, alias: String },
}

/// How the breaker consumes the chain's rows: a plain projection (ordered,
/// paged, post-WHERE), or an aggregating one through the shared fold
/// (`WITH iso AS iso3, sum(CASE …) AS targeted, … ORDER BY … LIMIT 250`).
enum Breaker {
    Project {
        items: Vec<Expr>,
        order: Vec<OrderItem>,
        /// When every ORDER BY item names a projected column, the columns
        /// are the keys — no key vector per row.
        by_column: Option<Vec<(usize, bool)>>,
    },
    Fold {
        items: Vec<Item>,
        order: Vec<(usize, bool)>,
        /// An item with an aggregate NESTED in it (`sum(m.length) /
        /// toFloat(count(m))`): the fold's own columns — keys, top-level
        /// aggregates and each lifted aggregate under a hidden name — and
        /// the projection over them that yields the breaker's columns,
        /// ordered and paged there (see `split_nested_aggregates`).
        fin: Option<Box<(Vec<String>, Final)>>,
    },
}

/// The stage head as a column walk: `MATCH (n…) [WHERE p] WITH <exprs over
/// n> AS … [WITH …] <breaker>`, where the breaker is a non-aggregating
/// WITH or RETURN with ORDER BY / SKIP / LIMIT over the aliases. The
/// degree histogram — `MATCH (n) WITH n, count{(n)--()} AS d WITH d ORDER
/// BY d …` — built a node and a row per member (1.79M of them, 10 s on
/// the production port) to carry one integer the adjacency table had.
struct StagePlan {
    source: Source,
    pred: Option<Expr>,
    reads: Reads,
    /// What the predicate ALONE reads. `reads` also holds the chain's and
    /// the breaker's, and a label an item tests (`m:Comment AS isComment`)
    /// kept the predicate from being judged column-at-a-time, although the
    /// predicate itself read no label.
    pred_reads: Reads,
    chain: Vec<ChainStep>,
    /// The breaker's columns, and how it consumes the rows.
    columns: Vec<String>,
    breaker: Breaker,
    skip: Option<Expr>,
    limit: Option<Expr>,
    /// The breaker's post-WHERE (a WITH's), over its own aliases.
    post_where: Option<Expr>,
    /// Fix 57: the breaker items that are the scanned node ITSELF (`WITH n
    /// …`). Each is a `Null` placeholder in `items`; the member id rides as
    /// a trailing column through the ordering and paging, and the survivors
    /// alone are materialised into these slots — the projection
    /// recogniser's `ProjItemPlan::Bare`, brought to the stage.
    bare: Vec<usize>,
}

fn recognise_stage(
    prefix: &[Clause],
    breaker: &Clause,
    rest_after: &[Clause],
    // The names the stage's ONE input row carries in (`try_columnar_stage`
    // binds them as the walk's variables): readable wherever an alias is.
    carried: &[String],
) -> Option<StagePlan> {
    let [m @ Clause::Match { .. }, withs @ ..] = prefix else {
        return None;
    };
    let (var, kind, source, full_where) = recognise_source(m)?;
    // A carried name the pattern re-uses is a BOUND node, not a scan of its
    // label: the general path matches it.
    if carried.contains(&var) {
        return None;
    }
    // See `recognise_projection`: an identity equality stays the general
    // path's one-get seek (`MATCH (n) WHERE id(n) = $id …` would otherwise
    // walk every node of the store).
    if crate::interp::id_seek_expr(full_where.as_ref(), &var).is_some() {
        return None;
    }
    let mut reads = Reads::default();
    let pred = match &full_where {
        None => None,
        Some(w) => Some(rewrite(w, &var, kind, &mut reads)?),
    };
    // The predicate is rewritten first into `reads` as well, so both name
    // every local alike.
    let mut pred_reads = Reads::default();
    if let Some(w) = &full_where {
        rewrite(w, &var, kind, &mut pred_reads)?;
    }
    // A surviving graph-dependent subquery has no hooks in this stage:
    // `rewrite` passes an EXISTS/COUNT whose pattern STARTS from another
    // variable through untouched, and the chain evaluated it hook-less —
    // every spelling of `MATCH (w:K) WHERE EXISTS { MATCH (parent:K)-[:HAS]
    // ->(w) … } RETURN w.id` errored "EXISTS {} requires a graph context"
    // with the columnar paths on. Decline to the interp path, as the
    // projection and aggregate recognisers do.
    if pred.as_ref().is_some_and(contains_opaque) {
        return None;
    }
    // Each intermediate WITH: rewritable items over the variable and the
    // aliases so far. A bare `WITH n` alone is the general path's (every
    // differential test forces it that way); a bare `n` beside other items
    // is carried in name only — nothing after the chain may read it.
    // The scanned variable is in scope until a WITH drops it: a WITH
    // rebinds the scope to its items, an UNWIND adds to it. Reading it
    // after a WITH that dropped it is what the general path refuses.
    let mut aliases: Vec<String> = carried.to_vec();
    let mut chain = Vec::with_capacity(withs.len());
    let mut var_in_scope = true;
    // OUT OF SCOPE, THE VARIABLE IS A SUBQUERY'S OWN (ledger L-2443). Its
    // free variables do not show a subquery's names, and `rewrite` lifts a
    // pattern from the scanned variable into a probe of the scanned node: after
    // `WITH c.n AS n`, a RETURN's `EXISTS { (c)-[:STOWED_IN]->() }` reads a
    // new `c`, true on every row while any crate is stowed, and the lane
    // answered for each scanned crate, false for one not stowed. Each site
    // below where the variable is out of scope declines one that names it.
    let dropped_read = |e: &Expr, in_scope: bool| !in_scope && subquery_names(e, &var);
    for c in withs {
        if let Clause::Unwind { expr, alias } = c {
            let mut allowed: Vec<String> = aliases.clone();
            if var_in_scope {
                allowed.push(var.clone());
            }
            // Re-declaring a name in scope (an alias, a carried name) is the
            // general path's to refuse.
            if !reads_only(expr, &allowed)
                || dropped_read(expr, var_in_scope)
                || *alias == var
                || aliases.contains(alias)
            {
                return None;
            }
            let list = rewrite(expr, &var, kind, &mut reads)?;
            if contains_opaque(&list) {
                return None;
            }
            chain.push(ChainStep::Unwind {
                list,
                alias: alias.clone(),
            });
            aliases.push(alias.clone());
            continue;
        }
        let Clause::With { proj, where_ } = c else {
            return None;
        };
        if proj.star
            || proj.distinct
            || !proj.order.is_empty()
            || proj.skip.is_some()
            || proj.limit.is_some()
        {
            return None;
        }
        let pure_carry =
            proj.items.len() == 1 && matches!(&proj.items[0].expr, Expr::Var(v) if *v == var);
        if pure_carry {
            return None;
        }
        let mut allowed: Vec<String> = aliases.clone();
        if var_in_scope {
            allowed.push(var.clone());
        }
        let mut items = Vec::with_capacity(proj.items.len());
        let mut columns = Vec::with_capacity(proj.items.len());
        let mut next_aliases: Vec<String> = Vec::new();
        let mut carries_var = false;
        for (i, it) in proj.items.iter().enumerate() {
            let name = it
                .alias
                .clone()
                .or_else(|| it.text.clone())
                .unwrap_or_else(|| column_name(&it.expr, i));
            if name == var {
                if !matches!(&it.expr, Expr::Var(v) if *v == var) || !var_in_scope {
                    return None; // shadowing, or carrying what is not in scope
                }
                carries_var = true;
                continue; // carried in name only
            }
            if !reads_only(&it.expr, &allowed) || dropped_read(&it.expr, var_in_scope) {
                return None;
            }
            let ri = rewrite(&it.expr, &var, kind, &mut reads)?;
            // A surviving graph-dependent subquery has no hooks in this columnar
            // stage — decline to the interp path (see `recognise`).
            if contains_opaque(&ri) {
                return None;
            }
            items.push(ri);
            columns.push(name.clone());
            next_aliases.push(name);
        }
        let where_ = match where_ {
            None => None,
            Some(w) => {
                let mut allowed2 = next_aliases.clone();
                if carries_var {
                    allowed2.push(var.clone());
                }
                // The WHERE sees the WITH's inputs (openCypher TCK
                // WithWhere7): a subquery's name is the scanned variable when
                // it came in, whether or not the WITH carries it on.
                if !reads_only(w, &allowed2) || dropped_read(w, var_in_scope) {
                    return None;
                }
                let rw = rewrite(w, &var, kind, &mut reads)?;
                if contains_opaque(&rw) {
                    return None;
                }
                Some(rw)
            }
        };
        chain.push(ChainStep::With(ChainWith {
            items,
            columns,
            where_,
        }));
        aliases = next_aliases;
        var_in_scope = carries_var;
    }
    // The breaker.
    let (proj, post_where) = match breaker {
        Clause::With { proj, where_ } => (proj, where_.as_ref()),
        Clause::Return { proj } => (proj, None),
        _ => return None,
    };
    if proj.star || proj.distinct || proj.items.is_empty() {
        return None;
    }
    let mut allowed: Vec<String> = aliases.clone();
    if var_in_scope {
        allowed.push(var.clone());
    }
    // Fix 57: the scanned node itself may LEAVE the stage — `WITH n ORDER
    // BY n.createdAt DESC SKIP … LIMIT …` — as a placeholder column that is
    // hydrated for the survivors alone. Until this held, a bare carry sent
    // the whole stage to the general path, which built a row per member:
    // the inbox listing paged 1,000 of ~38k emails through 125k expression
    // evaluations and an 11k-deep top-k, 294 ms against Neo4j's 113.
    let bare: Vec<usize> = proj
        .items
        .iter()
        .enumerate()
        .filter(|(_, it)| matches!(&it.expr, Expr::Var(v) if *v == var))
        .map(|(i, _)| i)
        .collect();
    if !bare.is_empty() && !var_in_scope {
        return None; // carrying what an earlier WITH dropped
    }
    // A bare carry under ANOTHER name (`WITH n AS m ORDER BY m.x`) declines:
    // the ORDER BY reads the alias, and `rewrite` maps reads of the scanned
    // variable only, so `m.x` read the null placeholder and the top-k sorted
    // nulls — `MATCH (m:Message) WITH m AS mm ORDER BY mm.n DESC LIMIT 3
    // RETURN mm.sq` hydrated the first three members by id instead of the
    // three largest (found 2026-09-24). The general path answers it.
    if bare
        .iter()
        .any(|&i| proj.items[i].alias.as_deref().is_some_and(|a| a != var))
    {
        return None;
    }
    // A bare carry is a TOP-K's: a plain limit over the carry is the seed's
    // to cut (fix 52 reads only its first members), and this stage would
    // walk the whole label's columns to page it.
    if !bare.is_empty() && proj.order.is_empty() {
        return None;
    }
    if proj
        .items
        .iter()
        .any(|it| !reads_only(&it.expr, &allowed) || dropped_read(&it.expr, var_in_scope))
    {
        return None;
    }
    // Nothing after the breaker may read the variable unless it leaves in
    // the rows (a bare carry): otherwise it is not there to read.
    if bare.is_empty() {
        for c in rest_after {
            match crate::interp::clause_mentions_pub(c) {
                Some(names) if !names.contains(&var) => {}
                _ => return None,
            }
        }
    }
    let aggregating = proj
        .items
        .iter()
        .any(|it| contains_aggregate_call(&it.expr));
    if aggregating && !bare.is_empty() {
        return None; // a node as an aggregate's group key: the general path's
    }
    let (columns, breaker) = if aggregating {
        // `count(v)` over the variable is `count(*)`; over an alias it is
        // a real count of non-null values (aggregating_items keeps it).
        // Fix 86: so is `count(DISTINCT v)` while a member is one row. An
        // UNWIND in the chain gives it a row per element (ledger L-2412):
        // counted as rows, a list naming a value twice counted its member
        // twice under it, and a count not keyed by the element counted every
        // element. After one the call becomes the stage's member count,
        // which counts each member once in each group (ledger L-2414).
        let one_row_a_member = !chain.iter().any(|s| matches!(s, ChainStep::Unwind { .. }));
        let members_counted = |p: &Projection| star_distinct_counts(p, &var, one_row_a_member);
        let proj = &members_counted(proj);
        match split_nested_aggregates(proj)? {
            None => {
                let (items, columns) = aggregating_items(proj, &var, kind, &mut reads)?;
                let order = order_over(proj, &columns)?;
                (
                    columns,
                    Breaker::Fold {
                        items,
                        order,
                        fin: None,
                    },
                )
            }
            Some((inner, fin)) => {
                // The lifted aggregates too: `count(DISTINCT v)` nested in an
                // item counts members as a top-level one does.
                let inner = members_counted(&inner);
                let (items, inner_columns) = aggregating_items(&inner, &var, kind, &mut reads)?;
                counted!("interp.columnar stage lifted an aggregate nested in a breaker item");
                (
                    fin.columns.clone(),
                    Breaker::Fold {
                        items,
                        order: Vec::new(),
                        fin: Some(Box::new((inner_columns, fin))),
                    },
                )
            }
        }
    } else {
        let mut items = Vec::with_capacity(proj.items.len());
        let mut columns = Vec::with_capacity(proj.items.len());
        for (i, it) in proj.items.iter().enumerate() {
            columns.push(
                it.alias
                    .clone()
                    .or_else(|| it.text.clone())
                    .unwrap_or_else(|| column_name(&it.expr, i)),
            );
            items.push(if bare.contains(&i) {
                Expr::Null // the placeholder the survivors' hydration fills
            } else if matches!(breaker, Clause::Return { .. }) || !proj.order.is_empty() {
                // `WITH c, rand() AS r ORDER BY r LIMIT n` too: the item is
                // evaluated once a row, and its column is what is sorted by
                // and what is handed on.
                rewrite_drawn(&it.expr, &var, kind, &mut reads)?
            } else {
                rewrite(&it.expr, &var, kind, &mut reads)?
            });
        }
        let mut order_allowed: Vec<String> = allowed.clone();
        order_allowed.extend(columns.iter().cloned());
        if crate::pipeline::orders_by_a_column_named_as_a_var(proj, true, |v| v == var) {
            return None;
        }
        let mut order = Vec::with_capacity(proj.order.len());
        for o in &proj.order {
            if !reads_only(&o.expr, &order_allowed) || dropped_read(&o.expr, var_in_scope) {
                return None;
            }
            order.push(OrderItem {
                expr: rewrite_drawn(&o.expr, &var, kind, &mut reads)?,
                desc: o.desc,
            });
        }
        let by_column: Option<Vec<(usize, bool)>> = proj
            .order
            .iter()
            .map(|o| {
                let ix = match &o.expr {
                    Expr::Var(v) => columns.iter().position(|c| c == v),
                    e => proj.items.iter().position(|it| it.expr == *e),
                }?;
                Some((ix, o.desc))
            })
            .collect();
        (
            columns,
            Breaker::Project {
                items,
                order,
                by_column,
            },
        )
    };
    for e in [&proj.skip, &proj.limit].into_iter().flatten() {
        if !reads_only(e, &[]) {
            return None;
        }
    }
    let post_where = match post_where {
        None => None,
        Some(w) => {
            // A post-WHERE over a bare carry would read the node through a
            // column the rewrite has already turned into walk locals.
            // After an aggregation the inputs are gone for it.
            if !bare.is_empty()
                || !reads_only(w, &columns)
                || dropped_read(w, var_in_scope && !aggregating)
            {
                return None;
            }
            Some(rewrite(w, &var, kind, &mut reads)?)
        }
    };
    // The breaker's items, ORDER BY keys and post-WHERE are evaluated
    // hook-less too: a `COUNT { MATCH (parent:K)-[:HAS]->(w) WHERE … }`
    // item (an EXISTS/COUNT whose pattern starts from another variable
    // survives `rewrite` untouched) errored "COUNT {} requires a graph
    // context". One check over the finished plan, as the projection and
    // aggregate recognisers apply per item.
    let breaker_opaque = match &breaker {
        Breaker::Project { items, order, .. } => {
            items.iter().any(contains_opaque) || order.iter().any(|o| contains_opaque(&o.expr))
        }
        Breaker::Fold { items, .. } => items.iter().any(item_opaque),
    };
    if breaker_opaque || post_where.as_ref().is_some_and(contains_opaque) {
        return None;
    }
    Some(StagePlan {
        source,
        pred,
        reads,
        pred_reads,
        chain,
        columns,
        breaker,
        skip: proj.skip.clone(),
        limit: proj.limit.clone(),
        post_where,
        bare,
    })
}

/// Whether `e` contains an aggregate call anywhere.
fn contains_aggregate_call(e: &Expr) -> bool {
    let mut found = false;
    walk_expr(e, &mut |x| {
        if let Expr::Call { name, .. } = x {
            if is_aggregate_fn(name) {
                found = true;
            }
        }
    });
    found
}

/// The hidden fold column an aggregate lifted out of a breaker item folds
/// into — NUL-prefixed, so no name a statement binds can collide with it.
fn hidden_aggregate(i: usize) -> String {
    format!("\u{0}agg{i}")
}

/// `e` with every aggregate call in it replaced by its hidden fold column
/// (`hidden_aggregate`), each distinct call lifted into `lifted` once —
/// `None` for an expression shape this walk does not cover, or an
/// aggregate over an aggregate (which the general path refuses by name).
fn lift_aggregates(e: &Expr, lifted: &mut Vec<Expr>) -> Option<Expr> {
    if let Expr::Call {
        name, args, star, ..
    } = e
    {
        if *star || is_aggregate_fn(name) {
            if args.iter().any(contains_aggregate_call) {
                return None;
            }
            let i = match lifted.iter().position(|x| x == e) {
                Some(i) => i,
                None => {
                    lifted.push(e.clone());
                    lifted.len() - 1
                }
            };
            return Some(Expr::Var(hidden_aggregate(i)));
        }
    }
    let l = |x: &Expr, lifted: &mut Vec<Expr>| lift_aggregates(x, lifted).map(Box::new);
    Some(match e {
        Expr::Var(_)
        | Expr::Param(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::Bool(_)
        | Expr::Null => e.clone(),
        Expr::Prop(b, k) => Expr::Prop(l(b, lifted)?, k.clone()),
        Expr::Not(a) => Expr::Not(l(a, lifted)?),
        Expr::Neg(a) => Expr::Neg(l(a, lifted)?),
        Expr::And(a, b) => Expr::And(l(a, lifted)?, l(b, lifted)?),
        Expr::Or(a, b) => Expr::Or(l(a, lifted)?, l(b, lifted)?),
        Expr::Xor(a, b) => Expr::Xor(l(a, lifted)?, l(b, lifted)?),
        Expr::Bin(op, a, b) => Expr::Bin(*op, l(a, lifted)?, l(b, lifted)?),
        Expr::In(a, b) => Expr::In(l(a, lifted)?, l(b, lifted)?),
        Expr::Index(a, b) => Expr::Index(l(a, lifted)?, l(b, lifted)?),
        Expr::IsNull { of, negated } => Expr::IsNull {
            of: l(of, lifted)?,
            negated: *negated,
        },
        Expr::List(items) => Expr::List(
            items
                .iter()
                .map(|x| lift_aggregates(x, lifted))
                .collect::<Option<_>>()?,
        ),
        Expr::Map(pairs) => Expr::Map(
            pairs
                .iter()
                .map(|(k, v)| Some((k.clone(), lift_aggregates(v, lifted)?)))
                .collect::<Option<_>>()?,
        ),
        Expr::Case {
            subject,
            arms,
            otherwise,
        } => Expr::Case {
            subject: match subject {
                Some(s) => Some(l(s, lifted)?),
                None => None,
            },
            arms: arms
                .iter()
                .map(|(w, t)| Some((lift_aggregates(w, lifted)?, lift_aggregates(t, lifted)?)))
                .collect::<Option<_>>()?,
            otherwise: match otherwise {
                Some(o) => Some(l(o, lifted)?),
                None => None,
            },
        },
        Expr::Call {
            name,
            distinct,
            args,
            star,
        } => Expr::Call {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|x| lift_aggregates(x, lifted))
                .collect::<Option<_>>()?,
            star: *star,
        },
        _ => return None,
    })
}

/// An aggregating breaker whose items NEST an aggregate in an expression —
/// SNB BI bi1's `sum(message.length) / toFloat(count(message)) AS
/// averageMessageLength` — split into the fold the stage runs and the
/// projection over it that yields the breaker's own columns: the fold keeps
/// each key and top-level aggregate under its column name and folds each
/// nested aggregate into a hidden column; the projection computes every
/// item from those and carries the breaker's ORDER BY / SKIP / LIMIT.
/// `Some(None)` when no item nests one — the fold IS the breaker, as
/// before. `None` declines: a shape the lift does not cover, or a projected
/// expression or ORDER BY reading anything but the fold's columns (a group
/// key re-spelt rather than named, a variable, a subquery).
///
/// Until this held, one such item sent bi1's whole stage to the general
/// path, which decoded each of its 2.1M messages in full at SF3 to fold
/// three properties of them.
fn split_nested_aggregates(proj: &Projection) -> Option<Option<(Projection, Final)>> {
    let top_level =
        |e: &Expr| matches!(e, Expr::Call { name, star, .. } if *star || is_aggregate_fn(name));
    if !proj
        .items
        .iter()
        .any(|it| !top_level(&it.expr) && contains_aggregate_call(&it.expr))
    {
        return Some(None);
    }
    if proj.star || proj.distinct {
        return None;
    }
    let columns: Vec<String> = proj
        .items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            it.alias
                .clone()
                .or_else(|| it.text.clone())
                .unwrap_or_else(|| column_name(&it.expr, i))
        })
        .collect();
    let mut inner: Vec<ProjItem> = Vec::new();
    let mut fin_items: Vec<Expr> = Vec::with_capacity(proj.items.len());
    let mut lifted: Vec<Expr> = Vec::new();
    for (it, col) in proj.items.iter().zip(&columns) {
        if top_level(&it.expr) || !contains_aggregate_call(&it.expr) {
            // A key or a top-level aggregate: folded under its own name.
            inner.push(ProjItem::synthetic(it.expr.clone(), Some(col.clone())));
            fin_items.push(Expr::Var(col.clone()));
        } else {
            fin_items.push(lift_aggregates(&it.expr, &mut lifted)?);
        }
    }
    let mut order = Vec::with_capacity(proj.order.len());
    for o in &proj.order {
        order.push(OrderItem {
            expr: lift_aggregates(&o.expr, &mut lifted)?,
            desc: o.desc,
        });
    }
    let fold_columns: Vec<String> = inner
        .iter()
        .filter_map(|it| it.alias.clone())
        .chain((0..lifted.len()).map(hidden_aggregate))
        .collect();
    for (i, agg) in lifted.into_iter().enumerate() {
        inner.push(ProjItem::synthetic(agg, Some(hidden_aggregate(i))));
    }
    // The projection is evaluated over the fold's columns alone (and, for
    // ORDER BY, its own), hook-less.
    let mut allowed = fold_columns;
    allowed.extend(columns.iter().cloned());
    if fin_items
        .iter()
        .chain(order.iter().map(|o| &o.expr))
        .any(|e| !reads_only(e, &allowed) || contains_opaque(e))
    {
        return None;
    }
    Some(Some((
        Projection {
            distinct: false,
            star: false,
            items: inner,
            order: Vec::new(),
            skip: None,
            limit: None,
        },
        Final {
            items: fin_items,
            columns,
            order,
            skip: proj.skip.clone(),
            limit: proj.limit.clone(),
        },
    )))
}

/// Visit every sub-expression (pre-order), shallowly over the variants the
/// rewrite knows; anything else is a leaf.
fn walk_expr(e: &Expr, f: &mut dyn FnMut(&Expr)) {
    f(e);
    match e {
        Expr::Prop(b, _) | Expr::Not(b) | Expr::Neg(b) => walk_expr(b, f),
        Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Bin(_, a, b)
        | Expr::In(a, b)
        | Expr::Index(a, b) => {
            walk_expr(a, f);
            walk_expr(b, f);
        }
        Expr::IsNull { of, .. } => walk_expr(of, f),
        Expr::List(items) => items.iter().for_each(|x| walk_expr(x, f)),
        Expr::Call { args, .. } => args.iter().for_each(|x| walk_expr(x, f)),
        Expr::Case {
            subject,
            arms,
            otherwise,
        } => {
            if let Some(s) = subject {
                walk_expr(s, f);
            }
            for (w, t) in arms {
                walk_expr(w, f);
                walk_expr(t, f);
            }
            if let Some(o) = otherwise {
                walk_expr(o, f);
            }
        }
        _ => {}
    }
}

/// Walk the chain from the current scope: each WITH binds its aliases
/// and filters; each UNWIND multiplies — `null` and `[]` yield nothing,
/// and a non-list value is refused exactly as the general path refuses
/// it. The sink sees every row that reaches the breaker.
fn walk_chain(
    steps: &[ChainStep],
    scope: &mut Scope<'_>,
    sink: &mut dyn FnMut(&mut Scope<'_>) -> Result<(), RunError>,
) -> Result<(), RunError> {
    let Some((step, rest)) = steps.split_first() else {
        return sink(scope);
    };
    match step {
        ChainStep::With(w) => {
            let mut vals = Vec::with_capacity(w.items.len());
            for e in &w.items {
                vals.push(eval_with(e, scope, None).map_err(RunError::Eval)?);
            }
            for (c, v) in w.columns.iter().zip(vals) {
                scope.bind(c, v);
            }
            if let Some(p) = &w.where_ {
                let v = eval_with(p, scope, None).map_err(RunError::Eval)?;
                match v.truth() {
                    Some(Truth::True) => {}
                    Some(_) => return Ok(()),
                    None => {
                        return Err(RunError::Semantic(format!(
                            "WHERE takes a boolean, got {}",
                            v.type_name()
                        )));
                    }
                }
            }
            walk_chain(rest, scope, sink)
        }
        ChainStep::Unwind { list, alias } => {
            let v = eval_with(list, scope, None).map_err(RunError::Eval)?;
            sometimes!("interp.columnar stage unwound a list", true);
            match v {
                Value::Null => Ok(()),
                Value::List(items) => {
                    // The list on its statement's meter while this iterates
                    // it (ledger L-2070).
                    let _held = crate::stmt_memory::hold_list(&items)?;
                    for it in (items).iter().cloned() {
                        scope.bind(alias, it);
                        walk_chain(rest, scope, sink)?;
                    }
                    Ok(())
                }
                // A value that is not a list unwinds as itself, once, as the
                // general path and Neo4j unwind it (ledger L-2176).
                other => {
                    scope.bind(alias, other);
                    walk_chain(rest, scope, sink)
                }
            }
        }
    }
}

/// Run the stage head as a column walk — `None` declines to the general
/// path. Returns the breaker's rows (ordered and paged, post-WHERE
/// applied) with its aliases as keys.
pub(crate) fn try_columnar_stage(
    graph: &Graph,
    prefix: &[Clause],
    breaker: &Clause,
    rest_after: &[Clause],
    input: &[Row],
    params: &BTreeMap<String, Value>,
) -> Result<Option<(Vec<Row>, usize)>, RunError> {
    if !graph.columnar_scans_enabled() {
        sometimes!("interp.columnar paths switched off", true);
        return Ok(None);
    }
    // As the other lanes: elementId() over imported identities (ledger L-2348).
    if graph.element_id_declines_clauses(prefix.iter().chain(std::iter::once(breaker)).chain(rest_after.iter())) {
        return Ok(None);
    }
    // It reads a stage's hops from adjacency without the matcher: it stands
    // aside while a transaction records them (ledger L-2285).
    // And while it validates its reads with precision locking off: the lane
    // reads no record either (ledger L-2334).
    if graph.validates_reads() {
        counted!("interp.a lane that skips a node's expansion stood aside for a transaction recording its hops");
        return Ok(None);
    }
    if input.len() != 1 {
        return Ok(None); // ONE input row: a stage head, or a statement's constants
    }
    // ONE input row carrying values — a total an earlier stage counted, as
    // in SNB BI bi1's `WITH count(message) AS totalMessageCountInt WITH
    // toFloat(totalMessageCountInt) AS totalMessageCount MATCH (message:
    // Message) …` — is the walk's variables, and the plain WITHs leading the
    // prefix are evaluated over it ONCE. Until this held, a stage carrying
    // anything in went to the general path whole: bi1 decoded each of its
    // 2.1M messages in full at SF3 to fold three properties of them.
    let lead = prefix
        .iter()
        .take_while(|c| matches!(c, Clause::With { .. }))
        .count();
    let mut carried_names: Vec<String> = input[0].keys().cloned().collect();
    for c in &prefix[..lead] {
        let Clause::With { proj, where_ } = c else {
            unreachable!("counted as a WITH above")
        };
        // A filter (a row the WITH may drop), a star, or anything a breaker
        // would carry is the general path's.
        if where_.is_some()
            || proj.star
            || proj.distinct
            || !proj.order.is_empty()
            || proj.skip.is_some()
            || proj.limit.is_some()
            || proj.items.iter().any(|it| contains_aggregate_call(&it.expr))
        {
            return Ok(None);
        }
        carried_names = proj
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| {
                it.alias
                    .clone()
                    .or_else(|| it.text.clone())
                    .unwrap_or_else(|| column_name(&it.expr, i))
            })
            .collect();
    }
    let Some(mut plan) = recognise_stage(&prefix[lead..], breaker, rest_after, &carried_names) else {
        return Ok(None);
    };

    // What the continuation reads of the survivors, read by the walk too,
    // so that they are bound from the label's columns (ledger L-2318).
    //
    // ON A PAGE, ONLY WHERE THEY ARE KEPT ALREADY (ledger L-2333). The
    // commitment extractor's listing (`MATCH (n:Alder {nodeType:
    // 'email', userId: $userId}) WHERE .. WITH n ORDER BY .. DESC LIMIT
    // $limit RETURN n.nodeId, n.subject, n.content, n.rawData, ..`) read the
    // label's email bodies whole and kept them, about 1 GB, to return 50
    // rows: ten at once took a loaded server past its memory ceiling. On a page of
    // at most `LATE_PAGE_ROWS` whose continuation reads a column that would
    // be wide ([`Graph::prop_column_would_be_wide`]), the walk reads the
    // predicate's and the order's columns alone, and each survivor is
    // hydrated from its record projected to what the continuation reads (fix
    // 62).
    let page: Option<usize> = match eval_count(graph, plan.limit.as_ref(), params, "LIMIT") {
        Ok(Some(limit)) => Some(
            eval_count(graph, plan.skip.as_ref(), params, "SKIP")
                .ok()
                .flatten()
                .unwrap_or(0)
                .saturating_add(limit),
        ),
        _ => None,
    };
    let from_columns: Option<String> = match &plan.source {
        Source::Nodes { labels, any_of }
            if labels.len() == 1
                && any_of.is_empty()
                && !plan.bare.is_empty()
                && !matches!(breaker, Clause::Return { .. })
                && !graph.in_txn()
                && continuation_is_projections(rest_after) =>
        {
            let mut wanted: Option<std::collections::BTreeSet<String>> = Some(Default::default());
            for &bi in &plan.bare {
                match (carry_demand_bound_with(rest_after, &plan.columns[bi], &labels[0]), wanted.as_mut()) {
                    (Some(set), Some(w)) => w.extend(set),
                    _ => wanted = None,
                }
            }
            let read_whole = match &wanted {
                Some(w) if matches!(page, Some(k) if k <= LATE_PAGE_ROWS) => {
                    !w.iter().any(|p| graph.prop_column_would_be_wide(&labels[0], p))
                }
                _ => true,
            };
            if !read_whole {
                counted!("interp.columnar stage left its continuation's columns unread for a page's survivors");
            }
            wanted.filter(|_| read_whole).map(|w| {
                for p in w {
                    if !plan.reads.props.contains(&p) {
                        plan.reads.props.push(p);
                    }
                }
                labels[0].clone()
            })
        }
        _ => None,
    };
    let mut carried: Row = input[0].clone();
    for c in &prefix[..lead] {
        let Clause::With { proj, .. } = c else {
            unreachable!("counted as a WITH above")
        };
        let mut next = Row::new();
        for (i, it) in proj.items.iter().enumerate() {
            let name = it
                .alias
                .clone()
                .or_else(|| it.text.clone())
                .unwrap_or_else(|| column_name(&it.expr, i));
            let v = crate::interp::eval_expr(graph, &it.expr, &carried, params)?;
            next.insert(name, v);
        }
        carried = next;
    }
    if !carried.is_empty() {
        counted!("interp.columnar stage carried its input row in as variables");
    }
    // The stage's other half of the scope rule: the prefix after the leading
    // WITHs starts at a MATCH that `recognise_stage` walks, so a name it did
    // not carry is not there to read — `reads_only` refused it.
    let prefix = &prefix[lead..];
    // Relationships a declared index names are the matcher's to read; this walk
    // reads every one of the type.
    if matches!(plan.source, Source::Rels { .. }) && crate::interp::is_sought_for(graph, &prefix[0], &carried, params)? {
        counted!("interp.a columnar stage left its relationships to a declared index");
        return Ok(None);
    }
    // Fix 57's graph-dependent half: a bare carry rides the stage only
    // where its start is NOT selectively seekable. The general path's seed
    // — the same candidates, the same probe — reads a sought minority alone
    // and binds it lean from the columns, while this stage would walk the
    // whole label's columns to page it; so a seek that answers less than
    // half the label (within the seek's cap) keeps the carry there. The
    // inbox page of a user who owns 38k of the 38.6k emails is the stage's;
    // a 500-email user's is the seek's.
    if !plan.bare.is_empty() {
        if let [
            Clause::Match {
                pattern, where_, ..
            },
            ..,
        ] = prefix
        {
            if let (Source::Nodes { labels, .. }, [path]) = (&plan.source, pattern.paths.as_slice())
            {
                let label = labels.first().map(String::as_str);
                if graph.property_seek_worth_probing(label) {
                    let seed = Row::new();
                    let cands = seek_candidates(graph, path, where_.as_ref(), &seed, params)?;
                    if let Some((_, ids)) =
                        best_declared_seek(graph, labels, &cands, crate::PROPERTY_SEEK_MAX_PROBE)?
                    {
                        if graph.property_seek_wins_under(
                            label,
                            ids.len(),
                            crate::PROPERTY_SEEK_MAX_PROBE,
                            2,
                        ) {
                            sometimes!(
                                "interp.columnar stage left a bare carry to its selective seek",
                                true
                            );
                            return Ok(None);
                        }
                    }
                }
            }
        }
    }
    // A TOP-K WHOSE WALK WOULD READ COLUMNS TOO WIDE TO READ WHOLE IS THE
    // GENERAL PATH'S (ledger L-2404), here as in the projection scan, which
    // hands such a statement on to this stage. The walk reads the
    // predicate's, the order's and the items' columns over every member,
    // texts and all, to keep skip + limit rows; the general path cuts its
    // seed's filter down to the conjuncts over narrow columns and drives what
    // they keep a member at a time. Judged from the first window; judged
    // narrow, the walk gives up at its share rather than being refused, and
    // hands on the same way. With the columns current it reads nothing.
    let top_k_labels: Option<&[String]> = match (&plan.source, &plan.breaker) {
        (Source::Nodes { labels, any_of }, Breaker::Project { order, .. })
            if page.is_some()
                && !order.is_empty()
                && plan.pred.is_some()
                && any_of.is_empty()
                && plan.reads.probes.is_empty()
                && plan.reads.degrees.is_empty()
                && !plan.reads.props.is_empty()
                && graph.seed_filter_by_conjunct_enabled()
                && !walk_columns_current(graph, &plan.source, &plan.reads) =>
        {
            Some(labels.as_slice())
        }
        _ => None,
    };
    if let Some(labels) = top_k_labels {
        if crate::stmt_memory::walk_gave_up(labels) {
            counted!("interp.a lane declined a walk that gave up at its share earlier in its statement");
            return Ok(None);
        }
        if walk_declined_lately(graph, &plan.source, &plan.reads) {
            return Ok(None);
        }
        if first_window_too_wide(graph, labels, &plan.source, &plan.reads, None)?.is_some() {
            counted!("interp.columnar stage declined a top-k: its columns are too wide to read whole");
            return Ok(None);
        }
    }
    // SNB BI bi1's fold on the workers (`parallel_stage_fold`); else the one
    // walk on this thread.
    let on_workers = match &plan.breaker {
        Breaker::Fold { items, order, fin } => {
            parallel_stage_fold(graph, &plan, items, order, fin, &carried, params)?
        }
        Breaker::Project { .. } => None,
    };
    let rows: Vec<Vec<Value>> = match on_workers {
        Some(rows) => rows,
        None => match serial_stage_rows(graph, &plan, &carried, params, top_k_labels.is_some())? {
            Some(rows) => rows,
            None => return Ok(None),
        },
    };
    let mut scope = Scope::over(params, &carried, graph.statement_ms(), graph.zone_provider());
    let truth_of = stage_truth;
    // Fix 57: the survivors alone are materialised into the bare slots —
    // the trailing id column comes off first.
    let rows = if plan.bare.is_empty() {
        rows
    } else {
        // Fix 62: a survivor is hydrated to what the CONTINUATION reads of
        // it, not the whole record. The inbox page's continuation reads a
        // dozen of the email's properties and its SPROUTS_FROM adjacency, never
        // the body, yet every one of its 1,000 survivors was decoded in
        // full (fat records on the paged mirror: the orig page stayed
        // 296–357 ms against Neo4j's 107–115 on v121 with the stage
        // running). `carry_demand` follows the carry through the later
        // WITHs under its aliases; a bare use it cannot see through — a
        // whole-node read, a `labels()` call, a star projection, a writing
        // clause — keeps the full record.
        //
        // A node the statement's RETURN outputs is output WHOLE: there is no
        // continuation to read it, and `carry_demand` over none answered the
        // empty set — a node carrying its labels and no property.
        let mut projected: Option<std::collections::BTreeSet<String>> =
            (!matches!(breaker, Clause::Return { .. })).then(Default::default);
        for &bi in &plan.bare {
            match carry_demand(rest_after, &plan.columns[bi]) {
                Some(set) => {
                    if let Some(u) = projected.as_mut() {
                        u.extend(set);
                    }
                }
                None => projected = None,
            }
        }
        // The survivors bound from the label's columns as the walk kept
        // them (ledger L-2318); `None` hydrates each as before.
        let columns = match (&projected, &from_columns) {
            (Some(set), Some(label)) => survivor_columns(graph, label, set)?,
            _ => None,
        };
        let mut hydrated = Vec::with_capacity(rows.len());
        for mut r in rows {
            let Some(Value::Int(id)) = r.pop() else {
                return Err(RunError::Semantic("stage row lost its id".into()));
            };
            let at = columns.as_ref().and_then(|(_, members, _)| members.binary_search(&(id as u64)).ok());
            let node = match (&projected, &columns, at) {
                (Some(_), Some((label, _, cols)), Some(at)) => {
                    counted!("interp.columnar stage bound a survivor from its label's columns");
                    let props: BTreeMap<String, Value> = cols
                        .iter()
                        .filter(|(_, c)| !matches!(c[at], Value::Null))
                        .map(|(p, c)| (p.clone(), c[at].clone()))
                        .collect();
                    Some(crate::materialise::node(id as u64, vec![label.clone()], props))
                }
                (Some(set), _, _) => {
                    counted!(
                        "interp.columnar stage hydrated a survivor projected to its continuation"
                    );
                    graph
                        .node_projected(id as u64, set)
                        .map_err(RunError::Graph)?
                }
                (None, _, _) => graph.node(id as u64).map_err(RunError::Graph)?,
            };
            if node.is_none() {
                crate::interp::gone_from_its_row(graph, id as u64)?;
            }
            for &bi in &plan.bare {
                r[bi] = node.clone().unwrap_or(Value::Null);
            }
            counted!("interp.columnar stage hydrated a bare node for a survivor");
            hydrated.push(r);
        }
        hydrated
    };
    let mut kept: Vec<Vec<Value>> = Vec::with_capacity(rows.len());
    for r in rows {
        if let Some(p) = &plan.post_where {
            scope.locals.clear();
            for (c, v) in plan.columns.iter().zip(&r) {
                scope.bind(c, v.clone());
            }
            let v = eval_with(p, &scope, None).map_err(RunError::Eval)?;
            if !truth_of(v)? {
                continue;
            }
        }
        kept.push(r);
    }
    // The CONTINUATION: an aggregating WITH right after the breaker that
    // reads only the breaker's aliases folds over these rows as they are —
    // no `Row` per value, no general projector. The degree histogram's
    // `WITH d ORDER BY d WITH collect(d) AS ds` built 1.79M one-entry rows
    // to collect one integer each.
    //
    // THE STATEMENT'S CONCLUDING RETURN FOLDS THE SAME WAY (ledger L-2322):
    // an application's by-date story ranking ends `RETURN collect(s.chestnutBark)
    // AS ids`, and took each of 17,100 rows as a `Row` into the general
    // projector, 21 ms of its 35. Its caller answers with the folded rows.
    let fused_next = match rest_after {
        [Clause::With { proj, where_ }, ..] => Some((proj, where_.as_ref(), false)),
        [Clause::Return { proj }] => Some((proj, None, true)),
        _ => None,
    };
    if let Some((next, next_where, concluding)) = fused_next {
        if let Some((items, columns, order)) = continuation_plan(next, &plan.columns) {
            if concluding {
                counted!("interp.columnar stage folded the statement's concluding aggregating RETURN");
            } else {
                sometimes!(
                    "interp.columnar stage fused the next aggregating WITH",
                    true
                );
            }
            let mut fold = Fold::new(&items);
            for r in &kept {
                scope.locals.clear();
                for (c, v) in plan.columns.iter().zip(r) {
                    scope.bind(c, v.clone());
                }
                fold.push(graph, &scope)?;
            }
            let spec = FoldSpec {
                items: &items,
                columns: &columns,
                order: &order,
                skip: next.skip.as_ref(),
                limit: next.limit.as_ref(),
                final_: None,
            };
            let folded = fold.finish(graph, params, &spec, &mut scope)?.rows;
            let mut out_rows = Vec::with_capacity(folded.len());
            for r in folded {
                if let Some(w) = next_where {
                    scope.locals.clear();
                    for (c, v) in columns.iter().zip(&r) {
                        scope.bind(c, v.clone());
                    }
                    let v = eval_with(w, &scope, None).map_err(RunError::Eval)?;
                    if !truth_of(v)? {
                        continue;
                    }
                }
                let mut row = Row::new();
                for (c, v) in columns.iter().zip(r) {
                    row.insert(c.clone(), v);
                }
                out_rows.push(row);
            }
            return Ok(Some((out_rows, 1)));
        }
    }
    let mut out_rows = Vec::with_capacity(kept.len());
    for r in kept {
        let mut row = Row::new();
        for (c, v) in plan.columns.iter().zip(r) {
            row.insert(c.clone(), v);
        }
        out_rows.push(row);
    }
    Ok(Some((out_rows, 0)))
}

/// A WHERE's answer as a keep/drop: `true` for True, `false` for False or
/// null, and the error the general path raises for anything else.
/// Whether a stage's continuation is WITH, RETURN and UNWIND clauses alone
/// (ledger L-2318): a survivor bound from columns carries the stage's label
/// and no other, and a MATCH could meet it as a pattern endpoint whose
/// labels `carry_demand` does not judge. A label read in an expression is
/// judged by [`carry_demand_bound_with`].
fn continuation_is_projections(rest: &[Clause]) -> bool {
    rest.iter().all(|c| matches!(c, Clause::With { .. } | Clause::Return { .. } | Clause::Unwind { .. }))
}

/// The label, its members and `props`' columns aligned to them, each as the
/// property-column cache keeps it (ledger L-2318); `None` when any is not
/// kept and current, and every survivor is hydrated from its record.
#[allow(clippy::type_complexity)]
fn survivor_columns(
    graph: &Graph,
    label: &str,
    props: &std::collections::BTreeSet<String>,
) -> Result<Option<(String, std::sync::Arc<Vec<u64>>, Vec<(String, std::sync::Arc<Vec<Value>>)>)>, RunError> {
    let members = graph
        .members_all(std::slice::from_ref(&label.to_string()))
        .map_err(RunError::Graph)?
        .to_arc_vec();
    let mut cols = Vec::with_capacity(props.len());
    for p in props {
        match graph.prop_column_aligned(label, p, &members) {
            Some(c) => cols.push((p.clone(), c)),
            None => {
                counted!("interp.columnar stage's survivor columns not all kept: each hydrated from its record");
                return Ok(None);
            }
        }
    }
    Ok(Some((label.to_string(), members, cols)))
}

fn stage_truth(v: Value) -> Result<bool, RunError> {
    match v.truth() {
        Some(Truth::True) => Ok(true),
        Some(_) => Ok(false),
        None => Err(RunError::Semantic(format!(
            "WHERE takes a boolean, got {}",
            v.type_name()
        ))),
    }
}

/// An aggregating breaker's fold spec. A split breaker
/// (`split_nested_aggregates`): the fold's own columns, unordered and
/// unpaged, and the projection over them orders and pages the breaker's.
fn stage_fold_spec<'s>(
    plan: &'s StagePlan,
    items: &'s [Item],
    order: &'s [(usize, bool)],
    fin: &'s Option<Box<(Vec<String>, Final)>>,
) -> FoldSpec<'s> {
    match fin {
        None => FoldSpec {
            items,
            columns: &plan.columns,
            order,
            skip: plan.skip.as_ref(),
            limit: plan.limit.as_ref(),
            final_: None,
        },
        Some(split) => FoldSpec {
            items,
            columns: &split.0,
            order: &[],
            skip: None,
            limit: None,
            final_: Some(&split.1),
        },
    }
}

/// The stage's rows before the post-WHERE, from ONE walk on this thread:
/// the label's columns (assembled and kept, when not yet cached), the
/// predicate column-at-a-time where it can be, and each survivor bound and
/// carried through the chain into the breaker. `None` when the walk
/// declines (the general path answers), and, where `give_up` (a top-k whose
/// walk was judged narrow from its first window, ledger L-2404), when the
/// walk passes the statement's share.
fn serial_stage_rows(
    graph: &Graph,
    plan: &StagePlan,
    carried: &Row,
    params: &BTreeMap<String, Value>,
    give_up: bool,
) -> Result<Option<Vec<Vec<Value>>>, RunError> {
    let walked = if give_up {
        let (walked, given_up) =
            crate::stmt_memory::give_up_at_share(|| load_walk(graph, &plan.source, &plan.reads, params));
        match crate::stmt_memory::finished_or_gave_up(walked, given_up.is_some())? {
            Some(walked) => walked,
            None => {
                counted!("interp.columnar stage's walk judged narrow passed its share: the top-k was declined");
                note_gave_up(graph, &plan.source, &plan.reads, given_up);
                crate::stmt_memory::READS_GIVEN_UP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(None);
            }
        }
    } else {
        // Where its statement would be refused for it, the general path's
        // (ledger L-2636).
        load_walk_in_room(graph, crate::stmt_memory::GATHER_STAGE, &plan.source, &plan.reads, None, None, params)?
    };
    let Some(mut walk) = walked else {
        return Ok(None);
    };
    counted!("interp.statements run");
    counted!("interp.columnar stages");
    sometimes!("interp.columnar stage produced a WITH chain", true);
    note_walk_events(&plan.source, &plan.reads, &walk);
    let mut scope = Scope::over(params, carried, graph.statement_ms(), graph.zone_provider());
    let truth_of = stage_truth;
    // Fix 84: a ONE-label stage whose predicate reads only value / presence
    // columns is judged COLUMN-AT-A-TIME over the walk's own members
    // (`survivors_over_cached_columns`, the projection scan's evaluator
    // since fix 40 and the seed filter's since fix 67): no scope bound and
    // no expression walked for a member the predicate drops. The inbox page
    // (`MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE
    // n.classified = true AND (n.cedarFrond IS NULL OR …) WITH n ORDER BY
    // n.createdAt DESC SKIP … LIMIT 1000 …`) bound and evaluated every one
    // of the user's 18k emails per page — 92k expressions, 154 ms on the
    // mirror against Neo4j's 107. A column not yet cached (the walk that
    // assembles it keeps it for the next statement), a predicate the
    // vectoriser declines, or a non-boolean answer keeps the per-member
    // walk, which raises for the row.
    let vector_hits: Option<Vec<usize>> = match (&plan.source, &plan.pred) {
        (Source::Nodes { labels, any_of }, Some(pred))
            if labels.len() == 1
                && any_of.is_empty()
                && plan.pred_reads.labels.is_empty()
                && plan.pred_reads.probes.is_empty()
                && plan.pred_reads.degrees.is_empty()
                && !plan.pred_reads.type_read =>
        {
            survivors_of_the_walk(
                graph,
                &labels[0],
                pred,
                &plan.pred_reads,
                &plan.reads,
                &walk,
                None,
                &scope,
            )
        }
        _ => None,
    };
    if vector_hits.is_some() {
        counted!("interp.columnar stage predicate evaluated column-at-a-time");
    }
    let positions: Vec<usize> = match &vector_hits {
        Some(hits) => hits.clone(),
        None => (0..walk.members.len()).collect(),
    };
    let pred_per_row: Option<&Expr> = if vector_hits.is_some() {
        None
    } else {
        plan.pred.as_ref()
    };
    walk.asks_the_degrees_of(graph, positions.len());
    // The breaker's rows, before the post-WHERE.
    let rows: Vec<Vec<Value>> = match &plan.breaker {
        Breaker::Project {
            items,
            order,
            by_column,
        } => {
            let by_column = by_column.as_ref().filter(|b| !b.is_empty());
            let mut rows: Vec<Vec<Value>> = Vec::new();
            let mut held = crate::stmt_memory::Charge::new();
            let mut keys: Vec<Vec<Value>> = Vec::new();
            // The walk's locals are kept from row to row and rebound in place
            // (ledger L-2324): it binds the same ones on every row, so only
            // what was bound after them is dropped, as the clear dropped it.
            counted!("interp.columnar stage kept its walk's locals from row to row");
            let names = walk.locals_for(&plan.reads);
            let mut walk_slots = 0;
            for &mi in &positions {
                let id = walk.members[mi];
                scope.locals.truncate(walk_slots);
                walk.bind_named(graph, &plan.reads, &names, &mut scope, mi, id)?;
                walk_slots = scope.locals.len();
                if let Some(pred) = pred_per_row {
                    let v = eval_with(pred, &scope, None).map_err(RunError::Eval)?;
                    if !truth_of(v)? {
                        continue;
                    }
                }
                walk_chain(&plan.chain, &mut scope, &mut |sc| {
                    let mut out = Vec::with_capacity(items.len());
                    for e in items {
                        out.push(eval_with(e, sc, None).map_err(RunError::Eval)?);
                    }
                    let mut k = Vec::new();
                    if by_column.is_none() && !order.is_empty() {
                        for (c, v) in plan.columns.iter().zip(&out) {
                            sc.bind(c, v.clone());
                        }
                        k.reserve(order.len());
                        for o in order {
                            k.push(eval_with(&o.expr, sc, None).map_err(RunError::Eval)?);
                        }
                    }
                    // Fix 57: the member id rides as a trailing column, past
                    // every real column, for the survivors' hydration.
                    if !plan.bare.is_empty() {
                        out.push(Value::Int(id as i64));
                    }
                    rows.push(out);
                    keys.push(k);
                    held_check(graph, &mut held, rows.len(), || {
                        rows.last().map_or(0, |r| crate::stmt_memory::values_bytes(r))
                    })
                })?;
            }
            match by_column {
                Some(by_col) => order_and_page_by_column(
                    graph,
                    params,
                    rows,
                    by_col,
                    plan.skip.as_ref(),
                    plan.limit.as_ref(),
                )?,
                None => order_and_page(
                    graph,
                    params,
                    rows,
                    order,
                    keys,
                    plan.skip.as_ref(),
                    plan.limit.as_ref(),
                )?,
            }
        }
        Breaker::Fold { items, order, fin } => {
            sometimes!("interp.columnar stage folded an aggregating breaker", true);
            let mut fold = Fold::new(items);
            // The walk's locals are kept from row to row and rebound in place
            // (ledger L-2324): it binds the same ones on every row, so only
            // what was bound after them is dropped, as the clear dropped it.
            counted!("interp.columnar stage kept its walk's locals from row to row");
            let names = walk.locals_for(&plan.reads);
            let mut walk_slots = 0;
            for &mi in &positions {
                let id = walk.members[mi];
                scope.locals.truncate(walk_slots);
                walk.bind_named(graph, &plan.reads, &names, &mut scope, mi, id)?;
                walk_slots = scope.locals.len();
                if let Some(pred) = pred_per_row {
                    let v = eval_with(pred, &scope, None).map_err(RunError::Eval)?;
                    if !truth_of(v)? {
                        continue;
                    }
                }
                // every row the chain makes is this member's (ledger L-2414)
                fold.member = Some(id);
                walk_chain(&plan.chain, &mut scope, &mut |sc| fold.push(graph, sc))?;
            }
            let spec = stage_fold_spec(plan, items, order, fin);
            fold.finish(graph, params, &spec, &mut scope)?.rows
        }
    };
    Ok(Some(rows))
}

/// SNB BI bi1's stage — `MATCH (message:Message) WHERE message.creationDate <
/// $datetime AND message.content IS NOT NULL WITH … count(message), sum(
/// message.length) …` — folded on the WORKERS. At SF3 its survivors are
/// millions of the 9M messages, each bound from the cached columns, carried
/// through the chain and pushed into ONE fold on one thread: 4.0 s against
/// Neo4j's 2.8.
///
/// The predicate is judged column-at-a-time over the whole label, exactly as
/// the serial walk judges it (the cache's aligned columns are aligned to the
/// label's whole membership and nothing else — `Graph::prop_column_aligned`).
/// The survivors are then cut into one contiguous share per worker; each
/// worker walks its share from the cached columns (`load_walk_over` takes
/// only the share's entries) into its own partial fold, and the partials
/// merge in share order ([`Fold::merge_later`]). Every group is then first
/// seen where the serial fold first sees it, and every accumulator merges to
/// the value the serial fold computes: a sum's or an average's float addends
/// are kept in arrival order and added in the serial order at the finish. Or
/// the merge says it cannot (an integer total the serial order takes past
/// i64), and the stage folds on this thread instead. So does any share that fails
/// to fold, whatever the reason: the serial fold raises the error in its own
/// order, and a share cannot know what the rows before it would have done.
///
/// `None` declines: one worker; a transaction; a scanned node carried bare;
/// a source other than one label; a probe, degree or `type()` read (answered
/// per population at load); a DISTINCT (no exact merge here); a column
/// not yet cached (the serial walk assembles and keeps it); too few
/// survivors to share; or a commit landing while the shares fold.
fn parallel_stage_fold<'p>(
    graph: &Graph,
    plan: &'p StagePlan,
    items: &'p [Item],
    order: &'p [(usize, bool)],
    fin: &'p Option<Box<(Vec<String>, Final)>>,
    carried: &Row,
    params: &BTreeMap<String, Value>,
) -> Result<Option<Vec<Vec<Value>>>, RunError> {
    // The cheap declines first: the executor's carriers — an `Arc` for each
    // of the statement's states a worker must see — are built only for a
    // fold that may run on the workers (ledger L-1219).
    if !graph.exec_wide() || graph.in_txn() || !plan.bare.is_empty() {
        return Ok(None);
    }
    let Source::Nodes { labels, any_of } = &plan.source else {
        return Ok(None);
    };
    let [label] = labels.as_slice() else {
        return Ok(None);
    };
    if !any_of.is_empty()
        || !plan.reads.probes.is_empty()
        || !plan.reads.degrees.is_empty()
        || plan.reads.type_read
        || !items.iter().all(|it| match it {
            Item::Agg(site, _) => SiteAcc::merges_in_order(site),
            Item::Key(_) => true,
        })
        || !graph.prop_columns_current(label, &plan.reads.props, &plan.reads.presence_only())
    {
        return Ok(None);
    }
    // The graph's own vintage (remediation plan M39): another graph's commit
    // changes nothing these shares read, and declining on the store's clock
    // made a statement slow exactly when another tenant committed during it.
    // With a commit of this graph's publishing there is no vintage to hold
    // the shares to.
    let Some(stamp) = graph.column_stamp() else {
        counted!("interp.columnar stage fold on the workers declined: a commit landed while it ran");
        return Ok(None);
    };
    let members = graph
        .members_all(labels)
        .map_err(RunError::Graph)?
        .to_arc_vec();
    let scope = Scope::over(params, carried, graph.statement_ms(), graph.zone_provider());
    let hits = match &plan.pred {
        Some(pred)
            if plan.pred_reads.labels.is_empty()
                && plan.pred_reads.probes.is_empty()
                && plan.pred_reads.degrees.is_empty()
                && !plan.pred_reads.type_read =>
        {
            survivors_over_cached_columns(
                graph,
                label,
                pred,
                &plan.pred_reads,
                &members,
                None,
                &scope,
            )
        }
        _ => None,
    };
    let pred_per_row: Option<&Expr> = if hits.is_some() {
        None
    } else {
        plan.pred.as_ref()
    };
    let survivors: Vec<u64>;
    let population: &[u64] = match &hits {
        Some(hits) => {
            survivors = hits.iter().map(|&mi| members[mi]).collect();
            &survivors
        }
        None => &members,
    };
    let width = graph.exec_workers();
    if population.len() < graph.parallel_min_rows().saturating_mul(width) {
        return Ok(None);
    }
    let Some(exec) = graph.exec().filter(|e| e.width() > 1) else {
        return Ok(None);
    };
    let per = population.len().div_ceil(width).max(1);
    let shares: Vec<&[u64]> = population.chunks(per).collect();
    type Share<'f> = std::sync::Mutex<Option<Result<Option<Fold<'f>>, RunError>>>;
    let slots: Vec<Share<'p>> = shares.iter().map(|_| std::sync::Mutex::new(None)).collect();
    exec.for_each(shares.len(), &|k| {
        let run = || -> Result<Option<Fold<'p>>, RunError> {
            let over = std::sync::Arc::new(shares[k].to_vec());
            let Some(mut walk) =
                load_walk_over(graph, &plan.source, &plan.reads, Some(over), params)?
            else {
                return Ok(None);
            };
            // the label memberships' cursors start at the share, not at 0
            if let Some(&first) = walk.members.first() {
                walk.seek_cursors(first);
            }
            let mut scope = Scope::over(params, carried, graph.statement_ms(), graph.zone_provider());
            let mut fold = Fold::new(items);
            fold.partial = true;
            // NaN keys never equal: each partial numbers its own apart
            fold.nonce = (k as u64 + 1) << 40;
            // Named once a share (ledger L-2673); cleared for each row, as the
            // chain binds its own locals after the walk's.
            let names = walk.locals_for(&plan.reads);
            for mi in 0..walk.members.len() {
                let id = walk.members[mi];
                scope.locals.clear();
                walk.bind_named(graph, &plan.reads, &names, &mut scope, mi, id)?;
                if let Some(pred) = pred_per_row {
                    let v = eval_with(pred, &scope, None).map_err(RunError::Eval)?;
                    if !stage_truth(v)? {
                        continue;
                    }
                }
                // every row the chain makes is this member's (ledger L-2414)
                fold.member = Some(id);
                walk_chain(&plan.chain, &mut scope, &mut |sc| fold.push(graph, sc))?;
            }
            Ok(Some(fold))
        };
        let out = run();
        *slots[k].lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
    });
    let mut merged: Option<Fold<'p>> = None;
    for slot in slots {
        let Some(Ok(Some(part))) = slot.into_inner().unwrap_or_else(|e| e.into_inner()) else {
            counted!("interp.columnar stage fold on the workers declined: a share did not fold");
            return Ok(None);
        };
        match merged.as_mut() {
            None => merged = Some(part),
            Some(m) => {
                if !m.merge_later(graph, part)? {
                    counted!(
                        "interp.columnar stage fold on the workers declined: a sum the serial order would not reproduce"
                    );
                    return Ok(None);
                }
            }
        }
    }
    if graph.column_stamp() != Some(stamp) {
        counted!("interp.columnar stage fold on the workers declined: a commit landed while it ran");
        return Ok(None);
    }
    let Some(fold) = merged else {
        return Ok(None);
    };
    counted!("interp.statements run");
    counted!("interp.columnar stages");
    sometimes!("interp.columnar stage produced a WITH chain", true);
    sometimes!("interp.columnar stage folded an aggregating breaker", true);
    counted!("interp.columnar stage folded its survivors on the workers");
    if hits.is_some() {
        counted!("interp.columnar stage predicate evaluated column-at-a-time");
    }
    let mut scope = Scope::over(params, carried, graph.statement_ms(), graph.zone_provider());
    let spec = stage_fold_spec(plan, items, order, fin);
    Ok(Some(fold.finish(graph, params, &spec, &mut scope)?.rows))
}

/// A fused aggregating WITH: the fold's items and columns, and its ORDER
/// BY over its own columns.
type ContinuationPlan = (Vec<Item>, Vec<String>, Vec<(usize, bool)>);

/// An aggregating WITH that reads only `aliases` (its WHERE too): the
/// fold's items and columns, and its ORDER BY over its own columns.
fn continuation_plan(next: &Projection, aliases: &[String]) -> Option<ContinuationPlan> {
    if next.star || next.distinct || next.items.is_empty() {
        return None;
    }
    if !next
        .items
        .iter()
        .any(|it| contains_aggregate_call(&it.expr))
    {
        return None;
    }
    if next.items.iter().any(|it| !reads_only(&it.expr, aliases)) {
        return None;
    }
    // The fused fold evaluates hook-less: a graph-dependent subquery in an
    // item (fix 72's `sum(COUNT { (b)<-[:R]-(a:A) })` over a carried alias)
    // errored "COUNT {} requires a graph context" here. Decline to the
    // streaming aggregate, which has hooks — as `recognise_stage` does for
    // the breaker's own items.
    if next.items.iter().any(|it| contains_opaque(&it.expr))
        || next.order.iter().any(|o| contains_opaque(&o.expr))
    {
        return None;
    }
    // No scanned variable here: a name nothing binds, so every alias is a
    // plain local and `count(alias)` stays a real count.
    let mut reads = Reads::default();
    let (items, columns) = aggregating_items(next, "\u{0}none", Kind::Node, &mut reads)?;
    let order = order_over(next, &columns)?;
    Some((items, columns, order))
}

/// One end of a hop: its variable (if named), labels, and what the
/// statement reads of it.
struct HopEnd {
    labels: Vec<String>,
    reads: Reads,
}

/// `MATCH (a[:A…] {…})-[r:T…]->(b[:B…] {…}) [WHERE p(a, r, b)] RETURN
/// <aggregates over a.x, r.y, b.z>[, keys]` (and `<-`), recognised.
struct HopPlan {
    types: Vec<String>,
    /// The storage direction: `->` binds `a` to the source, `<-` to the
    /// destination.
    out: bool,
    a: HopEnd,
    b: HopEnd,
    /// Fix 58: the start's property equalities (its inline map and the
    /// WHERE's `a.k = <const|param>` / `IN [...]` conjuncts, before the
    /// rewrite) — the seek candidates a sought start drives the walk from.
    a_seeks: Vec<(String, crate::interp::SeekValues)>,
    /// The far end's, by which it may be the end of a few ([`from_a_few`]).
    b_seeks: Vec<(String, crate::interp::SeekValues)>,
    r_reads: Reads,
    /// Fix 81: the WHERE's conjuncts that read the START alone (its inline
    /// map's equalities, `a.k IS NULL OR a.k IN […]`) — the seeded walk
    /// evaluates them ONCE per seed, before it reads the seed's adjacency.
    a_pred: Option<Expr>,
    /// The rest of the WHERE, per row.
    pred: Option<Expr>,
    /// Whether the items and `pred` read the FAR end alone (or nothing):
    /// the seeded walk then folds once per distinct far end, weighted by
    /// its edge count, instead of once per edge.
    far_only: bool,
    items: Vec<Item>,
    columns: Vec<String>,
    order: Vec<(usize, bool)>,
    skip: Option<Expr>,
    limit: Option<Expr>,
    final_: Option<Final>,
}

/// The conjuncts AND-ed back together, in order — `None` for none.
fn and_all(cs: Vec<Expr>) -> Option<Expr> {
    Expr::join(cs, Expr::And)
}

/// `rewrite` over an optional expression: `Some(None)` for none, `None`
/// when the rewrite declines.
fn rewrite_opt(e: Option<&Expr>, var: &str, kind: Kind, reads: &mut Reads) -> Option<Option<Expr>> {
    match e {
        None => Some(None),
        Some(x) => rewrite(x, var, kind, reads).map(Some),
    }
}

/// Whether the row bound in `scope` passes an optional predicate: absent
/// or True passes, False and Null drop, a non-boolean is the WHERE error.
fn row_passes(pred: &Option<Expr>, scope: &Scope<'_>) -> Result<bool, RunError> {
    let Some(p) = pred else {
        return Ok(true);
    };
    let v = eval_with(p, scope, None).map_err(RunError::Eval)?;
    match v.truth() {
        Some(Truth::True) => Ok(true),
        Some(_) => Ok(false),
        None => Err(RunError::Semantic(format!(
            "WHERE takes a boolean, got {}",
            v.type_name()
        ))),
    }
}

/// Fix 86: `count(DISTINCT v)` over the ONE variable a single-source scan
/// binds is `count(*)`: every member is exactly one row, so the distinct
/// set is the members themselves. Until this, the bare `v` inside the
/// aggregate declined the rewrite (`rewrite` has no local for a whole
/// node) and the statement fell to the general path, which materialised
/// every survivor and kept a serialised id per row: the Basin
/// classification aggregate (`… RETURN a.contentType AS key,
/// count(DISTINCT a) AS n` over 66k survivors) ran 305 ms on the mirror
/// against 128 for the same statement spelt `count(a)` and Neo4j's 225.
/// Only a single-variable scan may do this — a hop's start repeats across
/// its edges (`star_counts` leaves DISTINCT alone there), and so does a
/// member after an UNWIND (ledger L-2412). There, with `one_row_a_member`
/// false, the call becomes the stage's member count instead (ledger
/// L-2414): a star count that keeps its DISTINCT, a site no statement can
/// write (`*` is parsed only straight after the `(`), which
/// `SiteAcc::for_site` makes a `CountMembers` that counts each member once
/// in each group. ORDER BY items naming the call are rewritten alike, so
/// `order_over` still finds them. The site never leaves the stage's plan:
/// a decline runs the statement's own clauses.
fn star_distinct_counts(proj: &Projection, var: &str, one_row_a_member: bool) -> Projection {
    let mut p = proj.clone();
    let mut rewritten = false;
    let mut star_it = |e: &mut Expr| {
        if let Expr::Call {
            name,
            distinct,
            args,
            star,
        } = e
        {
            if name == "count"
                && *distinct
                && !*star
                && matches!(args.as_slice(), [Expr::Var(v)] if v == var)
            {
                args.clear();
                *star = true;
                *distinct = !one_row_a_member;
                rewritten = true;
            }
        }
    };
    for it in &mut p.items {
        star_it(&mut it.expr);
    }
    for o in &mut p.order {
        star_it(&mut o.expr);
    }
    if rewritten && one_row_a_member {
        counted!("interp.columnar count distinct of the scanned variable counted its members");
    } else if rewritten {
        counted!("interp.columnar count distinct after an UNWIND counted each member once");
    }
    p
}

/// `count(v)` for any variable the hop binds is `count(*)`: none is ever
/// null in a match.
fn star_counts(proj: &Projection, vars: &[String]) -> Projection {
    let mut p = proj.clone();
    for it in &mut p.items {
        if let Expr::Call {
            name,
            distinct: false,
            args,
            star,
        } = &mut it.expr
        {
            if name == "count"
                && !*star
                && matches!(args.as_slice(), [Expr::Var(v)] if vars.contains(v))
            {
                args.clear();
                *star = true;
            }
        }
    }
    p
}

/// Rewrite an item's expressions over one hop variable.
fn rewrite_item(it: &Item, var: &str, kind: Kind, reads: &mut Reads) -> Option<Item> {
    Some(match it {
        Item::Key(e) => Item::Key(rewrite(e, var, kind, reads)?),
        Item::Agg(site, arg) => Item::Agg(
            site.clone(),
            match arg {
                Some(e) => Some(rewrite(e, var, kind, reads)?),
                None => None,
            },
        ),
    })
}

fn recognise_hop(q: &SingleQuery) -> Option<HopPlan> {
    let (match_clause, agg_proj, final_proj) = match q.clauses.as_slice() {
        [m @ Clause::Match { .. }, Clause::Return { proj }] => (m, proj, None),
        [
            m @ Clause::Match { .. },
            Clause::With {
                proj: wp,
                where_: None,
            },
            Clause::Return { proj: rp },
        ] => (m, wp, Some(rp)),
        _ => return None,
    };
    let Clause::Match {
        optional: false,
        pattern,
        where_,
    } = match_clause
    else {
        return None;
    };
    if pattern.paths.len() != 1 {
        return None;
    }
    let path = &pattern.paths[0];
    if path.var.is_some() || path.shortest.is_some() {
        return None;
    }
    let [(rel, end)] = path.hops.as_slice() else {
        return None;
    };
    if rel.length.is_some() {
        return None;
    }
    let out = match rel.dir {
        RelDir::Out => true,
        RelDir::In => false,
        RelDir::Undirected => return None,
    };
    // Distinct variable names for the three roles (or anonymous).
    let a_var = path.start.var.clone();
    let b_var = end.var.clone();
    let r_var = rel.var.clone();
    let mut names: Vec<&String> = [&a_var, &b_var, &r_var].into_iter().flatten().collect();
    let n = names.len();
    names.sort();
    names.dedup();
    if names.len() != n {
        return None; // a repeated variable is a self-join, not a scan
    }
    // Inline maps are equalities.
    let mut conjuncts: Vec<Expr> = Vec::new();
    for (var, props) in [
        (&a_var, &path.start.props),
        (&b_var, &end.props),
        (&r_var, &rel.props),
    ] {
        match props {
            None => {}
            Some(Expr::Map(pairs)) => {
                let Some(v) = var else {
                    return None; // an anonymous end with a map: no name to bind
                };
                for (k, val) in pairs {
                    conjuncts.push(Expr::Bin(
                        BinOp::Eq,
                        Box::new(Expr::Prop(Box::new(Expr::Var(v.clone())), k.clone())),
                        Box::new(val.clone()),
                    ));
                }
            }
            Some(_) => return None,
        }
    }
    // The inline map's equalities — one per key, as many as the statement
    // wrote — ahead of the WHERE, in the order they always were (the last
    // key first), and joined shallow (`Expr::join`): prepended one at a time
    // they were a level of tree per key.
    let full_where: Option<Expr> = Expr::join(
        conjuncts.into_iter().rev().chain(where_.clone()),
        Expr::And,
    );
    let all_vars: Vec<String> = [&a_var, &b_var, &r_var]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    if let Some(w) = &full_where {
        if !reads_only(w, &all_vars) {
            return None;
        }
    }
    // A relationship the WHERE names by its id is the general path's one
    // get (`interp::sought_rel_id`), as an identity equality on a node is in
    // the scans above: with `id(r)` a walk local this fold would otherwise
    // claim the statement and walk every relationship to find the one. Only
    // when the id is a constant or a parameter, which is what that seek can
    // look up: an id read off the pattern itself (`id(r) = b.k`) is a test
    // per relationship, and stays here.
    let names_an_id = |r: &str| {
        crate::interp::id_seek_expr(full_where.as_ref(), r).is_some_and(|other| {
            let mut reads = Vec::new();
            crate::interp::free_vars_of(&other, &mut reads);
            reads.is_empty()
        })
    };
    if r_var.as_deref().is_some_and(names_an_id) {
        return None;
    }
    let seeks_of = |var: &Option<String>| var.as_deref().map(|v| prop_eq_candidates(full_where.as_ref(), v)).unwrap_or_default();
    let (a_seeks, b_seeks) = (seeks_of(&a_var), seeks_of(&b_var));
    if agg_proj
        .items
        .iter()
        .any(|it| !reads_only(&it.expr, &all_vars))
    {
        return None;
    }
    let mut a = HopEnd {
        labels: path.start.labels.clone(),
        reads: Reads::tagged("a."),
    };
    let mut b = HopEnd {
        labels: end.labels.clone(),
        reads: Reads::tagged("b."),
    };
    let mut r_reads = Reads::tagged("r.");
    // Fix 81: the WHERE's conjuncts that read the start alone are the
    // start's predicate; the rest stays per row. Both go through the same
    // three passes and are evaluated in sequence, so a row passes exactly
    // when the whole WHERE would (AND is associative under nulls).
    //
    // WHAT READS ONE END ALONE NAMES NO OTHER IN A SUBQUERY EITHER (ledger
    // L-2738), which its free variables don't show: `COUNT { (y)<--() } > 2` was
    // taken for the start's, and the seeded walk asked `y`'s degree of a row that
    // held `x` alone.
    let reads_alone = |e: &Expr, own: &[String]| {
        reads_only(e, own) && all_vars.iter().all(|v| own.contains(v) || !subquery_names(e, v))
    };
    let (a_only, rest): (Option<Expr>, Option<Expr>) = match (&full_where, &a_var) {
        (Some(w), Some(av)) => {
            let mut cs = Vec::new();
            crate::interp::conjuncts_of(w, &mut cs);
            let (a_only, rest): (Vec<Expr>, Vec<Expr>) = cs
                .into_iter()
                .partition(|c| reads_alone(c, std::slice::from_ref(av)));
            (and_all(a_only), and_all(rest))
        }
        (w, _) => (None, w.clone()),
    };
    let b_only: Vec<String> = b_var.iter().cloned().collect();
    let far_only = agg_proj
        .items
        .iter()
        .all(|it| reads_alone(&it.expr, &b_only))
        && rest.as_ref().is_none_or(|r| reads_alone(r, &b_only));
    // The passes: the node ends first (labels and probes are node reads),
    // the relationship last.
    let mut a_pred = a_only;
    let mut pred = rest;
    if let Some(v) = &a_var {
        a_pred = rewrite_opt(a_pred.as_ref(), v, Kind::Node, &mut a.reads)?;
        pred = rewrite_opt(pred.as_ref(), v, Kind::Node, &mut a.reads)?;
    }
    if let Some(v) = &b_var {
        a_pred = rewrite_opt(a_pred.as_ref(), v, Kind::Node, &mut b.reads)?;
        pred = rewrite_opt(pred.as_ref(), v, Kind::Node, &mut b.reads)?;
    }
    if let Some(v) = &r_var {
        a_pred = rewrite_opt(a_pred.as_ref(), v, Kind::Rel, &mut r_reads)?;
        pred = rewrite_opt(pred.as_ref(), v, Kind::Rel, &mut r_reads)?;
    }
    // See `recognise`: any subquery none of the hop's vars could lift into a
    // probe has no hooks in this columnar scan — decline to the interp path.
    if a_pred.as_ref().is_some_and(contains_opaque) || pred.as_ref().is_some_and(contains_opaque) {
        return None;
    }
    let proj = star_counts(agg_proj, &all_vars);
    // Items: the first pass builds the sites (over `a`, or a dummy name
    // when `a` is anonymous — nothing then reads it), the others rewrite.
    let first = a_var.clone().unwrap_or_else(|| "\u{0}a".to_string());
    let (mut items, columns) = aggregating_items(&proj, &first, Kind::Node, &mut a.reads)?;
    if let Some(v) = &b_var {
        let mut out = Vec::with_capacity(items.len());
        for it in &items {
            out.push(rewrite_item(it, v, Kind::Node, &mut b.reads)?);
        }
        items = out;
    }
    if let Some(v) = &r_var {
        let mut out = Vec::with_capacity(items.len());
        for it in &items {
            out.push(rewrite_item(it, v, Kind::Rel, &mut r_reads)?);
        }
        items = out;
    }
    // What none of the passes lifted has no hooks in the fold: see `recognise`.
    if items.iter().any(item_opaque) {
        return None;
    }
    let order = order_over(&proj, &columns)?;
    let final_ = match final_proj {
        None => None,
        Some(rp) => {
            if !proj.order.is_empty() || proj.skip.is_some() || proj.limit.is_some() {
                return None;
            }
            Some(final_over(rp, &columns)?)
        }
    };
    Some(HopPlan {
        types: rel.types.clone(),
        out,
        a,
        b,
        a_seeks,
        b_seeks,
        r_reads,
        a_pred,
        pred,
        far_only,
        items,
        columns,
        order,
        skip: proj.skip.clone(),
        limit: proj.limit.clone(),
        final_,
    })
}

/// Fix 62: the properties the clauses after a breaker read of a carried
/// node, FOLLOWING the carry through later WITHs under its aliases —
/// `Some(props)` (possibly empty: an identity use alone), or `None` when
/// something reads it whole. The executor's `demands_after` (fix 51) is
/// the conservative rule for hop ends it binds per row: a bare projection
/// item is a whole-node use there, because the row keeps the value as it
/// stands. A stage survivor is different — it is hydrated ONCE for
/// everything after the breaker, so `WITH n, count(a) AS asks RETURN
/// n.nodeId, n.subject, asks` reads two properties of `n`, not the record.
/// A carry named twice in one WITH, a star projection, a WITH's WHERE or
/// ORDER BY reading the node whole, and any clause kind the walk cannot see
/// through (a write, a CALL, a FOREACH) keep the full record.
fn carry_demand(clauses: &[Clause], var: &str) -> Option<std::collections::BTreeSet<String>> {
    carry_demand_within(clauses, var, None)
}

/// [`carry_demand`] for a carry bound with the label `bound` and no other
/// (ledger L-2318): `None` too where the clauses read its labels
/// (`labels(n)`) or test it for any other label, in an expression or as the
/// endpoint of a pattern inside one (EXISTS, COUNT, a pattern predicate or
/// comprehension), as `collect_demand` notes them under `label_demand_key`.
fn carry_demand_bound_with(clauses: &[Clause], var: &str, bound: &str) -> Option<std::collections::BTreeSet<String>> {
    carry_demand_within(clauses, var, Some(bound))
}

fn carry_demand_within(clauses: &[Clause], var: &str, bound: Option<&str>) -> Option<std::collections::BTreeSet<String>> {
    use crate::interp::{VarDemand, collect_demand, label_demand_key};
    let mut name = var.to_string();
    let mut props: std::collections::BTreeSet<String> = Default::default();
    // The reads of `name` in one expression, merged; `false` = read whole,
    // or its labels read beyond `bound`.
    let merge = |e: &Expr, name: &str, props: &mut std::collections::BTreeSet<String>| -> bool {
        let mut d: BTreeMap<String, VarDemand> = BTreeMap::new();
        collect_demand(e, &mut Vec::new(), &mut d);
        if let Some(b) = bound {
            match d.get(&label_demand_key(name)) {
                Some(VarDemand::Full) => return false,
                Some(VarDemand::Props(tested)) if tested.iter().any(|l| l != b) => return false,
                _ => {}
            }
        }
        match d.get(name) {
            Some(VarDemand::Full) => false,
            Some(VarDemand::Props(s)) => {
                props.extend(s.iter().cloned());
                true
            }
            None => true,
        }
    };
    for (at, c) in clauses.iter().enumerate() {
        match c {
            Clause::Match {
                pattern, where_, ..
            } => {
                for path in &pattern.paths {
                    // The carry as a pattern endpoint is an identity use;
                    // the inline maps and the WHERE read.
                    if let Some(p) = &path.start.props {
                        if !merge(p, &name, &mut props) {
                            return None;
                        }
                    }
                    for (rel, node) in &path.hops {
                        if let Some(p) = &rel.props {
                            if !merge(p, &name, &mut props) {
                                return None;
                            }
                        }
                        if let Some(p) = &node.props {
                            if !merge(p, &name, &mut props) {
                                return None;
                            }
                        }
                    }
                }
                if let Some(w) = where_ {
                    if !merge(w, &name, &mut props) {
                        return None;
                    }
                }
            }
            Clause::Unwind { expr, .. } => {
                if !merge(expr, &name, &mut props) {
                    return None;
                }
            }
            Clause::With { proj, where_ } => {
                if proj.star {
                    return None;
                }
                let mut next: Option<String> = None;
                for it in &proj.items {
                    match &it.expr {
                        Expr::Var(v) if *v == name => {
                            if next.is_some() {
                                return None; // carried twice: keep the record
                            }
                            next = Some(it.alias.clone().unwrap_or_else(|| v.clone()));
                        }
                        // GATHERED INTO A LIST, `collect(n) AS l` (ledger
                        // L-2643): read as the clauses after it read an
                        // element of `l`, where they read it only in the
                        // shapes the stage knows fully; any other use, and
                        // the WITH's own ORDER BY, WHERE, SKIP or LIMIT
                        // reading `l`, keeps the record.
                        e if it.alias.is_some() && crate::interp::collects_plainly(e, &name) => {
                            let list = it.alias.as_deref().unwrap_or_default();
                            let own = proj.order.iter().map(|o| &o.expr).chain(where_).chain(proj.skip.iter()).chain(proj.limit.iter());
                            for r in own {
                                if crate::interp::mentions_any(r, &[list]) {
                                    return None;
                                }
                            }
                            props.extend(crate::interp::element_reads_the_stage_knows(&clauses[at + 1..], list)?);
                        }
                        e => {
                            if !merge(e, &name, &mut props) {
                                return None;
                            }
                        }
                    }
                }
                // ORDER BY and WHERE of a WITH name its OUTPUT columns.
                let Some(alias) = next else {
                    return Some(props); // dropped: nothing after reads it
                };
                name = alias;
                for o in &proj.order {
                    if !merge(&o.expr, &name, &mut props) {
                        return None;
                    }
                }
                if let Some(w) = where_ {
                    if !merge(w, &name, &mut props) {
                        return None;
                    }
                }
            }
            Clause::Return { proj, .. } => {
                if proj.star {
                    return None;
                }
                for it in &proj.items {
                    if !merge(&it.expr, &name, &mut props) {
                        return None;
                    }
                }
                for o in &proj.order {
                    if !merge(&o.expr, &name, &mut props) {
                        return None;
                    }
                }
                return Some(props);
            }
            _ => return None,
        }
    }
    Some(props)
}

/// Fix 58: the SEEDS of a hop driven from a sought start — the ids its
/// declared-key equality selects, with the hop's type tokens — or `None`
/// for the whole-type walk. The start drives the walk when its
/// declared-key equality (inline map or WHERE) selects fewer than half its
/// label's members within that bound (`best_declared_seek` under the
/// general path's own candidate rule: the first candidate may be unscoped,
/// every other must be declared). Only the `a` end is asked: a statement
/// whose FAR end carries the sought map is the pipeline aggregate's, which
/// seeds it through its anchored seed and never reaches this scan. The
/// relationship must be read nowhere — no `type(r)`, `id(r)`, property,
/// presence, probe or degree of it — since the adjacency carries no
/// relationship record and the seeded population has no relationship
/// order to bind columns in.
fn hop_seeded_seeds(
    graph: &Graph,
    plan: &HopPlan,
    params: &BTreeMap<String, Value>,
) -> Result<Option<HopSeeds>, RunError> {
    if !plan.r_reads.reads_nothing() {
        return Ok(None);
    }
    if graph.in_txn_with_writes() {
        return Ok(None);
    }
    let Some(tokens) = graph.type_tokens_peek(&plan.types) else {
        return Ok(None);
    };
    if tokens.is_empty() {
        return Ok(None);
    }
    let Some(sought) = hop_end_seek(graph, &plan.a.labels, &plan.a_seeks, params)? else {
        return Ok(None);
    };
    Ok(Some(HopSeeds {
        ids: sought,
        tokens: Some(tokens),
    }))
}

/// Whether an end of the hop is a few nodes, by a declared key or a small label, whose own relationships
/// are few beside all of its types ([`crate::few_starts`]).
fn from_a_few(graph: &Graph, plan: &HopPlan, params: &BTreeMap<String, Value>) -> Result<bool, RunError> {
    let tokens = graph.type_tokens_peek(&plan.types);
    let all = graph.type_edge_estimate(&tokens);
    if all < crate::few_starts::ALL_AT_LEAST || graph.in_txn_with_writes() {
        return Ok(false);
    }
    let side = |out: bool| if out { Dir::Out } else { Dir::In };
    for (end, seeks, dir) in [(&plan.a, &plan.a_seeks, side(plan.out)), (&plan.b, &plan.b_seeks, side(!plan.out))] {
        let nodes = match hop_end_seek(graph, &end.labels, seeks, params)? {
            Some(ids) => std::sync::Arc::new(ids),
            None if end.labels.iter().any(|l| graph.count_label_nodes(l) <= crate::few_starts::A_SMALL_LABEL) => {
                graph.members_all(&end.labels)?.to_arc_vec()
            }
            None => continue,
        };
        if graph.are_few_beside(&nodes, dir, &tokens, all) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `q` answered from the few nodes its hop starts or ends at ([`from_a_few`]).
fn matched_from_a_few(graph: &Graph, q: &SingleQuery, params: &BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    counted!("interp.a hop's aggregate was matched from a few nodes and not scanned");
    let matched = || crate::interp::run_single(graph, q, params, vec![crate::interp::Row::new()]);
    crate::few_starts::reading_theirs_alone(matched)
}

/// `q`, a node its MATCH names apart from its one hop written into the hop: `(n:L {k: 1}), (n)-[r]->(m)`
/// is `(n:L {k: 1})-[r]->(m)`. `None` for another shape, one where the hop asks something of that node too
/// among them.
fn its_node_in_the_hop(q: &SingleQuery) -> Option<SingleQuery> {
    let Some(Clause::Match { optional: false, pattern, .. }) = q.clauses.first() else {
        return None;
    };
    let [one, other] = pattern.paths.as_slice() else {
        return None;
    };
    let (alone, hop) = if one.hops.is_empty() { (one, other) } else { (other, one) };
    let [(_, end)] = hop.hops.as_slice() else {
        return None;
    };
    if !alone.hops.is_empty() || alone.var.is_some() || alone.shortest.is_some() || alone.start.var.is_none() {
        return None;
    }
    let is_it = |n: &NodePattern| n.var == alone.start.var && n.labels.is_empty() && n.props.is_none();
    let mut whole = hop.clone();
    if is_it(&hop.start) {
        whole.start = alone.start.clone();
    } else if is_it(end) {
        whole.hops[0].1 = alone.start.clone();
    } else {
        return None;
    }
    let mut out = q.clone();
    if let Some(Clause::Match { pattern, .. }) = out.clauses.first_mut() {
        pattern.paths = vec![whole];
    }
    Some(out)
}

/// A sought start's seeds (sorted, distinct, members of its label) and
/// the hop's type tokens.
struct HopSeeds {
    ids: Vec<u64>,
    tokens: Option<Vec<u32>>,
}

/// Fix 81: the seeded walk. Fix 58 expanded every seed's adjacency into
/// `(src, dst)` pairs and ran the per-row loop over them, so the start-only
/// WHERE was evaluated once per EDGE (83k evaluations of one user's
/// abuse-status test over her 18.7k emails), a bare `count(*)` bound and
/// folded every edge, and a far-end group key was evaluated per edge
/// though it is a function of the end (250k expressions, 310 ms, against
/// Neo4j's 156). Now each seed is bound once and the start's predicate
/// keeps or drops it BEFORE its adjacency is read; a fold that reads
/// nothing of the far end sums each survivor's degree (member peers only,
/// when the far end is labelled); a fold whose keys and residual predicate
/// read the far end alone counts edges per distinct far end and folds each
/// end once, weighted; anything else walks the survivors' edges as before.
/// Groups are made in the order their first row would have arrived, so an
/// unordered result is byte-identical to the per-edge fold's.
fn run_seeded_hop_aggregate(
    graph: &Graph,
    plan: &HopPlan,
    params: &BTreeMap<String, Value>,
    seeds: HopSeeds,
) -> Result<Option<QueryResult>, RunError> {
    counted!("interp.columnar hop scan seeded from a sought end");
    let HopSeeds {
        ids: sought,
        tokens,
    } = seeds;
    let dir = if plan.out { Dir::Out } else { Dir::In };
    let mut fold = Fold::new(&plan.items);
    let empty_vars = VarMap::new();
    let mut scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    let spec = FoldSpec {
        items: &plan.items,
        columns: &plan.columns,
        order: &plan.order,
        skip: plan.skip.as_ref(),
        limit: plan.limit.as_ref(),
        final_: plan.final_.as_ref(),
    };
    // A seek that selects nobody answers from the empty fold before any
    // column is loaded: an empty supplied population still sized its walk
    // by the end label's rows and gathered the whole label (12k gets for
    // an unknown user).
    if sought.is_empty() {
        counted!("interp.statements run");
        counted!("interp.columnar aggregate scans");
        counted!("interp.columnar hop aggregate scans");
        sometimes!("interp.columnar hop scan ran", true);
        return fold.finish(graph, params, &spec, &mut scope).map(Some);
    }
    let a_members = if plan.a.labels.is_empty() {
        None
    } else {
        Some(graph.members_all(&plan.a.labels).map_err(RunError::Graph)?)
    };
    let b_members = if plan.b.labels.is_empty() {
        None
    } else {
        Some(graph.members_all(&plan.b.labels).map_err(RunError::Graph)?)
    };
    // The start's columns over the seeds (fix 58: served through its
    // label's property-column cache, restricted to the seeds).
    let a_source = Source::Nodes {
        labels: plan.a.labels.clone(),
        any_of: Vec::new(),
    };
    let a_rows = a_members
        .as_ref()
        .map(|m| m.len())
        .unwrap_or(0)
        .max(sought.len());
    let sought: std::sync::Arc<Vec<u64>> = std::sync::Arc::new(sought);
    let Some(a_walk) = load_walk_in_room(
        graph,
        crate::stmt_memory::GATHER_HOP,
        &a_source,
        &plan.a.reads,
        Some(std::sync::Arc::clone(&sought)),
        Some(a_rows),
        params,
    )?
    else {
        counted!("interp.columnar hop scan declined an end column");
        return Ok(None);
    };
    counted!("interp.statements run");
    counted!("interp.columnar aggregate scans");
    counted!("interp.columnar hop aggregate scans");
    sometimes!("interp.columnar hop scan ran", true);
    if a_members.is_some() || b_members.is_some() {
        sometimes!("interp.columnar hop scan filtered an end by label", true);
    }
    // The start's predicate, once per seed.
    let survivors: Vec<u64> = match &plan.a_pred {
        None => sought.to_vec(),
        Some(_) => {
            let mut keep = Vec::with_capacity(sought.len());
            for &id in sought.iter() {
                scope.locals.clear();
                a_walk.bind_random(graph, &plan.a.reads, &mut scope, id)?;
                if row_passes(&plan.a_pred, &scope)? {
                    keep.push(id);
                }
            }
            counted!("interp.columnar seeded hop filtered its seeds by the start's predicate");
            keep
        }
    };
    let all_star = fold.sites.iter().all(|(s, _)| s.star);
    let has_keys = !fold.key_exprs.is_empty();
    if all_star && plan.pred.is_none() && plan.b.reads.reads_nothing() {
        // Every row of a seed is alike: its degree is its count.
        if b_members.is_none() {
            graph.degrees_asked_of(survivors.len(), dir, &tokens);
        }
        for &id in &survivors {
            let n = match &b_members {
                None => graph.count_adjacent_memo(id, dir, &tokens),
                Some(m) => {
                    let mut n = 0u64;
                    graph.adjacent_slim_for_each(id, dir, &tokens, |e| {
                        if graph.members_contains(m, e.peer) {
                            n += 1;
                        }
                    });
                    n
                }
            };
            if n == 0 {
                continue;
            }
            scope.locals.clear();
            if has_keys {
                a_walk.bind_random(graph, &plan.a.reads, &mut scope, id)?;
            }
            fold.push_n(graph, &scope, n)?;
        }
        counted!("interp.columnar seeded hop summed degrees per seed");
        return fold.finish(graph, params, &spec, &mut scope).map(Some);
    }
    let b_source = Source::Nodes {
        labels: plan.b.labels.clone(),
        any_of: Vec::new(),
    };
    if all_star && plan.far_only {
        // The key is a function of the far end: count edges per distinct
        // end, then bind and fold each end once, weighted, in the order
        // the ends first appeared.
        let mut peers: Vec<u64> = Vec::new();
        for &id in &survivors {
            graph.adjacent_slim_for_each(id, dir, &tokens, |e| peers.push(e.peer));
        }
        let mut distinct = peers.clone();
        distinct.sort_unstable();
        distinct.dedup();
        if let Some(m) = &b_members {
            distinct.retain(|&p| graph.members_contains(m, p));
        }
        if distinct.is_empty() {
            return fold.finish(graph, params, &spec, &mut scope).map(Some);
        }
        let mut count = vec![0u64; distinct.len()];
        let mut seen = vec![false; distinct.len()];
        let mut order: Vec<usize> = Vec::with_capacity(distinct.len());
        for p in &peers {
            if let Ok(pos) = distinct.binary_search(p) {
                count[pos] += 1;
                if !seen[pos] {
                    seen[pos] = true;
                    order.push(pos);
                }
            }
        }
        let b_ids = std::sync::Arc::new(distinct);
        let b_rows = b_members
            .as_ref()
            .map(|m| m.len())
            .unwrap_or(0)
            .max(b_ids.len());
        let Some(b_walk) = load_walk_in_room(
            graph,
            crate::stmt_memory::GATHER_HOP,
            &b_source,
            &plan.b.reads,
            Some(std::sync::Arc::clone(&b_ids)),
            Some(b_rows),
            params,
        )?
        else {
            counted!("interp.columnar hop scan declined an end column");
            return Ok(None);
        };
        for &pos in &order {
            scope.locals.clear();
            b_walk.bind_random(graph, &plan.b.reads, &mut scope, b_ids[pos])?;
            if !row_passes(&plan.pred, &scope)? {
                continue;
            }
            fold.push_n(graph, &scope, count[pos])?;
        }
        counted!("interp.columnar seeded hop folded per distinct far end");
        return fold.finish(graph, params, &spec, &mut scope).map(Some);
    }
    // The general shape: the survivors' edges, one row each.
    let mut ends: Vec<(u64, u64)> = Vec::new();
    for &id in &survivors {
        graph.adjacent_slim_for_each(id, dir, &tokens, |e| {
            ends.push(match dir {
                Dir::Out => (id, e.peer),
                _ => (e.peer, id),
            });
        });
    }
    if ends.is_empty() {
        return fold.finish(graph, params, &spec, &mut scope).map(Some);
    }
    let b_ids = distinct_ends(&ends, !plan.out);
    let b_rows = b_members
        .as_ref()
        .map(|m| m.len())
        .unwrap_or(0)
        .max(b_ids.len());
    let Some(b_walk) = load_walk_in_room(
        graph,
        crate::stmt_memory::GATHER_HOP,
        &b_source,
        &plan.b.reads,
        Some(b_ids),
        Some(b_rows),
        params,
    )?
    else {
        counted!("interp.columnar hop scan declined an end column");
        return Ok(None);
    };
    for &(src, dst) in &ends {
        let (a_id, b_id) = if plan.out { (src, dst) } else { (dst, src) };
        if let Some(m) = &b_members {
            if !graph.members_contains(m, b_id) {
                continue;
            }
        }
        scope.locals.clear();
        a_walk.bind_random(graph, &plan.a.reads, &mut scope, a_id)?;
        b_walk.bind_random(graph, &plan.b.reads, &mut scope, b_id)?;
        if !row_passes(&plan.pred, &scope)? {
            continue;
        }
        fold.push(graph, &scope)?;
    }
    fold.finish(graph, params, &spec, &mut scope).map(Some)
}

/// The ids a hop end's declared-key equality selects, when they are fewer
/// than half the end's (smallest) label — else `None`. The candidates'
/// values are constants and parameters (an expression that reads a
/// variable, or fails, drops the candidate); the ids are kept to the end's
/// members, as an unscoped probe may carry the key under another label.
fn hop_end_seek(
    graph: &Graph,
    labels: &[String],
    seeks: &[(String, crate::interp::SeekValues)],
    params: &BTreeMap<String, Value>,
) -> Result<Option<Vec<u64>>, RunError> {
    if labels.is_empty() || seeks.is_empty() {
        return Ok(None);
    }
    let Some(label) = labels.iter().min_by_key(|l| graph.count_label_nodes(l)) else {
        return Ok(None);
    };
    if !graph.property_seek_worth_probing(Some(label)) {
        return Ok(None);
    }
    let empty_vars = VarMap::new();
    let scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    let mut always: Vec<(String, Vec<Value>)> = Vec::new();
    let mut besides: Vec<(String, Vec<Value>)> = Vec::new();
    for (k, exprs) in seeks {
        let vs = match exprs.evaluated(|e| eval_with(e, &scope, None)) {
            Ok(Some(vs)) if !vs.is_empty() => vs,
            _ => continue,
        };
        if vs.iter().all(crate::seek_kinds::is_always_sought) {
            always.push((k.clone(), vs));
        } else if vs.iter().all(crate::seek_kinds::may_be_sought) {
            besides.push((k.clone(), vs));
        }
    }
    let cands = crate::seek_kinds::offered(graph, labels, always, besides)?;
    if cands.is_empty() {
        return Ok(None);
    }
    let cap = (graph.count_label_nodes(label) / 2) as usize;
    let Some((_, mut ids)) = best_declared_seek(graph, labels, &cands, cap)? else {
        return Ok(None);
    };
    if !graph.property_seek_wins_under(Some(label), ids.len(), cap, 2) {
        return Ok(None);
    }
    let members = graph.members_all(labels).map_err(RunError::Graph)?;
    ids.retain(|id| graph.members_contains(&members, *id));
    ids.sort_unstable();
    ids.dedup();
    Ok(Some(ids))
}

/// The distinct ids of one end of the population, sorted.
fn distinct_ends(ends: &[(u64, u64)], src: bool) -> std::sync::Arc<Vec<u64>> {
    let mut v: Vec<u64> = ends
        .iter()
        .map(|(s, d)| if src { *s } else { *d })
        .collect();
    v.sort_unstable();
    v.dedup();
    std::sync::Arc::new(v)
}

/// The hop-bearing aggregate scan. The population is the typed
/// relationship walk with its ends; each end's columns are loaded over
/// the span of its distinct ids and bound by binary search; an end's
/// labels filter by membership; the relationship's own columns walk in
/// relationship order; and the fold is the node scan's. `MATCH
/// (s:Company)-[r:GRAFTS_ONTO]->(cus:Company) WHERE … RETURN s.chestnutSwell
/// AS from, cus.chestnutSwell AS to, count(r) ORDER BY count DESC LIMIT
/// 15` expanded every Company and decoded every SUPPLIES in full (1.2 s
/// on the production port).
pub(crate) fn try_columnar_hop_aggregate(
    graph: &Graph,
    q: &SingleQuery,
    params: &BTreeMap<String, Value>,
) -> Result<Option<QueryResult>, RunError> {
    if !graph.columnar_scans_enabled() {
        sometimes!("interp.columnar paths switched off", true);
        return Ok(None);
    }
    // The statement of a few, matched from them below.
    if crate::few_starts::theirs_alone() {
        return Ok(None);
    }
    let Some(plan) = recognise_hop(q) else {
        // A few nodes a MATCH before the hop's names are a few as well. Where
        // they are not, the statement keeps the road it has.
        if let Some(plan) = its_node_in_the_hop(q).as_ref().and_then(recognise_hop) {
            let are_few = from_a_few(graph, &plan, params)?;
            return if are_few { matched_from_a_few(graph, q, params).map(Some) } else { Ok(None) };
        }
        return Ok(None);
    };
    // Fix 58: a SOUGHT end drives the population. The whole-type walk
    // reads every relationship of the type and gathers both ends' columns
    // over every distinct end, whoever the statement asks about: the
    // mentioned-entity aggregate over ONE user's emails walked all 84k
    // MENTIONS and gathered 38k emails' columns for a user who owns twenty
    // (2.5 s against Neo4j's 2 ms; 2.7 s vs 150 for the user who owns 18k).
    // When an end's declared-key equality selects under half its label,
    // the population is that end's typed adjacency — no relationship
    // record read — and the end columns are loaded over the ends it
    // actually reaches (`run_seeded_hop_aggregate`, fix 81: folded per
    // seed or per distinct far end where the fold allows).
    if let Some(seeds) = hop_seeded_seeds(graph, &plan, params)? {
        return run_seeded_hop_aggregate(graph, &plan, params, seeds);
    }
    // What the seeded walk does not take, a relationship that is read or a hop
    // of no type, is matched from the nodes in hand where they are few.
    if from_a_few(graph, &plan, params)? {
        return matched_from_a_few(graph, q, params).map(Some);
    }
    let Some((rel_ids, rel_toks, ends)) =
        graph.rel_members(&plan.types).map_err(RunError::Graph)?
    else {
        sometimes!(
            "interp.columnar rel scan declined by the entry budget",
            true
        );
        return Ok(None);
    };
    let _ = &rel_toks;
    // End memberships (label filters) and columns.
    let a_ids = distinct_ends(&ends, plan.out);
    let b_ids = distinct_ends(&ends, !plan.out);
    let a_members = if plan.a.labels.is_empty() {
        None
    } else {
        Some(graph.members_all(&plan.a.labels).map_err(RunError::Graph)?)
    };
    let b_members = if plan.b.labels.is_empty() {
        None
    } else {
        Some(graph.members_all(&plan.b.labels).map_err(RunError::Graph)?)
    };
    // Each end's source carries ITS labels (fix 58): with the population
    // supplied, the loader takes its members from the ids, and the labels
    // only name the property-column cache entry the end's columns are
    // served from, restricted to the population — a labelled end used to
    // read through an unlabelled source, so its columns were gathered by a
    // record read per distinct end on every statement (492k gets for the
    // mentioned-entity aggregate). The walk keeps nothing: a supplied
    // population is never filed as the whole label.
    let a_source = Source::Nodes {
        labels: plan.a.labels.clone(),
        any_of: Vec::new(),
    };
    let b_source = Source::Nodes {
        labels: plan.b.labels.clone(),
        any_of: Vec::new(),
    };
    let a_rows = a_members
        .as_ref()
        .map(|m| m.len())
        .unwrap_or(0)
        .max(a_ids.len());
    let b_rows = b_members
        .as_ref()
        .map(|m| m.len())
        .unwrap_or(0)
        .max(b_ids.len());
    let Some(a_walk) = load_walk_in_room(
        graph,
        crate::stmt_memory::GATHER_HOP,
        &a_source,
        &plan.a.reads,
        Some(a_ids),
        Some(a_rows),
        params,
    )?
    else {
        // A node end column can no longer decline — a declined value column
        // gathers (v83) and a declined presence column gathers (v90) — so
        // this is reached only by a relationship-side budget decline. A
        // counter, not a floor state: the state it named is gone.
        counted!("interp.columnar hop scan declined an end column");
        return Ok(None);
    };
    let Some(b_walk) = load_walk_in_room(
        graph,
        crate::stmt_memory::GATHER_HOP,
        &b_source,
        &plan.b.reads,
        Some(b_ids),
        Some(b_rows),
        params,
    )?
    else {
        // A node end column can no longer decline — a declined value column
        // gathers (v83) and a declined presence column gathers (v90) — so
        // this is reached only by a relationship-side budget decline. A
        // counter, not a floor state: the state it named is gone.
        counted!("interp.columnar hop scan declined an end column");
        return Ok(None);
    };
    // The relationship walk: its columns in relationship order.
    let rel_source = Source::Rels {
        types: plan.types.clone(),
    };
    #[cfg(test)]
    if let Some(commit) = BETWEEN_THE_READINGS.with(|h| h.borrow_mut().take()) {
        commit(graph);
    }
    let Some(mut r_walk) = load_walk(graph, &rel_source, &plan.r_reads, params)? else {
        return Ok(None);
    };
    counted!("interp.statements run");
    counted!("interp.columnar aggregate scans");
    counted!("interp.columnar hop aggregate scans");
    sometimes!("interp.columnar hop scan ran", true);
    if a_members.is_some() || b_members.is_some() {
        sometimes!("interp.columnar hop scan filtered an end by label", true);
    }
    let mut fold = Fold::new(&plan.items);
    let empty_vars = VarMap::new();
    let mut scope = Scope::over(params, &empty_vars, graph.statement_ms(), graph.zone_provider());
    // Named once (ledger L-2673); cleared for each row, as the two ends' binds
    // put their own locals into the scope after the relationship's.
    let r_names = r_walk.locals_for(&plan.r_reads);
    // THE ENDS AND THE VALUES ARE TWO READINGS, and a commit may land between them.
    // A row is made by the relationship's id and never by its place: deleted one and
    // made one, the two are as long as each other, and by place every relationship
    // past the deleted one would have the next one's values. One the second reading
    // has no more is gone, and one it has besides is a later commit's: neither is a
    // row. Both ascend by id, so one pass over the two finds each.
    let mut at = 0;
    for (&rel_id, &(src, dst)) in rel_ids.iter().zip(ends.iter()) {
        while r_walk.members.get(at).is_some_and(|read| *read < rel_id) {
            at += 1;
        }
        let Some(&read) = r_walk.members.get(at).filter(|read| **read == rel_id) else {
            counted!("interp.columnar hop scan left out a relationship gone since its ends were read");
            continue;
        };
        let (a_id, b_id) = if plan.out { (src, dst) } else { (dst, src) };
        if let Some(m) = &a_members {
            if !m.contains(a_id) {
                continue;
            }
        }
        if let Some(m) = &b_members {
            if !m.contains(b_id) {
                continue;
            }
        }
        scope.locals.clear();
        r_walk.bind_named(graph, &plan.r_reads, &r_names, &mut scope, at, read)?;
        a_walk.bind_random(graph, &plan.a.reads, &mut scope, a_id)?;
        b_walk.bind_random(graph, &plan.b.reads, &mut scope, b_id)?;
        if !row_passes(&plan.a_pred, &scope)? || !row_passes(&plan.pred, &scope)? {
            continue;
        }
        fold.push(graph, &scope)?;
    }
    let spec = FoldSpec {
        items: &plan.items,
        columns: &plan.columns,
        order: &plan.order,
        skip: plan.skip.as_ref(),
        limit: plan.limit.as_ref(),
        final_: plan.final_.as_ref(),
    };
    fold.finish(graph, params, &spec, &mut scope).map(Some)
}

#[cfg(test)]
mod a_fold_gives_back_what_it_takes_only_where_it_charges_what_it_keeps {
    use super::{fold_charges_what_it_keeps, recognise};

    /// Whether the aggregate walk's fold of `q` gives back what it takes;
    /// `None` where `q` is not the aggregate walk's.
    fn gives_back(q: &str) -> Option<bool> {
        let Ok(engram_cypher::stmt::Stmt::Query(engram_cypher::stmt::Query::Single(sq))) = engram_cypher::parse_any(q)
        else {
            panic!("parse `{q}`");
        };
        recognise(&sq).map(|plan| fold_charges_what_it_keeps(&plan.items))
    }

    /// LET THROUGH (ledger L-2647): no group key, and every aggregate a
    /// `count`, `sum`, `avg` or `collect`, DISTINCT or not, the value
    /// collected a text, a map or a list around it. Kept off: a group key,
    /// a `min`, a `max`, one of them beside the rest, and any other
    /// aggregate.
    #[test]
    fn only_a_fold_of_counts_sums_averages_and_collects_with_no_group_key_gives_back() {
        // The plainest, the aggregate walk's: they give back.
        for q in [
            "MATCH (d:Doc) RETURN collect(d.t) AS ts",
            "MATCH (d:Doc) RETURN count(d.t) AS n",
            "MATCH (d:Doc) RETURN sum(d.i) AS s",
            "MATCH (d:Doc) RETURN avg(d.i) AS a",
        ] {
            assert_eq!(gives_back(q), Some(true), "`{q}` does not give back what it takes");
        }
        // Let through, where the walk takes them.
        for q in [
            "MATCH (d:Doc) RETURN collect(DISTINCT d.t) AS ts",
            "MATCH (d:Doc) RETURN collect({t: d.t}) AS ts",
            "MATCH (d:Doc) RETURN collect([d.t, d.i]) AS ts",
            "MATCH (d:Doc) RETURN count(d.t) AS n, count(DISTINCT d.t) AS m, count(*) AS c",
            "MATCH (d:Doc) WHERE d.i % 2 = 0 RETURN collect(d.t) AS ts, collect(d.u) AS us",
        ] {
            assert_ne!(gives_back(q), Some(false), "`{q}` does not give back what it takes");
        }
        // Kept off, wherever the walk takes them.
        for q in [
            "MATCH (d:Doc) RETURN min(d.t) AS m",
            "MATCH (d:Doc) RETURN max(d.t) AS m",
            "MATCH (d:Doc) RETURN collect(d.t) AS ts, min(d.t) AS m",
            "MATCH (d:Doc) RETURN d.i AS k, min(d.t) AS m",
            "MATCH (d:Doc) RETURN d.i AS k, collect(d.t) AS ts",
            "MATCH (d:Doc) RETURN d.t AS k, count(*) AS n",
            "MATCH (d:Doc) RETURN percentileCont(d.i, 0.5) AS p",
            "MATCH (d:Doc) RETURN stDev(d.i) AS s",
        ] {
            assert_ne!(gives_back(q), Some(true), "`{q}` gives back what it takes, keeping what it does not charge");
        }
        assert_eq!(gives_back("MATCH (d:Doc) RETURN min(d.t) AS m"), Some(false), "the fixture: a min not the walk's");
    }
}

#[cfg(test)]
mod places_of_a_seek_in_a_column {
    use super::{places_by_merge, places_by_search, places_of};

    /// The oracle: each id's place by a search of the whole column.
    fn naive(col: &[u64], ids: &[u64]) -> Vec<Option<usize>> {
        ids.iter().map(|id| col.binary_search(id).ok()).collect()
    }

    /// A sorted set of `n` distinct ids under `range`, from `seed`.
    fn ids(seed: &mut u64, n: usize, range: u64) -> Vec<u64> {
        let mut out = std::collections::BTreeSet::new();
        while out.len() < n.min(range as usize) {
            *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            out.insert((*seed >> 33) % range);
        }
        out.into_iter().collect()
    }

    #[test]
    fn a_merge_and_a_search_place_every_id_as_a_whole_search_does() {
        let mut seed = 0x2502;
        for &(col_n, ids_n, range) in &[
            (0usize, 5usize, 100u64),
            (1, 1, 10),
            (100, 0, 1_000),
            (1_000, 3, 1_000),
            (1_000, 1_000, 1_000),
            (5_000, 50, 100_000),
            (5_000, 4_000, 6_000),
            (50_000, 7, 1_000_000),
            (50_000, 20_000, 60_000),
        ] {
            for _ in 0..8 {
                let col = ids(&mut seed, col_n, range);
                let want = ids(&mut seed, ids_n, range + 3);
                let oracle = naive(&col, &want);
                let lo = want.first().map_or(0, |f| col.partition_point(|e| e < f));
                assert_eq!(places_by_merge(&col, &|e: &u64| *e, &want, lo), oracle, "merge {col_n} {ids_n}");
                assert_eq!(places_by_search(&col, &|e: &u64| *e, &want, lo), oracle, "search {col_n} {ids_n}");
                assert_eq!(places_of(&col, |e| *e, &want), oracle, "chosen {col_n} {ids_n}");
            }
        }
    }

    #[test]
    fn a_few_ids_over_a_wide_column_are_searched_and_a_dense_run_is_merged() {
        let col: Vec<u64> = (0..100_000).map(|i| i * 2).collect();
        let few: Vec<u64> = (0..10).map(|i| i * 19_998).collect();
        let (got, trace) = engram_observe::with_trace(|| places_of(&col, |e| *e, &few));
        assert_eq!(got, naive(&col, &few));
        assert_eq!(trace.counters().get("interp.columnar sought columns restricted by a galloping search"), Some(&1));
        let run: Vec<u64> = (5_000..6_000).collect();
        let (got, trace) = engram_observe::with_trace(|| places_of(&col, |e| *e, &run));
        assert_eq!(got, naive(&col, &run));
        assert_eq!(trace.counters().get("interp.columnar sought columns restricted by a merge"), Some(&1));
    }
}

#[cfg(test)]
std::thread_local! {
    /// A test's commit between the two readings of a hop's relationships
    /// ([`try_columnar_hop_aggregate`]).
    static BETWEEN_THE_READINGS: std::cell::RefCell<Option<BetweenTheReadings>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
type BetweenTheReadings = Box<dyn FnOnce(&Graph)>;

#[cfg(test)]
mod a_hops_relationship_stands_beside_its_own_ends {
    use std::collections::BTreeMap;

    use engram_cypher::Value;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::BETWEEN_THE_READINGS;
    use crate::{Graph, run_query};

    const LINKS: i64 = 300;
    /// Each link's `w` is the `i` it leaves from.
    const Q: &str = "MATCH (s)-[r:LINK]->(t) WHERE s.i IS NOT NULL RETURN s.i AS i, count(r.w) AS c, sum(r.w) AS w ORDER BY i";
    const SCANNED: &str = "interp.columnar hop aggregate scans";
    const GONE: &str = "interp.columnar hop scan left out a relationship gone since its ends were read";

    fn int(k: &str, v: i64) -> BTreeMap<String, Value> {
        BTreeMap::from([(k.to_string(), Value::Int(v))])
    }

    /// The rows, how often the hop was scanned, and how many links were left out.
    fn ask(g: &Graph) -> (Vec<Vec<Value>>, u64, u64) {
        let q = engram_cypher::parse_statement(Q).expect("parses");
        let (r, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()));
        let n = |k: &str| t.counters().get(k).copied().unwrap_or(0);
        (r.expect("its rows").rows, n(SCANNED), n(GONE))
    }

    /// A commit between the readings of the ends and of the values deletes a link, or
    /// deletes one and makes one, so that the two are as long as each other.
    #[test]
    fn whatever_a_commit_deletes_and_makes_between_the_two_readings() {
        for makes in [false, true] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            g.set_columnar_scans(true);
            let end = g.create_node(&["End".to_string()], &BTreeMap::new()).expect("a node");
            let source = |i: i64| g.create_node(&["Source".to_string()], &int("i", i)).expect("a node");
            let sources: Vec<u64> = (0..LINKS).map(source).collect();
            let link = |i: i64| g.create_rel(sources[i as usize], "LINK", end, &int("w", i)).expect("a link");
            let links: Vec<u64> = (0..LINKS).map(link).collect();
            let of = |i: i64| vec![Value::Int(i), Value::Int(1), Value::Int(i)];
            assert_eq!(ask(&g), ((0..LINKS).map(of).collect(), 1, 0), "the premise: the hop is scanned");

            let (gone, from) = (links[5], sources[7]);
            BETWEEN_THE_READINGS.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |g: &Graph| {
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            g.begin_txn().expect("begin");
                            g.delete_rel(gone).expect("the delete");
                            if makes {
                                g.create_rel(from, "LINK", end, &int("w", 7)).expect("a link");
                            }
                            g.commit_txn().expect("the commit");
                        });
                    });
                }));
            });
            let (rows, _, left_out) = ask(&g);
            let own: Vec<Vec<Value>> = (0..LINKS).filter(|i| *i != 5).map(of).collect();
            assert_eq!(rows, own, "a link's values beside another's ends; one made as well: {makes}");
            assert_eq!(left_out, 1, "the link that is gone, and no other; one made as well: {makes}");
            // The next statement has what was made.
            let made = rows_of(&ask(&g).0, 7);
            assert_eq!(made, if makes { 2 } else { 1 }, "the links from the seventh, one made as well: {makes}");
        }
    }

    /// How many links the row of `i` counts.
    fn rows_of(rows: &[Vec<Value>], i: i64) -> i64 {
        let of = rows.iter().find(|r| r[0] == Value::Int(i)).map(|r| r[1].clone());
        if let Some(Value::Int(c)) = of { c } else { 0 }
    }
}
