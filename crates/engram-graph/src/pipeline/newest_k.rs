//! THE FIRST ROWS BEHIND A SET OF NODES, in the order of what the last hop
//! reaches: `MATCH .. (a)-->(m) WHERE m.day < $d RETURN .. ORDER BY m.day DESC,
//! .. LIMIT 20`. The rows before the last hop are a set of sources; of all the
//! ends behind them the page wants a few.
//!
//! THE GATHER. The sources are taken a part at a time, and a part is of as many
//! as give some [`ENDS_AT_ONCE`] ends, by what those before gave. Of each part
//! every end is read ONCE, for what the conditions and the ORDER BY ask of it
//! together; the ends that pass are ranked by every key, and the page alone is
//! kept from one part to the next. Only its rows are read whole.
//!
//! IT IS THE ROAD THERE WAS, cut into parts: the same hop, the same reading of
//! columns, the same comparison, and the rows in the order the hop makes them,
//! which decides between equal ones. So it gives the rows and the order the
//! whole chunk gives. A condition or a key that would fail for an end fails it
//! here too, on the page or not: the general plan answers, and raises.
//!
//! WHERE THE LABEL'S COLUMNS ARE KEPT, or are worth being kept, a condition is
//! asked of them first and only what passes is ranked: reading more of an end
//! costs nothing less there. Worth is judged by all the ends there will be, and
//! not by a part's.
//!
//! BESIDE A WRITER each part is read as the graph stands when its turn comes:
//! reads are read committed, and the general plan, which takes its sources one
//! after another, reads so too. An end that a commit takes from a source of a
//! part already read to one of a later part is on the page with both, and one
//! taken the other way with neither. No row is given that never was.
//!
//! No name of a label, a type or a property is asked for.

use super::*;

/// About how many ends a part has: some 12 MiB of rows, beside what is read of
/// them.
const ENDS_AT_ONCE: usize = 1 << 18;

/// The fewest rows that are gathered before they are sorted into the page. A
/// longer page waits for as many as it has: a row put in its place at once moves
/// all behind it, and over a page of a hundred thousand that is most of the work.
const ROWS_AT_ONCE: usize = 256;

/// What the road came to.
pub(super) enum FirstRows {
    Are(Box<QueryResult>),
    /// The general plan answers: a column that isn't to be had, a value that is
    /// refused.
    Declined,
    /// The plan is of another shape: the road it had.
    OfAnotherShape,
}

/// What a plan of this shape asks.
pub(super) struct Asked {
    /// The place of the last hop's end among the plan's variables. Those before
    /// it are the sources'.
    pub(super) end: usize,
    /// ORDER BY's keys, and which variable each reads.
    pub(super) keys: Vec<Expr>,
    reads: Vec<KeyRef>,
    /// What the keys read, by variable.
    pub(super) props: Vec<BTreeSet<String>>,
    /// The conditions on the sources, and those on the end alone.
    of_the_sources: Vec<WherePred>,
    pub(super) of_the_end: Vec<WherePred>,
}

/// What `plan` asks behind `hop`, its last, under `wheres`, where that is one
/// step to a new node, ORDER BY's first key is a property of that node, and each
/// condition is one of the sources' or of that node alone.
fn asked(plan: &CorePlan, hop: &Hop, wheres: &[WherePred]) -> Option<Asked> {
    if hop.varlen.is_some() || hop.tgt.is_some() || hop.fold {
        return None;
    }
    let end = plan.vars.iter().position(|v| *v == hop.var)?;
    let keys: Vec<Expr> = plan.proj.order.iter().map(|o| resolve_order_key_alias(&o.expr, &plan.vars, &plan.proj)).collect();
    let (var, _) = prop_of_var(keys.first()?)?;
    if var != hop.var {
        return None;
    }
    let mut props: Vec<BTreeSet<String>> = vec![BTreeSet::new(); plan.vars.len()];
    let reads = keys.iter().map(|key| classify_key(key, &plan.vars, &mut props)).collect::<Option<Vec<KeyRef>>>()?;
    let (mut of_the_sources, mut of_the_end) = (Vec::new(), Vec::new());
    for pred in wheres {
        let other = pred.id_other.as_ref().map(|(v, _)| v).or(pred.edge.as_ref().map(|e| &e.dst));
        let is_a_sources = |v: &String| plan.vars[..end].contains(v);
        if is_a_sources(&pred.var) && other.is_none_or(is_a_sources) {
            of_the_sources.push(pred.clone());
        } else if pred.var == hop.var && other.is_none() {
            of_the_end.push(pred.clone());
        } else {
            return None;
        }
    }
    Some(Asked { end, keys, reads, props, of_the_sources, of_the_end })
}

/// Whether the plan's one hop is of a type so sparse beside its start's label
/// that the hop's own table names the starts ([`hop_table_seed`]): fewer than a
/// label's scan gives.
fn begins_at_its_hops_table(graph: &Graph, plan: &CorePlan) -> Result<bool, RunError> {
    let ([hop], Some(label)) = (plan.hops.as_slice(), smallest_label_name(graph, &plan.a_labels)) else {
        return Ok(false);
    };
    if hop.types.is_empty() || matches!(hop.dir, Dir::Both) {
        return Ok(false);
    }
    let of_the_types = graph.count_hop(&[], hop.dir, &hop.types, &[]).map_err(RunError::Graph)?;
    Ok(of_the_types.saturating_mul(SEED_FROM_TABLE_RATIO) < graph.count_label_nodes(&label))
}

/// The nodes or relationships of variable `vi` in the live rows of `part`, each
/// once, ascending.
fn distinct(part: &DataChunk, vi: usize) -> Vec<u64> {
    let mut ids: Vec<u64> = part.selection.iter().map(|&r| part.ids[vi][r]).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The first rows of `plan`, by the gather (this module).
pub(super) fn first_rows_behind(graph: &Graph, plan: &CorePlan, params: &BTreeMap<String, Value>) -> Result<FirstRows, RunError> {
    if !graph.ordered_page_behind_enabled() {
        return Ok(FirstRows::OfAnotherShape);
    }
    let Some((hop, before)) = plan.hops.split_last() else {
        return Ok(FirstRows::OfAnotherShape);
    };
    let Some(ask) = asked(plan, hop, &plan.wheres) else {
        return Ok(FirstRows::OfAnotherShape);
    };
    if begins_at_its_hops_table(graph, plan)? {
        return Ok(FirstRows::OfAnotherShape);
    }
    let anchor = plan.start_anchor.as_ref();
    let Some(sources) = build_chunk(graph, &plan.a_labels, &plan.a_var, before, &ask.of_the_sources, anchor, params)? else {
        return Ok(FirstRows::Declined);
    };
    // From the other side, where that costs less.
    if let Some((rows, _held)) = newest_walk::by_the_index(graph, plan, hop, &ask, &sources, params)? {
        return Ok(match native_topk(graph, params, plan, &rows)? {
            Some(page) => FirstRows::Are(Box::new(page)),
            None => FirstRows::Declined,
        });
    }
    let tokens = graph.type_tokens_peek(&hop.types);
    // A type never made leads nowhere.
    let live = if matches!(&tokens, Some(t) if t.is_empty()) { 0 } else { sources.live() };
    let members = if hop.labels.is_empty() { None } else { Some(graph.members_all(&hop.labels).map_err(RunError::Graph)?) };
    let mut page = Page { best: TopKAcc::new(topk_cap(graph, plan, params)?), waiting: Vec::new() };
    let (mut at, mut take, mut ends) = (0usize, MULTISTAGE_TOPK_BATCH, 0usize);
    let mut columns_asked = false;
    while at < live {
        crate::cancel::check()?;
        let to = at.saturating_add(take).min(live);
        let mut part = sources.driving_slice(at, to);
        // A pattern takes a relationship once: what each source came by.
        if !sources.used_rels.is_empty() {
            part.used_rels = sources.selection[at..to].iter().map(|&r| sources.used_rels[r].clone()).collect();
        }
        let part = run_hop(graph, part, hop, members.as_ref(), &tokens)?;
        ends = ends.saturating_add(part.live());
        if to < live && !columns_asked {
            columns_asked = have_the_columns_kept(graph, &ask, hop, (ends / to).saturating_mul(live), params)?;
        }
        if !rank(graph, plan, &ask, part, &mut page, params)? {
            return Ok(FirstRows::Declined);
        }
        if to < live {
            counted!("interp.pipeline first rows behind a set gathered a part at a time");
        }
        // As many sources as give the ends of a part, by those so far.
        take = (ENDS_AT_ONCE / (ends / to).max(1)).max(1);
        at = to;
    }
    counted!("interp.pipeline first rows behind a set gathered");
    page.sort_in(plan);
    Ok(FirstRows::Are(Box::new(page.best.finish(graph, params, plan)?)))
}

/// The rows the page of a later stage is among, `sources` being what the stages
/// before gave and `hops` and `wheres` its own, by the index over its first key
/// ([`newest_walk`]), and what they hold of the statement's memory. `None`: the
/// road it has.
pub(super) fn of_a_stage(
    graph: &Graph,
    core: &CorePlan,
    hops: &[Hop],
    wheres: &[WherePred],
    sources: &DataChunk,
    params: &BTreeMap<String, Value>,
) -> Result<Option<(DataChunk, crate::stmt_memory::Charge)>, RunError> {
    let [hop] = hops else {
        return Ok(None);
    };
    if !graph.ordered_page_behind_enabled() || core.proj.limit.is_none() {
        return Ok(None);
    }
    match asked(core, hop, wheres) {
        Some(ask) if ask.of_the_sources.is_empty() => newest_walk::by_the_index(graph, core, hop, &ask, sources, params),
        _ => Ok(None),
    }
}

/// Whether EXPLAIN says of the page of `core`, whose last stage is `hops` under
/// `wheres`, that its side is chosen by cost. `is_later`: it is not the first.
pub(super) fn chooses_its_side(
    graph: &Graph,
    core: &CorePlan,
    hops: &[Hop],
    wheres: &[WherePred],
    is_later: bool,
    params: &BTreeMap<String, Value>,
) -> Result<bool, RunError> {
    let Some((hop, before)) = hops.split_last() else {
        return Ok(false);
    };
    if !graph.ordered_page_behind_enabled() || core.proj.limit.is_none() || (is_later && !before.is_empty()) {
        return Ok(false);
    }
    let Some(ask) = asked(core, hop, wheres) else {
        return Ok(false);
    };
    let has_another_road = if is_later { !ask.of_the_sources.is_empty() } else { begins_at_its_hops_table(graph, core)? };
    if has_another_road {
        return Ok(false);
    }
    Ok(newest_walk::may_be_walked_for(graph, core, hop, &ask, params))
}

/// Have the label's columns read whole and kept, where `all` ends to come are
/// worth it though a part's are not: whether they were asked for. Where there is
/// no room to keep them each part reads its own.
fn have_the_columns_kept(graph: &Graph, ask: &Asked, hop: &Hop, all: usize, params: &BTreeMap<String, Value>) -> Result<bool, RunError> {
    let [label] = hop.labels.as_slice() else {
        return Ok(false);
    };
    if !whole_label_worth(all, graph.count_label_nodes(label)) {
        return Ok(false);
    }
    // What is asked first: the conditions' where there are any.
    let first: BTreeSet<&String> = if ask.of_the_end.is_empty() {
        ask.props[ask.end].iter().collect()
    } else {
        ask.of_the_end.iter().flat_map(|p| &p.props).collect()
    };
    let first: Vec<String> = first.into_iter().filter(|p| p.as_str() != NODE_IDENTITY_KEY).cloned().collect();
    crate::batch::label_value_columns(graph, label, &first, params)?;
    Ok(true)
}

/// Whether the conditions on the end are to be asked of its label's columns,
/// which are kept or are worth it for `n` ends.
fn asks_the_columns(graph: &Graph, ask: &Asked, hop: &Hop, n: usize) -> bool {
    let [label] = hop.labels.as_slice() else {
        return false;
    };
    let mut props = ask.of_the_end.iter().flat_map(|p| &p.props).filter(|p| p.as_str() != NODE_IDENTITY_KEY);
    whole_label_worth(n, graph.count_label_nodes(label)) || props.all(|p| graph.prop_column(label, p, false).is_some())
}

/// The page as it is gathered.
struct Page {
    /// The best rows of those sorted, in their order.
    best: TopKAcc,
    /// Rows that may come before the last of them, not sorted yet.
    waiting: Vec<(Vec<Value>, u64, Vec<u64>)>,
}

impl Page {
    /// Take a row whose keys are `key`, the `seq`th made.
    fn take(&mut self, plan: &CorePlan, key: Vec<Value>, seq: u64, ids: Vec<u64>) {
        self.waiting.push((key, seq, ids));
        if self.waiting.len() >= self.best.cap.max(ROWS_AT_ONCE) {
            self.sort_in(plan);
        }
    }

    /// Sort those that wait among the best, and keep the page of them.
    fn sort_in(&mut self, plan: &CorePlan) {
        if self.waiting.is_empty() {
            return;
        }
        let rows = &mut self.best.buf;
        rows.append(&mut self.waiting);
        counted!("interp.pipeline rows sorted for the first rows behind a set", rows.len() as u64);
        rows.sort_unstable_by(|a, b| cmp_order_keys(&plan.proj.order, &a.0, &b.0).then(a.1.cmp(&b.1)));
        rows.truncate(self.best.cap);
    }
}

/// Rank the rows of `part` that pass among the `page`. `false`: a decline.
fn rank(
    graph: &Graph,
    plan: &CorePlan,
    ask: &Asked,
    mut part: DataChunk,
    page: &mut Page,
    params: &BTreeMap<String, Value>,
) -> Result<bool, RunError> {
    let Some(hop) = plan.hops.last() else {
        return Ok(false);
    };
    let labels = (!hop.labels.is_empty()).then_some(hop.labels.as_slice());
    let empty_vm = VarMap::new();
    let scope = Scope::over(params, &empty_vm, graph.statement_ms(), graph.zone_provider());
    let mut ids = distinct(&part, ask.end);
    if ids.is_empty() {
        return Ok(true);
    }
    let mut wanted = ask.props[ask.end].clone();
    let at_once = !ask.of_the_end.is_empty() && !asks_the_columns(graph, ask, hop, ids.len());
    if at_once {
        counted!("interp.pipeline ends read once for their conditions and their order");
        wanted.extend(ask.of_the_end.iter().flat_map(|p| p.props.iter().cloned()));
    } else if !ask.of_the_end.is_empty() {
        for pred in &ask.of_the_end {
            if part.filter_labelled(graph, params, pred, labels)?.is_none() {
                return Ok(false);
            }
        }
        ids = distinct(&part, ask.end);
        if ids.is_empty() {
            return Ok(true);
        }
    }
    let Some(mut cols) = load_var_columns_labelled(graph, VarKind::Node, &ids, &wanted, labels, params)? else {
        return Ok(false);
    };
    if at_once {
        // One after another, each asked of what those before it left.
        for pred in &ask.of_the_end {
            if ids.is_empty() {
                return Ok(true);
            }
            let view = crate::vectorized::view(&cols);
            let Some(truth) = eval_column(&pred.expr, &pred.var, ids.len(), &view, &scope) else {
                return Ok(false);
            };
            let mut passes: Vec<bool> = Vec::with_capacity(ids.len());
            for t in truth.iter() {
                match t.truth() {
                    Some(is) => passes.push(matches!(is, Truth::True)),
                    // No condition: the general plan says so.
                    None => return Ok(false),
                }
            }
            drop(truth);
            drop(view);
            keep_those(&mut ids, &passes);
            cols.values_mut().for_each(|col| keep_those(col, &passes));
        }
        part.selection.retain(|&r| ids.binary_search(&part.ids[ask.end][r]).is_ok());
        if part.selection.is_empty() {
            return Ok(true);
        }
    }
    // Each variable a key reads, by its own nodes: the end's are at hand.
    let mut nodes: Vec<Vec<u64>> = vec![Vec::new(); plan.vars.len()];
    let mut read: Vec<BTreeMap<String, Vec<Value>>> = vec![BTreeMap::new(); plan.vars.len()];
    for (vi, props) in ask.props.iter().enumerate() {
        if vi == ask.end {
            nodes[vi] = std::mem::take(&mut ids);
            read[vi] = std::mem::take(&mut cols);
        } else if !props.is_empty() {
            let its = distinct(&part, vi);
            let labels = core_var_labels(plan, &plan.vars[vi]);
            let Some(values) = load_var_columns_labelled(graph, part.var_kinds[vi], &its, props, labels, params)? else {
                return Ok(false);
            };
            nodes[vi] = its;
            read[vi] = values;
        }
    }
    let mut keycols: Vec<KeyCol> = Vec::with_capacity(ask.keys.len());
    for (key, of) in ask.keys.iter().zip(&ask.reads) {
        keycols.push(match of {
            KeyRef::Const => KeyCol::Const(eval_with(key, &scope, None).map_err(RunError::Eval)?),
            KeyRef::Var(vi) => {
                let view = crate::vectorized::view(&read[*vi]);
                let Some(col) = eval_column(key, &plan.vars[*vi], nodes[*vi].len(), &view, &scope) else {
                    return Ok(false);
                };
                KeyCol::Var(*vi, col.into_owned())
            }
        });
    }
    let value = |kc: &KeyCol, r: usize| match kc {
        KeyCol::Const(v) => v.clone(),
        KeyCol::Var(vi, col) => {
            let at = nodes[*vi].binary_search(&part.ids[*vi][r]).expect("a live row's node is among its variable's");
            col[at].clone()
        }
    };
    let order = &plan.proj.order;
    for (i, &r) in part.selection.iter().enumerate() {
        if crate::cancel::every(i as u32) {
            crate::cancel::check()?;
        }
        let seq = page.best.seq;
        page.best.seq += 1;
        if page.best.cap == 0 {
            continue;
        }
        let first = value(&keycols[0], r);
        // Most are past the page by their first key.
        if let Some((last, _, _)) = page.best.buf.last().filter(|_| page.best.buf.len() >= page.best.cap) {
            if cmp_order_keys(&order[..1], std::slice::from_ref(&first), &last[..1]) == std::cmp::Ordering::Greater {
                continue;
            }
        }
        let mut key = Vec::with_capacity(keycols.len());
        key.push(first);
        key.extend(keycols[1..].iter().map(|kc| value(kc, r)));
        page.take(plan, key, seq, part.row_ids(r));
    }
    Ok(true)
}

/// Of `all`, those whose place in `passes` is true.
fn keep_those<T>(all: &mut Vec<T>, passes: &[bool]) {
    let mut at = 0usize;
    all.retain(|_| {
        at += 1;
        passes[at - 1]
    });
}
