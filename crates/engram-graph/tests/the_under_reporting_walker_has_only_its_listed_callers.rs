//! Every caller of the under-reporting walker is listed, with the reason it
//! may under-report (ledger L-2433).
//!
//! `free_vars`, `free_vars_of` and `free_vars_but`, which passes over what it
//! is told to, give the names an expression reads, but do not look inside an `EXISTS`, a `COUNT`, a pattern predicate or a pattern
//! comprehension: a name read only inside one is not reported. A caller that
//! takes "reads nothing outside these names" as a proof of scope or of
//! correlation answered wrongly or refused where a name was read only there.
//! Such a caller declines when one of the four is present (`has_subquery`,
//! `contains_opaque`), asks the over-approximating `expr_mentions` or
//! `subquery_mentions`, or is shown here to lose nothing by the miss.
//!
//! This reads engram-graph's sources, finds each call of the walkers, names
//! the function it is in by rustfmt's layout (a function's body ends at a `}`
//! alone at its own indent), and holds the count of calls in each function to
//! the list below: a caller not listed, a count that changed, and a listed
//! caller that has gone each fail, so a new caller is read before it lands.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// (file under `src`, function, calls of the walkers in it, why it may
/// under-report). The classes: GUARDED, a form is declined before or beside
/// the read set; CONSERVATIVE, a miss only skips a refusal, a decline or an
/// optimisation; INTERNAL, the walkers themselves; NOT REPRODUCED, called
/// unsafe by reading and answered right when run; SCOPE, where what a form
/// may read is the rule itself; OPEN, a known defect with its ledger item.
const CALLERS: &[(&str, &str, usize, &str)] = &[
    ("batch.rs", "hits", 1, "GUARDED by its callers: a condition is one of a predicate already rewritten, which recognise_projection and filter_ids_mode decline with contains_opaque; and a name not reported is a column not lined up, which eval_column answers with no batch, so its nodes are asked one at a time."),
    ("batch.rs", "judged_by_its_items", 1, "GUARDED: the conditions are of a projection's rewritten predicate, which recognise_projection declines with contains_opaque; a lifted probe is a plain local that no item's property is, so its condition isn't judged again."),
    ("batch.rs", "narrow_conjuncts", 1, "GUARDED by its callers: it splits a predicate already rewritten, which each caller declines when a form survives the rewrite; a lifted probe is a plain local."),
    ("batch.rs", "probe_shape", 1, "GUARDED: the far end's map is declined with contains_opaque just before."),
    ("batch.rs", "reads_only", 1, "GUARDED by its callers (ledger L-2443): each declines a form the rewrite leaves in place (contains_opaque, item_opaque), and the stage, where a WITH has dropped the scanned variable, declines a form that names it (subquery_names), which the rewrite would lift into a probe of the scanned node."),
    ("batch.rs", "recognise_hop", 1, "GUARDED: the expression is id_seek_expr's, which skips a conjunct holding a form, and an empty read set only declines the lane."),
    ("batch.rs", "recognise_projection", 3, "GUARDED: ORDER BY keys are declined by contains_opaque after the rewrite, the late candidates are those keys, and a form in SKIP or LIMIT sees no row in any lane."),
    ("draws.rs", "last_items_draw_once", 1, "GUARDED: a sort key with a form is declined by has_subquery beside the read set."),
    ("interp.rs", "anchor_attempts", 1, "GUARDED: map entries and WHERE conjuncts reach the seek only through !contains_opaque(c) && conjunct_only_on(c, var)."),
    ("interp.rs", "call_body_seed", 1, "GUARDED: a leading WITH whose items, ORDER BY, SKIP, LIMIT or WHERE holds a form seeds the body with the whole row."),
    ("interp.rs", "carry_as_its_properties", 1, "GUARDED: SKIP or LIMIT with a form returns None, and items and keys go through carry_props_substituted."),
    ("interp.rs", "carry_props_substituted", 1, "GUARDED: an expression with a form is recursed into, and the recursion returns None at any of the four."),
    ("interp.rs", "carry_where_equalities", 1, "GUARDED: reads_nothing also requires !contains_opaque."),
    ("interp.rs", "check_grouped_by_what_it_reads", 1, "CONSERVATIVE: it declines at none of the four, and refuses only a name it sees beside an aggregate and in no column of its own; a name read inside a form may be the form's own, so a miss only skips a refusal, and the column is then judged as it runs, as it was before there was this check."),
    ("interp/from_around.rs", "reads_one", 1, "CONSERVATIVE: it declines at none of the four, and a miss leaves a column of a body to both checks, as a column of the statement is; what is held for a body over no row asks has_subquery beside it."),
    ("interp.rs", "check_where_scope", 1, "CONSERVATIVE: it refuses only a name it sees unbound, and a name inside a form may be the form's own, so a miss only skips a refusal."),
    ("interp.rs", "comprehension_start_ids", 1, "GUARDED: a pin value with a form is skipped first."),
    ("interp.rs", "constant_of", 1, "GUARDED: a value with a form or a draw is no constant, asked before its names."),
    ("interp.rs", "conditions_on_the_relationship", 1, "GUARDED: a conjunct with a form or one that draws is left out first."),
    ("interp.rs", "conjunct_over_the_start", 1, "GUARDED: draws || sealed || contains_opaque(c) returns None first."),
    ("interp.rs", "conjunct_reads_var", 1, "GUARDED by its callers: each skips a conjunct or map entry with contains_opaque first."),
    ("interp.rs", "constant_count_stage", 2, "GUARDED: a WHERE or map is answered only by the columnar aggregate, which declines what the rewrite leaves and lifts only a probe of an anonymous far end with a constant map; the bare count has no expression."),
    ("interp.rs", "creator_date_page_stage", 1, "GUARDED: a read set that is not empty, or a form, declines."),
    ("interp.rs", "decorr_candidate", 2, "CONSERVATIVE, run right (L-2433): a key read hidden in a form lets the site group, and the grouped walk binds the key to the same node under the same demand, which reads inside the forms."),
    ("interp.rs", "driven_from_its_seed", 1, "GUARDED: map entries join the seed's column filter only through !contains_opaque(c) && conjunct_only_on(c, var)."),
    ("interp.rs", "early_hop_filters", 1, "GUARDED: a conjunct with a form or a nondeterministic call is skipped first."),
    ("interp.rs", "end_set_from_membership", 1, "GUARDED: a haystack with a form is skipped first."),
    ("interp.rs", "exists_by_end_set", 2, "GUARDED: both sites decline on contains_opaque beside the read set."),
    ("interp.rs", "exists_by_uncorrelated_prefilter", 2, "GUARDED: the start map declines on contains_opaque, and a conjunct with a form goes to the per-row part."),
    ("interp.rs", "expr_mentions", 1, "INTERNAL: the free half of the over-approximating walk; subquery_mentions adds what the four forms name."),
    ("interp.rs", "factored_window", 5, "GUARDED: maps, WHERE, items, ORDER BY, SKIP and LIMIT are each declined on has_subquery before their reads are taken."),
    ("interp.rs", "filter_before_distinct", 1, "GUARDED: the split also declines when a name bound earlier and not projected appears anywhere in the predicate, forms included."),
    ("interp.rs", "finish", 3, "GUARDED: key_static requires no form; key_reads and the paged top-k add what subquery_mentions names, declining on None, and the paged top-k pages only a key whose forms name bare keys alone."),
    ("interp.rs", "fold_constant_conjuncts", 1, "GUARDED: a conjunct with free names, a form or a nondeterministic call is kept out of the fold."),
    ("interp.rs", "fold_one", 1, "CONSERVATIVE: the WHERE moves intact into the folded COUNT's body, where a name read inside a form keeps its binding; a miss only skips a decline."),
    ("interp.rs", "free_vars", 1, "INTERNAL: the walker that passes over nothing."),
    ("interp.rs", "free_vars_but", 24, "INTERNAL: the walker's own recursion. It declines at none of the four: what it's told to pass over it leaves out besides, so its names are at most free_vars'."),
    ("interp.rs", "free_vars_of", 1, "INTERNAL: the walker's wrapper for other modules."),
    ("interp.rs", "heavy_projection", 1, "NOT REPRODUCED: only items holding a form reach its read set; the audit's shape and its variants answered right in all 32 lanes of L-2433's probe (a 4-wide executor, binding at the breaker, late projection, columnar, count fold)."),
    ("interp.rs", "hoist_walk", 1, "GUARDED: hoistable_kind is false for any expression holding a form, at every depth."),
    ("interp.rs", "hoist_with_where", 1, "SCOPE: a WITH's WHERE sees the WITH's inputs (openCypher TCK WithWhere7), and so does a form in it: without a DISTINCT the carry adds the names in scope that subquery_mentions finds in the WHERE. Under a DISTINCT, or where either walk cannot read the statement, a form's name is not carried and reads as a new variable. Whether Neo4j reads a form's name there as the row's is an open compatibility question."),
    ("interp.rs", "hop0_memo_key", 1, "GUARDED by provenance: its conjuncts are early_hop_filters' and conditions_on_the_relationship's, which drop those with a form."),
    ("interp.rs", "is_sought_by_a_constant_map", 1, "GUARDED: a value is the same for every row only with no free name, no form (has_subquery beside the read set) and no draw; what isn't registers for each row, where its start is walked."),
    ("interp.rs", "join_at_middle", 1, "CONSERVATIVE: the read set only decides whether to prune, and every joined row meets the full WHERE; a miss costs pruning, not rows."),
    ("interp.rs", "keys_a_row_gives", 1, "CONSERVATIVE: only a description asks it which keys a row gives a value for, so a name read only inside a form leaves that key out, and EXPLAIN names the seek it named before; no row is sought by it."),
    ("interp.rs", "note_where", 2, "CONSERVATIVE: it feeds a cost choice, to bind lean and hydrate or to bind in full, and both answer the same."),
    ("interp.rs", "order_expr_reads_the_row", 1, "GUARDED: a key with a form returns false first."),
    ("interp.rs", "order_key_direct", 1, "GUARDED: the read set adds what subquery_mentions names, None declining, and it serves only a non-aggregating, non-DISTINCT top-k, where ORDER BY sees the input row anyway."),
    ("interp.rs", "order_keys_read_the_row", 1, "GUARDED: the read set adds what subquery_mentions names; a column a key's form names is checked, and None returns false."),
    ("interp.rs", "pinned_by", 1, "GUARDED by its caller: disjunction_seek_candidates skips an OR conjunct with contains_opaque."),
    ("interp.rs", "plan_seed", 2, "GUARDED by provenance: both expressions come from id_seek_expr or id_in_seek_expr, which skip a conjunct holding a form."),
    ("interp.rs", "plan_stage", 1, "GUARDED: a conjunct with contains_opaque stays unpushed."),
    ("interp.rs", "preselect_for_distinct_limit", 1, "GUARDED: a key with a form returns None first."),
    ("interp.rs", "project_rows_tail", 2, "GUARDED by its callers: every plan that reaches it is built by core_over_chain or the vectorized top-k recognisers, which decline items and keys with contains_opaque."),
    ("interp.rs", "prop_eq_candidates_reading", 1, "GUARDED: a conjunct with contains_opaque is skipped first."),
    ("interp.rs", "prop_prefix_candidates", 1, "GUARDED: a conjunct with contains_opaque is skipped first."),
    ("interp.rs", "prop_range_candidates", 1, "GUARDED: a conjunct with contains_opaque is skipped first."),
    ("interp.rs", "push_topk_below_grouping", 1, "GUARDED: a key with an aggregate or a form returns None first."),
    ("interp.rs", "reads_a_variable", 1, "GUARDED by provenance: seek values are built only by prop_eq_candidates_reading and disjunction_seek_candidates, which skip a conjunct with a form."),
    ("interp.rs", "reads_no_name", 1, "GUARDED: a form, a map projection or a label test returns false before the names are asked."),
    ("interp.rs", "resolve_constant_end", 1, "GUARDED: an expression with a form returns first."),
    ("interp.rs", "resolve_items", 1, "GUARDED: a form sets fits to false beside the read set."),
    ("interp.rs", "row_id_seek", 1, "GUARDED by provenance: the expression is id_seek_expr's, which skips a conjunct holding a form."),
    ("interp.rs", "semi_seek_shape", 1, "GUARDED: semi_seek_form declines a body whose WHERE holds a form, and the split is exists_by_uncorrelated_prefilter's, which a conjunct with a form leaves to the row's part; a miss only plans a body the prefilter would decline."),
    ("interp.rs", "sought_rel_id", 1, "GUARDED by provenance: the expression is id_seek_expr's, which skips a conjunct holding a form."),
    ("interp.rs", "start_scan_of", 1, "GUARDED by provenance: its joins come from indexable_equalities, which skips a conjunct with contains_opaque."),
    ("interp.rs", "takeable_var", 1, "GUARDED: an expression with a form counts as reading before the call."),
    ("interp.rs", "validate_single", 2, "CONSERVATIVE: both sites only raise an UndefinedVariable they see, and a name read only inside a form may be the form's own, so a miss only skips a refusal."),
    ("interp/index_page.rs", "index_order_shape", 1, "GUARDED: a value is a constant only with no free name and no form (contains_opaque beside the read set), and a WHERE with contains_opaque declines the page first."),
    ("interp/match_paths.rs", "names_nothing", 1, "GUARDED: an expression with a form or a draw is no constant, asked beside its names."),
    ("interp/point_seek.rs", "is_constant", 1, "GUARDED: a place is asked of an index only with every name known, no form (contains_opaque beside the read set) and no draw."),
    ("interp/rel_seek.rs", "leads", 1, "GUARDED: a value with a form is no reason to leave the hop to the matcher, which seeks by none (contains_opaque beside the read set)."),
    ("interp/rel_seek.rs", "named", 1, "GUARDED: a value is asked of an index only with every name in the row, no form (contains_opaque beside the read set) and no draw."),
    ("pipeline.rs", "agg_tail_read_set", 1, "GUARDED by provenance: the plan builders decline grouping keys, site arguments and post-WITH WHEREs holding a form, and aggregate_over_chain makes every name a form in an aggregate-bearing item mentions a grouping variable."),
    ("pipeline.rs", "aggregate_over_chain", 1, "CONSERVATIVE: a RETURN after the WITH is evaluated over the WITH's columns alone in both lanes, so a name hidden in a form is new in both; the rewrites that could strand one decline through clauses_subquery_mention_var."),
    ("pipeline.rs", "core_over_chain", 1, "GUARDED: an item with contains_opaque or an aggregate returns None first."),
    ("pipeline.rs", "count_star_only_return", 1, "GUARDED: the reorder keeps the set of matches, and aggregate_over_chain, the one recogniser that takes an aggregate-bearing item, declines a form's mention outside the grouping variables."),
    ("pipeline.rs", "distinct_form_a_over_chain", 1, "CONSERVATIVE: the RETURN sees only the WITH DISTINCT's columns, in both lanes."),
    ("pipeline.rs", "distinct_over_chain", 1, "GUARDED: a key with contains_opaque returns None first."),
    ("pipeline.rs", "expr_is_const", 1, "GUARDED: an expression with a form is not constant."),
    ("pipeline.rs", "join_tail_order_safe", 2, "CONSERVATIVE: it decides only whether the final key is total; a key whose form reads more is still one value per group, so a miss leaves ties, which have no order."),
    ("pipeline.rs", "nullable_agg_ok", 1, "CONSERVATIVE, run right (L-2433): a nullable name read only inside an ORDER BY form is evaluated over the output columns, where the null group's is null, as on the general path."),
    ("pipeline.rs", "try_split_varlen_then_fixed", 1, "GUARDED by its consumers, read for the WHERE recogniser and not run: the split goes only to the pipeline recognisers, whose WHERE recogniser declines a form unless it is a bare edge predicate over that stage's chain variables."),
    ("vectorized.rs", "gathered_for", 1, "GUARDED by its callers: a condition is one of a predicate already rewritten, which each lane declines when a form survives the rewrite; and a name not reported is a column not gathered, which eval_column declines for the walk to judge."),
    ("vectorized.rs", "raises_behind_a_false", 1, "GUARDED by its callers, as gathered_for; and a name not reported is left unbound, which at most raises here and sends the statement to the walk, whose answer it is."),
    ("vectorized.rs", "recognise_topk", 1, "GUARDED: an item with contains_opaque returns None first."),
    ("vectorized.rs", "unwind_stage2_plan", 1, "GUARDED: an item with contains_opaque returns None first."),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The indent and name of a function whose body opens on this line: `fn`
/// after an optional `pub` or `pub(…)`, `const` and `unsafe`, on a line that
/// does not end the declaration (`;`) or the body (`}`) itself.
fn fn_opened(line: &str) -> Option<(usize, String)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    let mut rest = &line[indent..];
    if let Some(r) = rest.strip_prefix("pub") {
        rest = match r.strip_prefix('(') {
            Some(r) => r.split_once(')')?.1,
            None => r,
        };
        rest = rest.strip_prefix(' ')?;
    }
    for word in ["const ", "unsafe "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    let end = line.trim_end();
    (!name.is_empty() && !end.ends_with(';') && !end.ends_with('}')).then_some((indent, name))
}

/// How many calls of the walkers this line of code makes: `free_vars(`,
/// `free_vars_of(` or `free_vars_but(` after no identifier character, and not
/// after `fn `.
fn calls_on(code: &str) -> usize {
    let mut n = 0;
    for (i, _) in code.match_indices("free_vars") {
        let before = &code[..i];
        if before.chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') || before.ends_with("fn ") {
            continue;
        }
        let after = &code[i + "free_vars".len()..];
        if ["(", "_of(", "_but("].iter().any(|call| after.starts_with(call)) {
            n += 1;
        }
    }
    n
}

#[test]
fn every_caller_of_the_under_reporting_walker_is_listed_with_its_reason() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    assert!(files.len() >= 20, "the premise: engram-graph's sources were found: {} files", files.len());
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let rel = file.strip_prefix(&src).expect("under src").to_string_lossy().replace('\\', "/");
        let mut open: Vec<(usize, String)> = Vec::new();
        for line in text.lines() {
            let indent = line.len() - line.trim_start_matches(' ').len();
            if line.trim() == "}" && open.last().is_some_and(|(i, _)| *i == indent) {
                open.pop();
                continue;
            }
            if let Some(f) = fn_opened(line) {
                open.push(f);
            }
            let code = line.split("//").next().unwrap_or("");
            let n = calls_on(code);
            if n > 0 {
                let name = open.last().map_or("?", |(_, f)| f.as_str()).to_string();
                *found.entry((rel.clone(), name)).or_default() += n;
            }
        }
    }
    let listed: BTreeMap<(String, String), usize> =
        CALLERS.iter().map(|(f, n, c, _)| ((f.to_string(), n.to_string()), *c)).collect();
    assert_eq!(listed.len(), CALLERS.len(), "the premise: each caller is listed once");
    assert!(CALLERS.iter().all(|(_, _, c, why)| *c > 0 && !why.is_empty()), "the premise: every row has calls and a reason");
    let mut wrong = Vec::new();
    for ((file, name), n) in &found {
        match listed.get(&(file.clone(), name.clone())) {
            None => wrong.push(format!("{file} {name}: {n} call(s), not listed")),
            Some(m) if m != n => wrong.push(format!("{file} {name}: {n} call(s), listed with {m}")),
            Some(_) => {}
        }
    }
    for ((file, name), m) in &listed {
        if !found.contains_key(&(file.clone(), name.clone())) {
            wrong.push(format!("{file} {name}: listed with {m} call(s), calls none"));
        }
    }
    assert!(
        wrong.is_empty(),
        "free_vars, free_vars_of and free_vars_but do not look inside an EXISTS, a COUNT, a pattern predicate or a pattern \
         comprehension, so they under-report what an expression reads. A caller that takes their names as a \
         proof of scope or of correlation declines when one of the four is present (has_subquery, \
         contains_opaque) or asks expr_mentions; list each caller here with the reason it may under-report:\n{}",
        wrong.join("\n")
    );
}
