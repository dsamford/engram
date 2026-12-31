//! What the clauses after a place demand, each place walked once
//! ([`super::Suffixes`]), against the walk it replaced, which is written out
//! below as the reference.
//!
//! NEVER RUN THE LAST TEST WITHOUT THE MENDED WALK, nor call the reference
//! with more than a few stages: what it asks of the clauses after a place
//! grows with each stage past any clock. The last test counts a small
//! statement's walks first, and fails there.

use std::collections::BTreeMap;

use super::*;

fn old_demands_after(clauses: &[Clause]) -> BTreeMap<String, VarDemand> {
    let mut demands: BTreeMap<String, VarDemand> = BTreeMap::new();
    let walk = |e: &Expr, demands: &mut BTreeMap<String, VarDemand>| {
        collect_demand(e, &mut Vec::new(), demands);
    };
    let projection = |proj: &Projection, demands: &mut BTreeMap<String, VarDemand>| -> bool {
        if proj.star {
            return false;
        }
        for it in &proj.items {
            walk(&it.expr, demands);
        }
        for o in &proj.order {
            walk(&o.expr, demands);
        }
        true
    };
    for (i, c) in clauses.iter().enumerate() {
        match c {
            Clause::Match {
                pattern, where_, ..
            } => {
                for path in &pattern.paths {
                    if let Some(v) = &path.var {
                        note_full(&mut demands, v);
                    }
                    let mut nodes = vec![&path.start];
                    for (rel, node) in &path.hops {
                        nodes.push(node);
                        if let Some(v) = &rel.var {
                            note_full(&mut demands, v);
                        }
                        if let Some(p) = &rel.props {
                            walk(p, &mut demands);
                        }
                    }
                    for node in nodes {
                        if let Some(v) = &node.var {
                            if node.props.is_some() {
                                note_full(&mut demands, v);
                            } else {
                                demands.entry(v.clone()).or_insert_with(|| {
                                    VarDemand::Props(std::collections::BTreeSet::new())
                                });
                            }
                        }
                        if let Some(p) = &node.props {
                            walk(p, &mut demands);
                        }
                    }
                }
                if let Some(w) = where_ {
                    walk(w, &mut demands);
                }
            }
            Clause::Unwind { expr, .. } => walk(expr, &mut demands),
            Clause::Search(s) => {
                for e in s.input_exprs().chain(s.post.iter()) {
                    walk(e, &mut demands);
                }
            }
            Clause::With { proj, where_ } => {
                if proj.star {
                    note_full(&mut demands, DEMAND_EVERYTHING);
                    break;
                }
                old_carry_demand_through_with(proj, where_.as_ref(), &clauses[i + 1..], &mut demands);
                break;
            }
            Clause::Return { proj, .. } => {
                if !projection(proj, &mut demands) {
                    note_full(&mut demands, DEMAND_EVERYTHING);
                }
                break;
            }
            Clause::Set { items } => set_items_demand(items, &mut demands),
            Clause::Merge { path, on_create, on_match } => {
                if let Some(v) = &path.var {
                    note_full(&mut demands, v);
                }
                let mut nodes = vec![&path.start];
                for (rel, node) in &path.hops {
                    nodes.push(node);
                    if let Some(v) = &rel.var {
                        note_full(&mut demands, v);
                    }
                    if let Some(p) = &rel.props {
                        walk(p, &mut demands);
                    }
                }
                for node in nodes {
                    if let Some(v) = &node.var {
                        if node.props.is_some() || !node.labels.is_empty() {
                            note_full(&mut demands, v);
                        } else {
                            demands
                                .entry(v.clone())
                                .or_insert_with(|| VarDemand::Props(std::collections::BTreeSet::new()));
                        }
                    }
                    if let Some(p) = &node.props {
                        walk(p, &mut demands);
                    }
                }
                set_items_demand(on_create, &mut demands);
                set_items_demand(on_match, &mut demands);
            }
            Clause::Create { pattern } => {
                for path in &pattern.paths {
                    if let Some(v) = &path.var {
                        note_full(&mut demands, v);
                    }
                    let whole = path.var.is_some();
                    let mut nodes = vec![&path.start];
                    for (rel, node) in &path.hops {
                        nodes.push(node);
                        if let Some(v) = &rel.var {
                            note_full(&mut demands, v);
                        }
                        if let Some(p) = &rel.props {
                            walk(p, &mut demands);
                        }
                    }
                    for node in nodes {
                        if let Some(v) = &node.var {
                            if whole {
                                note_full(&mut demands, v);
                            } else {
                                demands
                                    .entry(v.clone())
                                    .or_insert_with(|| VarDemand::Props(std::collections::BTreeSet::new()));
                            }
                        }
                        if let Some(p) = &node.props {
                            walk(p, &mut demands);
                        }
                    }
                }
            }
            Clause::Delete { exprs, .. } => {
                for e in exprs {
                    match e {
                        Expr::Var(v) => {
                            demands.entry(v.clone()).or_insert_with(|| {
                                VarDemand::Props(std::collections::BTreeSet::new())
                            });
                        }
                        other => walk(other, &mut demands),
                    }
                }
            }
            _ => {
                note_full(&mut demands, DEMAND_EVERYTHING);
                break;
            }
        }
    }
    demands
}

fn old_carry_demand_through_with(
    proj: &Projection,
    where_: Option<&Expr>,
    rest: &[Clause],
    demands: &mut BTreeMap<String, VarDemand>,
) {
    let mut later = old_demands_after(rest);
    let everything = later.remove(DEMAND_EVERYTHING).is_some();
    let reads: Vec<&Expr> = proj
        .order
        .iter()
        .map(|o| &o.expr)
        .chain(where_)
        .chain(proj.skip.iter())
        .chain(proj.limit.iter())
        .collect();
    let mut here: BTreeMap<String, VarDemand> = BTreeMap::new();
    for e in &reads {
        collect_demand(e, &mut Vec::new(), &mut here);
    }
    for it in &proj.items {
        let (Some(passed), Some(name)) = (passed_on(&it.expr), projected_name(it)) else {
            collect_demand(&it.expr, &mut Vec::new(), demands);
            continue;
        };
        match passed {
            PassedOn::Whole(x) => {
                if everything {
                    merge_demand_on(demands, x, Some(&VarDemand::Full));
                }
                for from in [&later, &here] {
                    merge_demand_on(demands, x, from.get(name));
                    if let Some(tested) = from.get(&label_demand_key(name)) {
                        merge_demand_on(demands, &label_demand_key(x), Some(tested));
                    }
                }
            }
            PassedOn::Gathered(x) => {
                let elements = if !everything && reads.iter().all(|e| reads_only_the_length_of(e, name)) {
                    old_element_demand(rest, name)
                } else {
                    VarDemand::Full
                };
                merge_demand_on(demands, x, Some(&elements));
            }
        }
    }
    for (k, d) in later.into_iter().chain(here) {
        merge_demand_on(demands, &k, Some(&d));
    }
}

fn old_element_demand(clauses: &[Clause], list: &str) -> VarDemand {
    let mut out = VarDemand::Props(std::collections::BTreeSet::new());
    let taken = |at: usize, alias: &str| -> Option<VarDemand> {
        let after = old_demands_after(&clauses[at + 1..]);
        if after.contains_key(&label_demand_key(alias)) || after.contains_key(DEMAND_EVERYTHING) {
            return None;
        }
        Some(after.get(alias).cloned().unwrap_or_else(|| VarDemand::Props(std::collections::BTreeSet::new())))
    };
    let is_list = |e: &Expr| matches!(e, Expr::Var(v) if v == list);
    for (i, c) in clauses.iter().enumerate() {
        match c {
            Clause::Unwind { expr, alias } => {
                if is_list(expr) {
                    let Some(d) = taken(i, alias) else {
                        return VarDemand::Full;
                    };
                    merge_demand(&mut out, &d);
                } else if !reads_only_the_length_of(expr, list) {
                    return VarDemand::Full;
                }
                if alias == list {
                    return out;
                }
            }
            Clause::With { proj, where_ } => {
                if proj.star {
                    return VarDemand::Full;
                }
                let reads: Vec<&Expr> =
                    proj.order.iter().map(|o| &o.expr).chain(where_).chain(proj.skip.iter()).chain(proj.limit.iter()).collect();
                for e in &reads {
                    if !reads_only_the_length_of(e, list) {
                        return VarDemand::Full;
                    }
                }
                let mut here: BTreeMap<String, VarDemand> = BTreeMap::new();
                for e in &reads {
                    collect_demand(e, &mut Vec::new(), &mut here);
                }
                for it in &proj.items {
                    let name = projected_name(it);
                    let element = match &it.expr {
                        Expr::Index(base, at) if is_list(base) && reads_only_the_length_of(at, list) => true,
                        Expr::Call { name: f, args, .. } if f == "head" || f == "last" => {
                            matches!(args.as_slice(), [a] if is_list(a))
                        }
                        _ => false,
                    };
                    match (&it.expr, name) {
                        (e, Some(name)) if is_list(e) => {
                            if !reads.iter().all(|r| reads_only_the_length_of(r, name)) {
                                return VarDemand::Full;
                            }
                            merge_demand(&mut out, &old_element_demand(&clauses[i + 1..], name));
                        }
                        (_, Some(name)) if element => {
                            let Some(d) = taken(i, name) else {
                                return VarDemand::Full;
                            };
                            merge_demand(&mut out, &d);
                            if here.contains_key(&label_demand_key(name)) || here.contains_key(DEMAND_EVERYTHING) {
                                return VarDemand::Full;
                            }
                            if let Some(d) = here.get(name) {
                                merge_demand(&mut out, d);
                            }
                        }
                        (e, _) => {
                            if !reads_only_the_length_of(e, list) {
                                return VarDemand::Full;
                            }
                        }
                    }
                }
                return out;
            }
            Clause::Return { proj, .. } => {
                if proj.star {
                    return VarDemand::Full;
                }
                let reads = proj
                    .items
                    .iter()
                    .map(|it| &it.expr)
                    .chain(proj.order.iter().map(|o| &o.expr))
                    .chain(proj.skip.iter())
                    .chain(proj.limit.iter());
                for e in reads {
                    if !reads_only_the_length_of(e, list) {
                        return VarDemand::Full;
                    }
                }
                return out;
            }
            other => {
                let d = old_demands_after(std::slice::from_ref(other));
                if d.contains_key(list) || d.contains_key(DEMAND_EVERYTHING) {
                    return VarDemand::Full;
                }
            }
        }
    }
    out
}

/// Every demand, in name order, as text.
fn shown(demands: &BTreeMap<String, VarDemand>) -> String {
    let one = |d: &VarDemand| match d {
        VarDemand::Full => "whole".to_string(),
        VarDemand::Props(p) => format!("{p:?}"),
    };
    demands.iter().map(|(k, d)| format!("{k:?}: {}", one(d))).collect::<Vec<_>>().join("; ")
}

fn clauses(src: &str) -> Vec<Clause> {
    clauses_if_it_parses(src).unwrap_or_else(|| panic!("`{src}` does not parse"))
}

fn clauses_if_it_parses(src: &str) -> Option<Vec<Clause>> {
    match engram_cypher::parse_statement(src).ok()? {
        Query::Single(q) => Some(q.clauses),
        Query::Union { .. } => None,
    }
}

fn same(src: &str, all: &[Clause]) {
    for from in 0..=all.len() {
        assert_eq!(shown(&demands_after(&all[from..])), shown(&old_demands_after(&all[from..])), "`{src}` from clause {from}");
    }
}

/// Every run of three of these clauses, between a MATCH and each RETURN.
#[test]
fn every_place_demands_what_the_old_walk_said() {
    let stages = [
        "WITH collect(x) AS l UNWIND l AS x",
        "WITH collect(x) AS l, x",
        "WITH collect(x) AS l, collect(y) AS k",
        "WITH l AS k, l AS l, x",
        "WITH l[0] AS y, x",
        "WITH head(l) AS y, l",
        "WITH head(collect(x)) AS y, x",
        "WITH x, collect(y) AS l ORDER BY size(l) LIMIT 3",
        "WITH x, collect(y) AS l WHERE l[0].p = 1",
        "WITH x AS y WHERE y:M ORDER BY y.q",
        "WITH x, l[1] AS y WHERE y.p = 2",
        "WITH *",
        "UNWIND l AS y",
        "UNWIND l AS l",
        "MATCH (x)-[r:T]->(y {k: 1}) WHERE y.p > x.q",
        "SET x.p = y.q",
        "MERGE (x)-[:S]->(y)",
    ];
    let mut compared = 0;
    let returns = ["RETURN x.p AS p, size(l) AS n", "RETURN y", "RETURN count(x) AS n", "RETURN *"];
    for a in stages {
        for b in stages {
            for c in stages {
                for r in returns {
                    // One that reads after a write with no WITH between may not parse.
                    let src = format!("MATCH (x:L)-[:T]->(y) {a} {b} {c} {r}");
                    if let Some(all) = clauses_if_it_parses(&src) {
                        same(&src, &all);
                        compared += 1;
                    }
                }
            }
        }
    }
    assert!(compared > 10_000, "the premise: only {compared} statements were compared");
}

#[test]
fn a_few_more_shapes_demand_what_the_old_walk_said() {
    for src in [
        "MATCH (x:L) RETURN x",
        "MATCH p = (x)-[r]->(y) WITH collect(p) AS l, r UNWIND l AS q RETURN q, r.w",
        "MATCH (x) CALL { WITH x MATCH (x)-->(y) RETURN collect(y) AS l } WITH l UNWIND l AS y RETURN y.p",
        "MATCH (x) WITH collect(x) AS l CREATE (z:Z {n: size(l)}) RETURN z",
        "MATCH (x) WITH collect(x) AS l FOREACH (y IN l | SET y.p = 1)",
        "MATCH (x) WITH collect(x) AS l WITH l AS a WITH a AS b UNWIND b AS y RETURN y.p",
        "MATCH (x) WITH collect(x) AS l UNWIND l AS y WITH collect(y) AS k UNWIND k AS z RETURN z.p, labels(z)",
        "MATCH (x) WITH collect(x) AS l UNWIND l AS y DELETE y",
        "MATCH (x) WITH collect(x) AS l RETURN [y IN l | y.p] AS ps",
    ] {
        same(src, &clauses(src));
    }
}

/// A statement of `k` stages, each of which gathers what the one before
/// took apart, and how many places its demands walked.
fn walks(k: usize) -> (usize, usize) {
    let all = clauses(&format!("MATCH (x:L) {} RETURN count(x) AS n", "WITH collect(x) AS l UNWIND l AS x ".repeat(k)));
    let mut suffixes = Suffixes::of(&all);
    let _ = suffixes.demands(0);
    (suffixes.walks, all.len())
}

/// A stopped statement's walk ends at the next place, says so, and what it had
/// found is not given for an answer.
#[test]
fn a_stopped_walk_ends_at_the_next_place() {
    let all = clauses(&format!("MATCH (x:L) {} RETURN count(x) AS n", "WITH collect(x) AS l UNWIND l AS x ".repeat(12)));
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    crate::cancel::with_cancel(Some(std::sync::Arc::clone(&flag)), || {
        let mut suffixes = Suffixes { stops: true, stop_at: 5, ..Suffixes::of(&all) };
        let _ = suffixes.demands(0);
        assert!(suffixes.stopped && suffixes.walks == 5, "stopped at the fifth place, {} were walked", suffixes.walks);
        assert!(matches!(demands_or_stop(&all), Err(RunError::Cancelled)), "a stopped walk answered");
        // One that nobody can stop answers in full.
        assert_eq!(shown(&demands_after(&all)), shown(&old_demands_after(&all)));
    });
    assert_eq!(shown(&demands_or_stop(&all).expect("not stopped")), shown(&demands_after(&all)));
}

/// Each place is walked at most once, however many stages follow it.
#[test]
fn a_place_is_walked_once() {
    for k in [1, 4, 8] {
        let (walked, places) = walks(k);
        assert!(walked <= places + 1, "{k} stages: {walked} walks over {places} clauses");
    }
    let deep = std::thread::Builder::new().stack_size(16 * 1024 * 1024).spawn(|| walks(60)).expect("a thread");
    let (walked, places) = deep.join().expect("walked");
    assert!(walked <= places + 1, "60 stages: {walked} walks over {places} clauses");
}
