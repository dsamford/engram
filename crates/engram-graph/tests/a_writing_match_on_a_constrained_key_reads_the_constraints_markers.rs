//! A WRITING statement's MATCH on a key a uniqueness constraint covers is
//! answered from the constraint's markers, written in the pattern's map or
//! as an equality of its WHERE (ledger L-2214).
//!
//! Neo4j backs a uniqueness constraint with an index, so an application's
//! schema declares no other on such a key. Engram's constraint holds markers,
//! one point read to the node that holds a value, and a read seeks them
//! (L-2167). The matcher every writing statement takes did so only for a map
//! of several keys: a map of one key asked the declared index the key does
//! not have and then the partition's, or walked the label; and an equality in
//! the WHERE was carried into the map only for a declared key (L-2210), so it
//! walked the label too.
//!
//! Every write is held to the same write on a graph with no constraint.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MARKER: &str = "interp.seed answered from a constraint's markers";
const SOUGHT: &str = "interp.seed sought a uniqueness constraint's markers";
const CARRIED: &str = "interp.matcher carried a WHERE equality into its pattern map";
const LABEL: &str = "interp.seed walked its label";
const UNDECLARED: &str = "interp.seed answered by an undeclared key's index";
const NODES_IN_FULL: &str = "graph.nodes materialised in full";

const USERS: i64 = 2_000;

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn ok(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| ok(g, src, p));
    (rows, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn params(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

/// 2,000 users, each of its own `ext` and of one of four tenants with its
/// own `slug` in it; `constrained`: `ext` unique, and (`tenant`, `slug`)
/// unique together. No index is declared.
fn users(constrained: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if constrained {
        ddl(&g, "CREATE CONSTRAINT user_ext FOR (u:User) REQUIRE u.ext IS UNIQUE");
        ddl(&g, "CREATE CONSTRAINT user_slug FOR (u:User) REQUIRE (u.tenant, u.slug) IS UNIQUE");
    }
    ok(
        &g,
        &format!(
            "UNWIND range(1, {USERS}) AS i CREATE (:User {{ext: 'u-' + toString(i), n: i, tenant: 't' + toString(i % 4), \
             slug: 's-' + toString(i), seen: 0}})"
        ),
        &BTreeMap::new(),
    );
    g
}

fn seen(g: &Graph) -> Vec<Vec<Value>> {
    ok(g, "MATCH (u:User) WHERE u.seen > 0 RETURN u.ext, u.seen ORDER BY u.ext", &BTreeMap::new())
}

/// A MAP OF ONE CONSTRAINED KEY IS ANSWERED FROM THE MARKERS: one node read,
/// no walk of the label and no index built, for a value held and for one no
/// node holds.
#[test]
fn a_writing_match_on_a_constrained_key_in_its_map_reads_the_markers() {
    let g = users(true);
    let twin = users(false);
    let src = "MATCH (u:User {ext: $ext}) SET u.seen = u.seen + 1 RETURN u.n";
    for (what, ext, rows) in [("held", "u-777", 1usize), ("held by none", "u-0", 0)] {
        let p = params(&[("ext", Value::Str(ext.into()))]);
        let want = ok(&twin, src, &p);
        let (got, c) = traced(&g, src, &p);
        assert_eq!(got, want, "{what}");
        assert_eq!(got.len(), rows, "{what}");
        assert_eq!(count(&c, MARKER), 1, "{what}: the markers did not answer: {c:#?}");
        assert_eq!(count(&c, SOUGHT), 1, "{what}: {c:#?}");
        assert_eq!(count(&c, LABEL) + count(&c, UNDECLARED), 0, "{what}: a walk or an undeclared index: {c:#?}");
        assert!(count(&c, NODES_IN_FULL) <= 4, "{what}: {} nodes in full: {c:#?}", count(&c, NODES_IN_FULL));
    }
    assert_eq!(seen(&g), seen(&twin));
    assert_eq!(seen(&g), [vec![Value::Str("u-777".into()), Value::Int(1)]]);
}

/// AN EQUALITY OF THE WHERE ON A CONSTRAINED KEY IS CARRIED AND ANSWERED
/// THE SAME WAY, alone and for a constraint of two keys, one in the map and
/// one in the WHERE.
#[test]
fn a_writing_match_on_a_constrained_key_in_its_where_reads_the_markers() {
    let g = users(true);
    let twin = users(false);
    for (what, src, p, rows) in [
        (
            "one key in the WHERE",
            "MATCH (u:User) WHERE u.ext = $ext SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("ext", Value::Str("u-12".into()))]),
            1usize,
        ),
        (
            "the value on the left",
            "MATCH (u:User) WHERE $ext = u.ext AND u.n > 0 SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("ext", Value::Str("u-13".into()))]),
            1,
        ),
        (
            "two keys in the WHERE",
            "MATCH (u:User) WHERE u.tenant = $t AND u.slug = $s SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("t", Value::Str("t2".into())), ("s", Value::Str("s-14".into()))]),
            1,
        ),
        (
            "one key in the map, one in the WHERE",
            "MATCH (u:User {tenant: $t}) WHERE u.slug = $s SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("t", Value::Str("t3".into())), ("s", Value::Str("s-15".into()))]),
            1,
        ),
        (
            "two keys no node holds together",
            "MATCH (u:User) WHERE u.tenant = $t AND u.slug = $s SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("t", Value::Str("t0".into())), ("s", Value::Str("s-15".into()))]),
            0,
        ),
    ] {
        let want = ok(&twin, src, &p);
        let (got, c) = traced(&g, src, &p);
        assert_eq!(got, want, "{what}");
        assert_eq!(got.len(), rows, "{what}");
        assert_eq!(count(&c, MARKER), 1, "{what}: the markers did not answer: {c:#?}");
        assert_eq!(count(&c, LABEL) + count(&c, UNDECLARED), 0, "{what}: a walk or an undeclared index: {c:#?}");
        assert!(count(&c, CARRIED) >= 1, "{what}: nothing was carried: {c:#?}");
    }
    assert_eq!(seen(&g), seen(&twin));
    assert_eq!(seen(&g).len(), 4);
}

/// WHAT THE MARKERS DO NOT ANSWER IS FOUND AS BEFORE: half a constraint's
/// keys, a key no constraint covers, a null, and an equality under an OR
/// each write what the graph with no constraint writes.
#[test]
fn what_the_markers_do_not_answer_is_found_as_before() {
    let g = users(true);
    let twin = users(false);
    for (what, src, p) in [
        (
            "half the two-key constraint",
            "MATCH (u:User) WHERE u.slug = $s SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("s", Value::Str("s-20".into()))]),
        ),
        (
            "a key no constraint covers",
            "MATCH (u:User) WHERE u.n = $n SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("n", Value::Int(21))]),
        ),
        (
            "a null",
            "MATCH (u:User) WHERE u.ext = $ext SET u.seen = u.seen + 1 RETURN u.n",
            params(&[("ext", Value::Null)]),
        ),
        (
            "an equality under an OR",
            "MATCH (u:User) WHERE u.ext = $ext OR u.n = 23 SET u.seen = u.seen + 1 RETURN u.n ORDER BY u.n",
            params(&[("ext", Value::Str("u-22".into()))]),
        ),
    ] {
        let want = ok(&twin, src, &p);
        let (got, c) = traced(&g, src, &p);
        assert_eq!(got, want, "{what}");
        assert_eq!(count(&c, MARKER), 0, "{what}: {c:#?}");
    }
    assert_eq!(seen(&g), seen(&twin));
    assert_eq!(seen(&g).len(), 4);
}
