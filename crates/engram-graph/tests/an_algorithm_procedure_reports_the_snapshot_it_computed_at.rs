//! The `engram.algo.*` procedure surface, through Cypher.
//!
//! Four modes over one computation: `stream`, `stats`, `mutate`, `write`. The
//! rule they exist to make safe is **the procedure never writes; the statement
//! does** — compute happens against a read snapshot, and `write` is an
//! ordinary bulk property set in a separate short transaction afterwards.
//!
//! The tests that matter most here are the refusals: an algorithm has no
//! slower path to fall back to, so a projection it cannot afford must produce
//! a typed error naming the numbers rather than an out-of-memory.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn g() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn node(g: &Graph, name: &str) -> u64 {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), Value::Str(name.into()));
    g.create_node(&["N".into()], &m).expect("node")
}

fn edge(g: &Graph, a: u64, b: u64) {
    g.create_rel(a, "R", b, &BTreeMap::new()).expect("rel");
}

fn run(g: &Graph, src: &str) -> engram_graph::interp::QueryResult {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn err(g: &Graph, src: &str) -> String {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    match run_query(g, &q, BTreeMap::new()) {
        Ok(r) => panic!(
            "`{src}` was expected to be refused, answered {:?}",
            r.columns
        ),
        Err(e) => e.to_string(),
    }
}

/// Two triangles joined by one edge.
fn corpus(g: &Graph) -> Vec<u64> {
    let n: Vec<u64> = (0..6).map(|i| node(g, &format!("n{i}"))).collect();
    for (a, b) in [(0, 1), (1, 2), (2, 0), (3, 4), (4, 5), (5, 3), (2, 3)] {
        edge(g, n[a], n[b]);
    }
    n
}

// ─── The four modes ────────────────────────────────────────────────────────

#[test]
fn an_algorithm_procedure_reports_the_snapshot_it_computed_at() {
    // THE SNAPSHOT IS THE GRAPH'S OWN COMMIT SEQUENCE (H4), and this test
    // changed with it, deliberately. It asserted only `asOf > 0`, which the
    // store's commit clock — the value `asOf` was — satisfies as well, and
    // that clock is moved by every tenant sharing the store. What a snapshot
    // stamp must do is move with THIS graph's commits and nothing else, so
    // that is what is pinned: equal to the graph's own sequence, still for a
    // read, and advanced by a write of its own. That it is still for another
    // graph's commits is `an_algorithm_procedure_reveals_no_other_realms_commits`.
    let g = g();
    corpus(&g);
    let q = "CALL engram.algo.pageRank.stream({nodeLabels: ['N']}) \
             YIELD nodeId, score, asOf RETURN nodeId, score, asOf";
    let r = run(&g, q);
    assert_eq!(r.rows.len(), 6);
    let seq = g.commit_seq() as i64;
    assert!(seq > 0, "building the corpus committed");
    for row in &r.rows {
        assert_eq!(
            row[2],
            Value::Int(seq),
            "every row carries the snapshot it describes, as its graph's commit sequence",
        );
        assert!(matches!(row[1], Value::Float(_)));
    }
    assert_eq!(as_of(&g, q), seq, "a read commits nothing, so the snapshot stands");
    node(&g, "newcomer");
    assert!(as_of(&g, q) > seq, "a commit of the graph's own moves it");
}

/// The `asOf` column of every row `src` answers, which must agree.
fn as_of(g: &Graph, src: &str) -> i64 {
    let r = run(g, src);
    let col = r
        .columns
        .iter()
        .position(|c| c == "asOf")
        .unwrap_or_else(|| panic!("`{src}` yields no asOf: {:?}", r.columns));
    let mut seen = r.rows.iter().map(|row| match row[col] {
        Value::Int(t) => t,
        ref other => panic!("asOf is not an integer: {other:?}"),
    });
    let first = seen.next().unwrap_or_else(|| panic!("`{src}` answered no rows"));
    assert!(seen.all(|t| t == first), "one computation, one snapshot: `{src}`");
    first
}

/// H4: `asOf` was the store's commit clock, which every tenant's commits move.
/// A tenant calling a read-mode procedure twice learned how many commits every
/// OTHER tenant made in between — the leak the sealed bookmark exists to close,
/// reopened through a YIELD column. The snapshot a procedure reports is now
/// its own graph's commit sequence, so realm 2 committing, in any way, moves
/// nothing realm 1 is told.
#[test]
fn an_algorithm_procedure_reveals_no_other_realms_commits() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(1), Namespace(1));
    let theirs = Graph::new(store, Realm(2), Namespace(1));
    corpus(&mine);
    corpus(&theirs);
    let calls = [
        "CALL engram.algo.pageRank.stream({nodeLabels: ['N']}) YIELD nodeId, asOf RETURN nodeId, asOf",
        "CALL engram.algo.wcc.stats({nodeLabels: ['N']}) YIELD asOf RETURN asOf",
        "MATCH (a:N {name: 'n0'}), (b:N {name: 'n5'}) \
         CALL engram.algo.kshortestpaths.stream({nodeLabels: ['N'], sourceNode: id(a), \
           targetNode: id(b), k: 1}) YIELD asOf RETURN asOf",
        "MATCH (a:N)-[:R]->(b:N) WITH collect({source: id(a), target: id(b), weight: 1.0}) AS e \
         CALL engram.algo.project({name: 'p', nodeLabels: ['N'], edges: e}) YIELD asOf RETURN asOf",
    ];
    run(
        &mine,
        "CALL engram.algo.wcc.mutate({nodeLabels: ['N'], mutateKey: 'kept'}) \
         YIELD asOf RETURN asOf",
    );
    let listed = |g: &Graph| {
        run(g, "CALL engram.algo.result.list() YIELD asOf, stale RETURN asOf, stale").rows
    };
    let before: Vec<i64> = calls.iter().map(|q| as_of(&mine, q)).collect();
    let list_before = listed(&mine);

    // The neighbour commits every way there is: direct writes, a transaction,
    // an algorithm's write-back.
    for i in 0..5 {
        node(&theirs, &format!("theirs-{i}"));
    }
    theirs.begin_txn().expect("begin");
    node(&theirs, "in a transaction");
    theirs.commit_txn().expect("commit");
    run(
        &theirs,
        "CALL engram.algo.degree.write({nodeLabels: ['N'], writeProperty: 'deg'}) \
         YIELD nodesWritten RETURN nodesWritten",
    );

    let after: Vec<i64> = calls.iter().map(|q| as_of(&mine, q)).collect();
    assert_eq!(
        before, after,
        "realm 1's asOf moved with realm 2's commits: it counts every tenant's writes"
    );
    assert_eq!(
        list_before,
        listed(&mine),
        "a kept result's asOf and staleness describe realm 1's own graph alone"
    );
    // The write-back's receipt carries H4's second stamp, `committedAt`,
    // which was the store's clock after the write: realm 2's commits above
    // put that well past realm 1's own sequence, so only realm 1's sequence
    // is equal to it.
    let receipt = run(
        &mine,
        "CALL engram.algo.degree.write({nodeLabels: ['N'], writeProperty: 'deg'}) \
         YIELD asOf, committedAt RETURN asOf, committedAt",
    );
    let (Value::Int(snapshot), Value::Int(committed)) = (&receipt.rows[0][0], &receipt.rows[0][1])
    else {
        panic!("both stamps must be integers: {:?}", receipt.rows[0]);
    };
    assert_eq!(*snapshot, before[0], "a write's asOf is realm 1's own sequence too");
    assert_eq!(
        *committed,
        mine.commit_seq() as i64,
        "realm 1's committedAt counted realm 2's commits: it is the store's clock"
    );
    assert!(committed > snapshot, "the write-back is realm 1's own commit, so it moves the stamp");
    // And the stamp is still a stamp: realm 1's own commit moves it.
    node(&mine, "mine");
    assert!(as_of(&mine, calls[0]) > before[0], "a commit of its own must move asOf");
}

#[test]
fn a_stream_is_ordered_by_node_id_rather_than_by_score() {
    // Sorting by score would need a tie-break the algorithm cannot supply, and
    // `ORDER BY score DESC` composes on top for free.
    let g = g();
    let n = corpus(&g);
    let r = run(
        &g,
        "CALL engram.algo.pageRank.stream({nodeLabels: ['N']}) \
         YIELD nodeId RETURN nodeId",
    );
    let got: Vec<i64> = r
        .rows
        .iter()
        .map(|x| match x[0] {
            Value::Int(i) => i,
            _ => panic!("expected an id"),
        })
        .collect();
    let mut want: Vec<i64> = n.iter().map(|x| *x as i64).collect();
    want.sort_unstable();
    assert_eq!(got, want);
}

#[test]
fn stats_summarises_without_a_row_per_node() {
    let g = g();
    corpus(&g);
    let r = run(
        &g,
        "CALL engram.algo.wcc.stats({nodeLabels: ['N']}) \
         YIELD nodeCount, converged, asOf, distribution \
         RETURN nodeCount, converged, asOf, distribution",
    );
    assert_eq!(r.rows.len(), 1, "stats is one row");
    assert_eq!(r.rows[0][0], Value::Int(6));
    assert!(matches!(r.rows[0][3], Value::Map(_)));
}

#[test]
fn mutate_publishes_a_result_that_result_stream_can_read_back() {
    // `mutate` is the composition mechanism — without a way to read it back it
    // would be a no-op with a receipt.
    let g = g();
    corpus(&g);
    let r = run(
        &g,
        "CALL engram.algo.pageRank.mutate({nodeLabels: ['N'], mutateKey: 'pr1'}) \
         YIELD mutateKey, nodeCount RETURN mutateKey, nodeCount",
    );
    assert_eq!(r.rows[0][0], Value::Str("pr1".into()));
    assert_eq!(r.rows[0][1], Value::Int(6));

    let s = run(
        &g,
        "CALL engram.algo.result.stream({mutateKey: 'pr1'}) \
         YIELD nodeId, value RETURN nodeId, value",
    );
    assert_eq!(s.rows.len(), 6);

    let l = run(
        &g,
        "CALL engram.algo.result.list() YIELD mutateKey, nodeCount, stale \
         RETURN mutateKey, nodeCount, stale",
    );
    assert_eq!(l.rows[0][0], Value::Str("pr1".into()));

    let d = run(
        &g,
        "CALL engram.algo.result.drop({mutateKey: 'pr1'}) YIELD dropped RETURN dropped",
    );
    assert_eq!(d.rows[0][0], Value::Bool(true));
}

#[test]
fn a_cached_result_survives_a_write_and_says_it_is_stale() {
    // **NEVER AUTO-INVALIDATED.** A cached result is a measurement of a past
    // graph; deleting it because the graph moved would destroy evidence rather
    // than maintain a cache — and the only available "refresh" would be a
    // silent multi-minute recompute inside what the user wrote as a read.
    let g = g();
    corpus(&g);
    run(
        &g,
        "CALL engram.algo.wcc.mutate({nodeLabels: ['N'], mutateKey: 'c'}) \
         YIELD mutateKey RETURN mutateKey",
    );
    node(&g, "newcomer");

    let s = run(
        &g,
        "CALL engram.algo.result.stream({mutateKey: 'c'}) YIELD nodeId RETURN nodeId",
    );
    assert_eq!(
        s.rows.len(),
        6,
        "the cached result still describes the graph it was computed on",
    );
    let l = run(
        &g,
        "CALL engram.algo.result.list() YIELD stale RETURN stale",
    );
    assert_eq!(
        l.rows[0][0],
        Value::Bool(true),
        "and it says so rather than pretending to be current",
    );
}

#[test]
fn a_missing_cached_result_is_an_error_not_an_empty_answer() {
    // "The algorithm found nothing" and "that result is gone" are different
    // facts, and only one of them is about the graph.
    let g = g();
    corpus(&g);
    let e = err(
        &g,
        "CALL engram.algo.result.stream({mutateKey: 'never'}) YIELD nodeId RETURN nodeId",
    );
    assert!(e.contains("no cached result"), "{e}");
    assert!(
        e.contains("ENGRAM_ALGO_CACHE_BYTES"),
        "must name the lever: {e}"
    );
}

#[test]
fn write_persists_the_scores_and_reports_both_stamps() {
    let g = g();
    let n = corpus(&g);
    let r = run(
        &g,
        "CALL engram.algo.degree.write({nodeLabels: ['N'], writeProperty: 'deg'}) \
         YIELD nodesWritten, asOf, committedAt RETURN nodesWritten, asOf, committedAt",
    );
    assert_eq!(r.rows[0][0], Value::Int(6));
    let (Value::Int(as_of), Value::Int(committed)) = (&r.rows[0][1], &r.rows[0][2]) else {
        panic!("both stamps must be integers: {:?}", r.rows[0]);
    };
    // Both in the graph's own sequence (H4): `committed >= as_of` alone held
    // for the store's clock too, which never trails the graph's sequence.
    assert_eq!(
        *committed,
        g.commit_seq() as i64,
        "the values landed at the graph's own commit, not the store's clock",
    );
    assert!(
        committed > as_of,
        "the values describe snapshot {as_of} and landed at {committed}, a later commit",
    );

    // And the property is an ordinary property afterwards.
    let read = run(&g, "MATCH (x:N) WHERE x.deg > 0 RETURN count(x)");
    assert_eq!(read.rows[0][0], Value::Int(6));
    let _ = n;
}

// ─── The refusals ──────────────────────────────────────────────────────────

#[test]
fn an_unknown_config_key_is_refused_with_a_suggestion() {
    // A misspelled `tolerance` that is silently ignored is a wrong answer that
    // looks right: the algorithm converges somewhere else and says nothing.
    let g = g();
    corpus(&g);
    let e = err(
        &g,
        "CALL engram.algo.pageRank.stream({tolerence: 0.1}) YIELD nodeId RETURN nodeId",
    );
    assert!(e.contains("unknown config key"), "{e}");
    assert!(e.contains("tolerance"), "must suggest the real key: {e}");
}

#[test]
fn a_config_value_of_the_wrong_type_is_refused_by_name() {
    let g = g();
    corpus(&g);
    for (cfg, needle) in [
        ("{maxIterations: 'many'}", "maxIterations"),
        ("{nodeLabels: 3}", "nodeLabels"),
        ("{orientation: 'SIDEWAYS'}", "orientation"),
        ("{dampingFactor: 2.0}", "dampingFactor"),
    ] {
        let e = err(
            &g,
            &format!("CALL engram.algo.pageRank.stream({cfg}) YIELD nodeId RETURN nodeId"),
        );
        assert!(e.contains(needle), "`{cfg}` must name the key: {e}");
    }
}

#[test]
fn mutate_without_a_key_and_write_without_a_property_are_refused() {
    let g = g();
    corpus(&g);
    let e = err(
        &g,
        "CALL engram.algo.wcc.mutate({nodeLabels: ['N']}) YIELD mutateKey RETURN mutateKey",
    );
    assert!(e.contains("mutateKey"), "{e}");
    let e = err(
        &g,
        "CALL engram.algo.wcc.write({nodeLabels: ['N']}) YIELD writeProperty RETURN writeProperty",
    );
    assert!(e.contains("writeProperty"), "{e}");
}

#[test]
fn a_traversal_without_a_source_node_is_refused() {
    let g = g();
    corpus(&g);
    let e = err(
        &g,
        "CALL engram.algo.bfs.stream({nodeLabels: ['N']}) YIELD nodeId RETURN nodeId",
    );
    assert!(e.contains("sourceNode"), "{e}");
}

#[test]
fn a_source_outside_the_projection_is_refused_rather_than_answering_nothing() {
    let g = g();
    corpus(&g);
    let e = err(
        &g,
        "CALL engram.algo.bfs.stream({nodeLabels: ['N'], sourceNode: 99999}) \
         YIELD nodeId RETURN nodeId",
    );
    assert!(e.contains("not in this projection"), "{e}");
}

// ─── Classification ────────────────────────────────────────────────────────

#[test]
fn stream_and_stats_are_read_only_while_mutate_and_write_are_not() {
    // The mode-sensitive classification the procedure catalogue makes possible:
    // no part of the engine parses a procedure NAME to decide what it may do.
    for name in [
        "engram.algo.pagerank.stream",
        "engram.algo.pagerank.stats",
        "engram.algo.result.list",
        "engram.algo.result.stream",
    ] {
        assert!(engram_proc::is_read_only(name), "{name} must be read-only");
    }
    for name in [
        "engram.algo.pagerank.mutate",
        "engram.algo.pagerank.write",
        "engram.algo.result.drop",
    ] {
        assert!(!engram_proc::is_read_only(name), "{name} must not be");
    }
}

#[test]
fn every_algorithm_is_reachable_in_every_mode() {
    // THE NAME WAS A CLAIM THIS TEST DID NOT MAKE.
    //
    // It iterated seven of the eleven algorithms and called `.stream` on each,
    // under a name that promised every algorithm in every mode. Around thirty
    // algorithm/mode pairs looked covered by it and were not — including every
    // `.write`, which is the only mode that touches the keyspace, and every
    // mode of `sssp`, which no test reached at all.
    //
    // It is now driven from the CATALOGUE rather than a hand-written list, so
    // an algorithm added later is covered the day it is added rather than the
    // day someone remembers this file. That is the only version of "every"
    // that stays true.
    let g = g();
    corpus(&g);
    let src_id = first_node_id(&g);

    let mut seen = 0usize;
    for name in engram_proc::names() {
        let Some(rest) = name.strip_prefix("engram.algo.") else {
            continue;
        };
        // The path and cache procedures are not algorithm/mode pairs: they
        // have their own files, and `result.*` has no projection at all.
        if rest.starts_with("result.") || rest.starts_with("kshortestpaths") || rest.starts_with("astar") {
            continue;
        }
        // It compares nodes by their properties and takes no relationship type:
        // called in every mode in a file of its own.
        if rest.starts_with("knn.") {
            continue;
        }
        let Some((alg, mode)) = rest.rsplit_once('.') else {
            continue;
        };
        seen += 1;

        // Each mode needs the config that mode requires — a missing
        // `writeProperty` is a refusal, and a test that took the refusal as
        // "reachable" would be the same defect one layer along.
        let extra = match mode {
            "mutate" => format!(", mutateKey: 'k_{alg}'"),
            // Its answer is pairs, kept on relationships of a type it is given.
            "write" if alg == "nodesimilarity" => ", writeRelationshipType: 'P', writeProperty: 'p'".to_string(),
            "write" => format!(", writeProperty: 'p_{alg}'"),
            _ => String::new(),
        };
        // BFS and SSSP are the two that traverse FROM somewhere.
        let source = if alg == "bfs" || alg == "sssp" {
            format!(", sourceNode: {src_id}")
        } else {
            String::new()
        };
        let stmt = format!(
            "CALL engram.algo.{alg}.{mode}({{nodeLabels: ['N'], relationshipTypes: ['R'] \
             {source}{extra}}})"
        );
        let r = engram_graph::run_query(
            &g,
            &engram_cypher::parse_statement(&stmt).expect("parses"),
            BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("`{name}` is catalogued but not callable: {e:?}"));
        assert!(
            !r.rows.is_empty(),
            "`{name}` answered no rows — a catalogued procedure that returns nothing is \
             indistinguishable from one with no body",
        );
    }
    // THE VACUITY GUARD. Driving from the catalogue means a filter that
    // matched nothing would pass silently, which is exactly the shape this
    // test was already failing in.
    assert!(
        seen >= 40,
        "only {seen} algorithm/mode pairs were exercised; the catalogue holds eleven \
         algorithms in four modes, so a count this low means the filter above stopped \
         matching",
    );
}

/// The id of some node in the corpus, for the traversal algorithms.
fn first_node_id(g: &engram_graph::Graph) -> i64 {
    let r = engram_graph::run_query(
        g,
        &engram_cypher::parse_statement("MATCH (n:N) RETURN id(n) ORDER BY id(n) LIMIT 1")
            .expect("parses"),
        BTreeMap::new(),
    )
    .expect("runs");
    match r.rows[0][0] {
        Value::Int(i) => i,
        ref other => panic!("expected an id, got {other:?}"),
    }
}

#[test]
fn a_standalone_algorithm_call_returns_its_declared_columns() {
    // The procedure-catalogue work and the algorithm work meeting: a `CALL`
    // that ends a query needs no YIELD.
    let g = g();
    corpus(&g);
    let r = run(&g, "CALL engram.algo.wcc.stats({nodeLabels: ['N']})");
    assert_eq!(
        r.columns,
        vec![
            "nodeCount".to_string(),
            "relationshipCount".into(),
            "iterations".into(),
            "converged".into(),
            "asOf".into(),
            "distribution".into(),
            "outsideProjection".into(),
        ],
    );
}
