#![allow(non_snake_case)]
//! The sparse index's search machinery (the remediation plan's D8, second
//! half): block-max WAND over dense-ordinal postings, filter columns declared
//! with `WITH [...]`, and one-byte codes.
//!
//! What the engine is held to:
//!
//! * pruning never changes the answer: the search equals scoring every
//!   document by hand, score bits and tie order included, for positive and
//!   negative weights, with and without IDF — and it scores FEWER documents
//!   than share a term with the query;
//! * a filtered search returns the best `k` among the passing documents,
//!   exactly, and a filter property's writes are caught up, not rebuilt;
//! * over codes the postings take less memory, every returned score is the
//!   exact one, recall holds at the default expansion, and an expansion
//!   covering every document answers exactly; a fold of a coded base reads
//!   the store;
//! * the settings are validated, stored, survive a reopen and are listed;
//! * the startup warm builds the index.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{SparseValue, Value, parse_any};
use engram_graph::{
    FilterOp, Graph, IndexDef, QueryResult, SparseConfig, SparsePlan, VectorFilter, run_stmt,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).expect_err("refused").to_string()
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn unit(x: u64) -> f64 {
    (x >> 11) as f64 / (1u64 << 53) as f64
}

/// A seeded document of `lo..=hi` terms over a 1,000-term vocabulary with a
/// skewed term distribution (low ids common, as real vocabularies are), so
/// some posting lists are long and pruning has something to skip. When
/// `signed`, about one weight in five is negative.
fn doc(seed: u64, lo: u64, hi: u64, signed: bool) -> SparseValue {
    let n = lo + splitmix(seed) % (hi - lo + 1);
    let mut pairs = BTreeMap::new();
    for i in 0..n {
        let r = splitmix(seed.wrapping_mul(1_000_003).wrapping_add(i));
        let term = (unit(r).powi(3) * 1000.0) as u32;
        let mut w = unit(splitmix(r)) * 2.5 + 0.01;
        if signed && splitmix(r ^ 0x5157).is_multiple_of(5) {
            w = -w;
        }
        pairs.insert(term, w);
    }
    SparseValue::from_pairs(pairs.into_iter().collect()).expect("valid")
}

const LANGS: [&str; 3] = ["en", "de", "fr"];

/// `n` documents under `:Doc`, each with `i`, `s`, and filter values `lang`
/// and `year`.
fn load(g: &Graph, n: u64, seed: u64, signed: bool) {
    for i in 0..n {
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert("s".to_string(), Value::Sparse(Arc::new(doc(seed + i, 5, 40, signed))));
        p.insert("lang".to_string(), Value::Str(LANGS[(i % 3) as usize].into()));
        p.insert("year".to_string(), Value::Int(2000 + (i % 25) as i64));
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
}

/// Which rows a filter case keeps, by hand.
type Keep = Box<dyn Fn(&Row) -> bool>;

/// A live document as the test reads it back.
struct Row {
    id: i64,
    i: i64,
    s: SparseValue,
    lang: Value,
    year: Value,
}

fn rows(g: &Graph) -> Vec<Row> {
    run(g, "MATCH (d:Doc) RETURN id(d), d.i, d.s, d.lang, d.year")
        .rows
        .iter()
        .filter_map(|r| match (&r[0], &r[1], &r[2]) {
            (Value::Int(id), Value::Int(i), Value::Sparse(s)) => Some(Row {
                id: *id,
                i: *i,
                s: (**s).clone(),
                lang: r[3].clone(),
                year: r[4].clone(),
            }),
            _ => None,
        })
        .collect()
}

/// The answer by hand over `docs`: every live document sharing a term (and
/// passing `keep`), scored in term order from 0.0, ranked by score then
/// node id. IDF is over all live documents, as the index computes it.
fn by_hand(docs: &[Row], q: &SparseValue, k: usize, idf: bool, keep: &dyn Fn(&Row) -> bool) -> Vec<(i64, u64)> {
    let n = docs.len() as f64;
    let weights: Vec<(u32, f64)> = q
        .terms
        .iter()
        .zip(&q.weights)
        .map(|(t, w)| {
            let w = f64::from(*w);
            if idf {
                let df = docs.iter().filter(|d| d.s.terms.binary_search(t).is_ok()).count() as f64;
                (*t, w * (1.0 + (n - df + 0.5) / (df + 0.5)).ln())
            } else {
                (*t, w)
            }
        })
        .collect();
    let mut scored: Vec<(i64, i64, f64)> = docs
        .iter()
        .filter(|d| keep(d))
        .filter_map(|d| {
            let mut s = 0.0;
            let mut hit = false;
            for (t, qw) in &weights {
                if let Ok(j) = d.s.terms.binary_search(t) {
                    s += qw * f64::from(d.s.weights[j]);
                    hit = true;
                }
            }
            hit.then_some((d.id, d.i, s))
        })
        .collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    scored.into_iter().take(k).map(|(_, i, s)| (i, s.to_bits())).collect()
}

/// Documents sharing a term with `q`: what an exhaustive pass scores.
fn sharing(docs: &[Row], q: &SparseValue) -> usize {
    docs.iter()
        .filter(|d| q.terms.iter().any(|t| d.s.terms.binary_search(t).is_ok()))
        .count()
}

fn search(
    g: &Graph,
    index: &str,
    q: &SparseValue,
    k: usize,
    idf: bool,
    filters: &[VectorFilter],
) -> (Vec<(i64, u64)>, SparsePlan) {
    let (hits, plan) = g.sparse_search_filtered(index, q, k, idf, filters).expect("search");
    let got = hits
        .into_iter()
        .map(|(n, s)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => (*i, s.to_bits()),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
        .collect();
    (got, plan)
}

#[test]
fn pruning_answers_exactly_what_scoring_every_document_answers() {
    for signed in [false, true] {
        let g = graph();
        run(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s)");
        load(&g, 3_000, 11, signed);
        let docs = rows(&g);
        let (mut scored, mut shared) = (0usize, 0usize);
        for s in 0..20u64 {
            let q = doc(900_000 + s, 8, 24, signed);
            for (k, idf) in [(10, false), (10, true), (1, false), (100, true)] {
                let (got, plan) = search(&g, "lex", &q, k, idf, &[]);
                let want = by_hand(&docs, &q, k, idf, &|_| true);
                assert_eq!(got, want, "signed {signed}, query {s}, k {k}, idf {idf}");
                assert!(plan.scored <= sharing(&docs, &q));
                if k == 10 && !idf {
                    scored += plan.scored;
                    shared += sharing(&docs, &q);
                }
            }
        }
        // The point of WAND: most documents sharing a term are never scored.
        assert!(
            scored * 2 < shared,
            "signed {signed}: scored {scored} of {shared} documents sharing a term"
        );
    }
}

#[test]
fn a_term_that_can_only_lower_a_score_cannot_hide_a_better_document() {
    // Documents 0-9 score 2.0 and fill the top 5. Documents 10-59 hold only
    // a term the query weighs negatively. Documents 60-69 score 2.5: the
    // answer. A bound that let the negative term SUBTRACT (rather than count
    // as at most nothing) would sum the two lists to 1.5, below the floor of
    // 2.0, and stop before reaching them.
    let g = graph();
    run(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s)");
    for i in 0..70u64 {
        let v = match i {
            0..=9 => vec![(7, 2.0)],
            10..=59 => vec![(500, 1.0)],
            _ => vec![(7, 2.5)],
        };
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert("s".to_string(), Value::Sparse(Arc::new(SparseValue::from_pairs(v).expect("valid"))));
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
    let q = SparseValue::from_pairs(vec![(7, 1.0), (500, -1.0)]).expect("q");
    let docs = rows(&g);
    let (got, _) = search(&g, "lex", &q, 5, false, &[]);
    assert_eq!(got, by_hand(&docs, &q, 5, false, &|_| true));
    assert_eq!(got.iter().map(|h| h.0).collect::<Vec<_>>(), [60, 61, 62, 63, 64]);
}

#[test]
fn a_tie_at_the_kth_place_is_broken_by_node_id_as_by_hand() {
    let g = graph();
    run(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s)");
    // 400 identical documents, then noise: the top 10 is a tie, won by the
    // ten smallest node ids, however the blocks fall.
    let same = SparseValue::from_pairs(vec![(3, 1.5), (7, 0.25)]).expect("valid");
    for i in 0..400u64 {
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        let v = if i % 2 == 0 { same.clone() } else { doc(i, 5, 30, false) };
        p.insert("s".to_string(), Value::Sparse(Arc::new(v)));
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
    let docs = rows(&g);
    for k in [1, 10, 150, 250] {
        let (got, _) = search(&g, "lex", &same, k, false, &[]);
        assert_eq!(got, by_hand(&docs, &same, k, false, &|_| true), "k {k}");
    }
}

#[test]
fn a_filtered_search_ranks_only_the_passing_documents_and_catches_up() {
    let g = graph();
    run(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s) WITH [d.lang, d.year]");
    load(&g, 1_500, 5, false);
    let f = |prop: &str, op: FilterOp, operand: Value| VectorFilter {
        prop: prop.into(),
        op,
        operand,
    };
    let cases: Vec<(Vec<VectorFilter>, Keep)> = vec![
        (
            vec![f("lang", FilterOp::Eq, Value::Str("de".into()))],
            Box::new(|r: &Row| r.lang == Value::Str("de".into())),
        ),
        (
            vec![
                f("lang", FilterOp::In, Value::List(vec![Value::Str("en".into()), Value::Str("fr".into())].into())),
                f("year", FilterOp::Ge, Value::Int(2020)),
            ],
            // A document whose `lang` was removed passes neither: null is in
            // no list.
            Box::new(|r: &Row| {
                matches!(&r.lang, Value::Str(l) if l == "en" || l == "fr")
                    && matches!(r.year, Value::Int(y) if y >= 2020)
            }),
        ),
        // Very selective: fewer passing documents than k.
        (
            vec![f("year", FilterOp::Eq, Value::Int(2003)), f("lang", FilterOp::Eq, Value::Str("fr".into()))],
            Box::new(|r: &Row| r.year == Value::Int(2003) && r.lang == Value::Str("fr".into())),
        ),
    ];
    let check = |g: &Graph, label: &str| {
        let docs = rows(g);
        for (ci, (filters, keep)) in cases.iter().enumerate() {
            let passing = docs.iter().filter(|r| keep(r)).count();
            for s in 0..6u64 {
                let q = doc(700_000 + s, 10, 20, false);
                for idf in [false, true] {
                    let (got, plan) = search(g, "lex", &q, 25, idf, filters);
                    assert_eq!(got, by_hand(&docs, &q, 25, idf, &|r| keep(r)), "{label}: case {ci}, query {s}");
                    assert_eq!(plan.passing, Some(passing), "{label}: case {ci}");
                }
            }
        }
    };
    check(&g, "fresh");
    let before = g.sparse_index_stats("lex").expect("built");
    // Writes to a filter property and to the sparse property: caught up.
    run(&g, "MATCH (d:Doc) WHERE d.i % 7 = 0 SET d.lang = 'de'");
    run(&g, "MATCH (d:Doc) WHERE d.i % 11 = 0 SET d.year = 2003");
    run(&g, "MATCH (d:Doc) WHERE d.i % 13 = 0 REMOVE d.lang");
    run(&g, "MATCH (d:Doc) WHERE d.i % 17 = 0 DETACH DELETE d");
    check(&g, "caught up");
    let (live, pending) = g.sparse_index_stats("lex").expect("stats");
    assert!(pending > before.1, "caught up over the base, not rebuilt");
    assert!(live < before.0);
    // Through Cypher, both filter spellings.
    let r = run(
        &g,
        "CALL engram.sparse.search('lex', {`1`: 1.0, `2`: 0.5}, 5, \
           {filter: [['year', '>=', 2020], ['lang', 'IN', ['en', 'fr']]]}) YIELD node \
         RETURN count(*) AS n, min(node.year) AS y",
    );
    assert!(matches!(r.rows[0][1], Value::Int(y) if y >= 2020) || r.rows[0][0] == Value::Int(0));
    run(&g, "CALL engram.sparse.search('lex', {`1`: 1.0}, 5, {filter: {lang: 'de'}}) YIELD node RETURN node");
    for (src, says) in [
        (
            "CALL engram.sparse.search('lex', {`1`: 1.0}, 5, {filter: {title: 'x'}}) YIELD node RETURN node",
            "not an additional property for sparse search",
        ),
        (
            "CALL engram.sparse.search('lex', {`1`: 1.0}, 5, {filter: [['year', '~', 1]]}) YIELD node RETURN node",
            "not a sparse search filter operator",
        ),
        (
            "CALL engram.sparse.search('lex', {`1`: 1.0}, 5, {filters: []}) YIELD node RETURN node",
            "not an option (idf, filter)",
        ),
    ] {
        let e = refused(&g, src);
        assert!(e.contains(says), "{src}: {e}");
    }
}

#[test]
fn a_filter_property_first_written_after_the_build_rebuilds_the_index() {
    let g = graph();
    run(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s) WITH [d.topic]");
    load(&g, 50, 9, false);
    let q = doc(1, 10, 20, false);
    let f = [VectorFilter {
        prop: "topic".into(),
        op: FilterOp::Eq,
        operand: Value::Str("x".into()),
    }];
    // No node has ever had `topic`: nothing passes.
    assert_eq!(search(&g, "lex", &q, 10, false, &f).1.passing, Some(0));
    run(&g, "MATCH (d:Doc) WHERE d.i < 20 SET d.topic = 'x'");
    let docs = rows(&g);
    let (got, plan) = search(&g, "lex", &q, 10, false, &f);
    assert_eq!(plan.passing, Some(20));
    let topic_x: Vec<i64> = (0..20).collect();
    assert_eq!(got, by_hand(&docs, &q, 10, false, &|r| topic_x.contains(&r.i)));
}

#[test]
fn over_codes_the_postings_shrink_and_every_score_stays_exact() {
    let g = graph();
    run(&g, "CREATE SPARSE INDEX f32 FOR (d:Doc) ON (d.s)");
    run(
        &g,
        "CREATE SPARSE INDEX u8 FOR (d:Doc) ON (d.s) \
         OPTIONS {indexConfig: {`sparse.quantization.enabled`: true}}",
    );
    run(
        &g,
        "CREATE SPARSE INDEX u8wide FOR (d:Doc) ON (d.s) \
         OPTIONS {indexConfig: {`sparse.quantization.enabled`: true, \
                                `sparse.default_search_expansion_factor`: 100}}",
    );
    load(&g, 2_000, 21, true);
    let docs = rows(&g);
    let exact_of = |q: &SparseValue, idf: bool| -> BTreeMap<i64, u64> {
        by_hand(&docs, q, docs.len(), idf, &|_| true).into_iter().collect()
    };
    let (mut found, mut asked) = (0usize, 0usize);
    for s in 0..25u64 {
        let q = doc(600_000 + s, 8, 20, true);
        for idf in [false, true] {
            let want = by_hand(&docs, &q, 10, idf, &|_| true);
            let (got, plan) = search(&g, "u8", &q, 10, idf, &[]);
            assert!(plan.quantized);
            let exact = exact_of(&q, idf);
            for (i, bits) in &got {
                assert_eq!(exact[i], *bits, "query {s}: {i}'s score is the exact one");
            }
            found += got.iter().filter(|h| want.contains(h)).count();
            asked += want.len();
            assert_eq!(search(&g, "u8wide", &q, 10, idf, &[]).0, want, "query {s}, idf {idf}");
        }
    }
    assert!(found * 100 >= asked * 97, "recall@10 over codes: {found}/{asked}");
    let _ = search(&g, "f32", &doc(1, 5, 9, false), 1, false, &[]);
    let (f32_bytes, u8_bytes) = (
        g.sparse_index_bytes("f32").expect("searched"),
        g.sparse_index_bytes("u8").expect("searched"),
    );
    assert!(u8_bytes * 10 < f32_bytes * 8, "codes: {u8_bytes} B against {f32_bytes} B");

    // Past the fold threshold (4,096 pending changes) a coded base is folded
    // from the store, and still answers with exact scores: every document
    // rewritten, and 200 more.
    run(&g, "MATCH (d:Doc) SET d.s = engram.sparse({`1`: 1.0, `2`: toFloat(d.i + 1) / 1000.0})");
    for i in 2_000..2_200u64 {
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert("s".to_string(), Value::Sparse(Arc::new(doc(i, 5, 40, true))));
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
    let docs = rows(&g);
    let q = SparseValue::from_pairs(vec![(1, 0.5), (2, 2.0)]).expect("q");
    let want = by_hand(&docs, &q, 10, false, &|_| true);
    assert_eq!(search(&g, "u8wide", &q, 10, false, &[]).0, want);
    assert_eq!(search(&g, "f32", &q, 10, false, &[]).0, want);
    assert_eq!(g.sparse_index_stats("u8wide").map(|s| s.1), Some(0), "folded");
}

#[test]
fn the_settings_are_validated_stored_listed_and_warmed() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s) WITH [d.lang, d.year] OPTIONS {\
           indexProvider: 'engram-sparse-1.0', \
           indexConfig: {`sparse.quantization.enabled`: true, `sparse.default_search_expansion_factor`: 3}}",
    );
    load(&g, 30, 2, false);
    let want = SparseConfig {
        quantized: true,
        expansion_pct: Some(300),
        filter_props: vec!["lang".into(), "year".into()],
    };
    let reopened = Graph::new(store, Realm(1), Namespace(1));
    for g in [&g, &reopened] {
        let Some(IndexDef::Sparse { config, .. }) = g.index_def("lex").expect("reads") else {
            panic!("a sparse index");
        };
        assert_eq!(config, want);
    }
    let r = run(
        &g,
        "SHOW INDEXES YIELD name, type, properties, options WHERE name = 'lex' RETURN properties, options",
    );
    assert_eq!(
        r.rows[0][0],
        Value::List(vec![Value::Str("s".into()), Value::Str("lang".into()), Value::Str("year".into())].into())
    );
    let Value::Map(options) = &r.rows[0][1] else { panic!("{:?}", r.rows[0][1]) };
    let Some(Value::Map(cfg)) = options.get("indexConfig") else { panic!("{options:?}") };
    assert_eq!(cfg.get("sparse.quantization.enabled"), Some(&Value::Bool(true)));
    assert_eq!(cfg.get("sparse.default_search_expansion_factor"), Some(&Value::Float(3.0)));

    // An index declared bare writes the row the first build wrote, and
    // reports what it applies.
    run(&g, "CREATE SPARSE INDEX bare FOR (d:Doc) ON (d.s)");
    let Some(IndexDef::Sparse { config, .. }) = g.index_def("bare").expect("reads") else {
        panic!("a sparse index");
    };
    assert_eq!(config, SparseConfig::default());

    for (src, says) in [
        (
            "CREATE SPARSE INDEX b FOR (d:Doc) ON (d.s) OPTIONS {indexConfig: {`sparse.bits`: 8}}",
            "`sparse.bits` is not a sparse index setting",
        ),
        (
            "CREATE SPARSE INDEX b FOR (d:Doc) ON (d.s) OPTIONS {indexConfig: {`sparse.default_search_expansion_factor`: 0}}",
            "from 1 to 100",
        ),
        (
            "CREATE SPARSE INDEX b FOR (d:Doc) ON (d.s) OPTIONS {indexProvider: 'vector-2.0'}",
            "engram-sparse-1.0",
        ),
        ("CREATE SPARSE INDEX b FOR (d:Doc) ON (d.s) WITH [d.s]", "the sparse property itself"),
        ("CREATE SPARSE INDEX b FOR (d:Doc) ON (d.s) WITH [d.a, d.a]", "listed twice"),
    ] {
        let e = refused(&g, src);
        assert!(e.contains(says), "{src}: {e}");
    }

    // The startup warm builds it: a fresh graph over the same store holds a
    // published snapshot before any search.
    assert_eq!(reopened.sparse_index_stats("lex"), None);
    let _ = reopened.warm();
    assert_eq!(reopened.sparse_index_stats("lex"), Some((30, 0)));
}
