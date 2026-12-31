#![allow(clippy::disallowed_methods)]
//! `-[r:R WHERE …]->{1,3}` is read as `all(r IN r WHERE …)`: one name for the
//! list and for each of it. Over an encrypted property it is answered, or
//! refused, as the condition written out under another name is, and so is
//! whatever the statement does with `r` after it.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// Three stops in a row, `code` encrypted in the mode that answers equality and
/// `toll` in the one that answers no comparison.
fn line() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut catalogue = ColumnCatalog::default();
    for (name, mode) in [("toll", Mode::Randomized), ("code", Mode::Searchable)] {
        let key = ring.create_column_key(Realm(7), 1).expect("column key");
        catalogue.columns.insert(
            name.to_string(),
            ColumnDef {
                mode,
                keys: vec![key],
                audit_reads: false,
                state: ColumnPhase::Active,
            },
        );
    }
    g.set_columns(catalogue).expect("columns");
    outcome(
        &g,
        &grants(&[], &[]),
        "CREATE (:Stop {name: 'a'})-[:RAIL {code: 'x', toll: '1', w: 1}]->(:Stop {name: 'b'})\
         -[:RAIL {code: 'x', toll: '2', w: 2}]->(:Stop {name: 'c'})-[:RAIL {code: 'y', toll: '3', w: 3}]->(:Stop {name: 'd'})",
    )
    .expect("the line");
    g
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

/// The rows, or the refusal in full.
fn outcome(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new()))
        .expect("keys")
        .0
        .map(|r| r.rows)
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn one_name_for_both_is_judged_as_two_names_are() {
    let g = line();
    let (mut answered, mut refused) = (0, 0);
    for (session, gr) in [
        ("no right", grants(&[], &[])),
        ("the right to search", grants(&[], &["code"])),
        ("the right to decrypt", grants(&["code", "toll"], &["code"])),
    ] {
        for condition in [
            "X.code = 'x'",
            "'x' = X.code",
            "X.code <> 'x'",
            "X.code IN ['x', 'z']",
            "X.code > 'a'",
            "X.code IS NOT NULL",
            "X.toll = '1'",
            "X.toll IS NOT NULL",
            "X.w = 1 OR X.code = 'x'",
            "X.w < 3",
            "(X.code = 'x') = true",
        ] {
            for after in [
                "RETURN count(*) AS n",
                "RETURN size(r) AS n ORDER BY n",
                "RETURN [e IN r | e.w] AS ws ORDER BY size(ws)",
                "RETURN [e IN r | e.code] AS codes ORDER BY size(codes)",
                "RETURN r",
                "WITH r, size(r) AS n WHERE n = 2 RETURN [e IN r | e.w] AS ws",
                "WITH r, a UNWIND r AS e WITH a, e WHERE e.w > 1 RETURN e.w AS w ORDER BY w",
                "WITH r MATCH (c:Stop) WHERE all(e IN r WHERE e.code = c.name) RETURN count(*) AS n",
                "WITH r ORDER BY size(r) LIMIT 1 RETURN r[0].code AS code",
            ] {
                let inside = condition.replace('X', "r");
                let one = format!("MATCH (a:Stop {{name: 'a'}})-[r:RAIL WHERE {inside}]->{{1,3}}(b) {after}");
                let two = format!(
                    "MATCH (a:Stop {{name: 'a'}})-[r:RAIL*1..3]->(b) WHERE all(x IN r WHERE {}) {after}",
                    condition.replace('X', "x")
                );
                let (one_says, two_says) = (outcome(&g, &gr, &one), outcome(&g, &gr, &two));
                match &two_says {
                    Ok(_) => answered += 1,
                    Err(_) => refused += 1,
                }
                assert_eq!(one_says, two_says, "{session}: {one}\nagainst: {two}");
            }
        }
    }
    assert!(answered > 20 && refused > 20, "both must be met: {answered} answered, {refused} refused");
}

/// And what the two agree on is this. The right to search answers an equality on
/// ONE named relationship. Within a quantified one the name is of each of a
/// list, which only the right to decrypt answers, as of an `all(…)` written out.
#[test]
fn a_property_is_searched_by_its_right_and_told_to_nobody_else() {
    let g = line();
    let q = "MATCH (:Stop {name: 'a'})-[r:RAIL WHERE r.code = 'x']->{1,3}(b) RETURN b.name AS n ORDER BY n";
    let names = |xs: &[&str]| -> Vec<Vec<Value>> { xs.iter().map(|x| vec![Value::Str((*x).into())]).collect() };
    let all = grants(&["code", "toll"], &["code"]);
    assert_eq!(outcome(&g, &all, q), Ok(names(&["b", "c"])));
    let search = grants(&[], &["code"]);
    let refusal = outcome(&g, &search, q).expect_err("a search answers of one relationship, not of each of a list");
    assert!(refusal.contains("`code`") && refusal.contains("SEARCH answers only"), "{refusal}");
    let refusal = outcome(&g, &grants(&[], &[]), q).expect_err("no right to it at all");
    assert!(refusal.contains("`code`"), "{refusal}");
    let one = "MATCH (:Stop {name: 'a'})-[r:RAIL WHERE r.code = 'x']->(b) RETURN b.name AS n";
    assert_eq!(outcome(&g, &search, one), Ok(names(&["b"])));
    outcome(&g, &grants(&[], &[]), one).expect_err("no right to search");
    let q = "MATCH (:Stop {name: 'a'})-[WHERE false OR true]->{1,3}(b) RETURN b.name AS n ORDER BY n";
    assert_eq!(outcome(&g, &all, q), Ok(names(&["b", "c", "d"])));
    let q = "MATCH ()-[r:RAIL WHERE r.toll = '1']->+(b) RETURN b.name AS n";
    let refusal = outcome(&g, &all, q).expect_err("a RANDOMIZED property answers no comparison");
    assert!(refusal.contains("`toll`") && refusal.contains("RANDOMIZED"), "{refusal}");
}
