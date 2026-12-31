#![allow(clippy::disallowed_methods)]
//! `sum()` and `avg()` take durations and numbers, and refuse a mixture by the
//! names of the types met. Over an encrypted property a session without the
//! right to decrypt is told what it is told of any other, in the same words
//! whatever the property holds; with it, the answer is the plain property's.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// The encrypted properties, in both modes: durations, numbers, texts, and a
/// mixture of the three.
const HELD: [&str; 4] = ["span", "pay", "word", "mixed"];

/// Six nodes that hold each of [`HELD`] in both modes, and in the clear.
fn shifts() -> Graph {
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
    for name in HELD {
        for (prefix, mode) in [("r_", Mode::Randomized), ("s_", Mode::Searchable)] {
            let key = ring.create_column_key(Realm(7), 1).expect("column key");
            catalogue.columns.insert(
                format!("{prefix}{name}"),
                ColumnDef {
                    mode,
                    keys: vec![key],
                    audit_reads: false,
                    state: ColumnPhase::Active,
                },
            );
        }
    }
    g.set_columns(catalogue).expect("columns");
    for i in 1..=6 {
        let mixed = match i % 3 {
            0 => format!("duration({{hours: {i}}})"),
            1 => i.to_string(),
            _ => format!("'{i}'"),
        };
        let values = [
            format!("duration({{hours: {i}}})"),
            i.to_string(),
            format!("'{i}'"),
            mixed,
        ];
        let mut props = vec![format!("k: {}", i % 2)];
        for (name, value) in HELD.iter().zip(values) {
            for prefix in ["", "r_", "s_"] {
                props.push(format!("{prefix}{name}: {value}"));
            }
        }
        let create = format!("CREATE (:Shift {{{}}})", props.join(", "));
        outcome(&g, &grants(&[], &[]), &create).unwrap_or_else(|e| panic!("{create}: {e}"));
    }
    g
}

fn grants(decrypt: &[String], search: &[String]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().cloned().collect(),
        search: search.iter().cloned().collect(),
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

/// Ways a statement may fold the property `X`.
const FOLDS: [&str; 9] = [
    "MATCH (n:Shift) RETURN F(n.X) AS v",
    "MATCH (n:Shift) RETURN F(DISTINCT n.X) AS v",
    "MATCH (n:Shift) RETURN n.k AS k, F(n.X) AS v ORDER BY k",
    "MATCH (n:Shift) WITH n.X AS x RETURN F(x) AS v",
    "MATCH (n:Shift) WITH collect(n) AS ns UNWIND ns AS m RETURN F(m.X) AS v",
    "MATCH (n:Shift) RETURN F(properties(n).X) AS v",
    "MATCH (n:Shift) RETURN F(n['X']) AS v",
    "MATCH (n:Shift) WITH n {.X} AS m RETURN F(m.X) AS v",
    "WITH 1 AS one MATCH (n:Shift) WITH F(n.X) AS v RETURN v",
];

#[test]
fn without_the_right_every_type_is_answered_alike() {
    let g = shifts();
    let searched: Vec<String> = HELD.iter().map(|n| format!("s_{n}")).collect();
    for (session, gr) in [
        ("no right", grants(&[], &[])),
        ("the right to search", grants(&[], &searched)),
    ] {
        for prefix in ["r_", "s_"] {
            for name in ["sum", "avg"] {
                for fold in FOLDS {
                    let told = |held: &str| {
                        let property = format!("{prefix}{held}");
                        let q = fold.replace('F', name).replace('X', &property);
                        outcome(&g, &gr, &q)
                            .map(|rows| format!("{rows:?}"))
                            .unwrap_or_else(|e| e)
                            .replace(&property, "X")
                    };
                    let of_numbers = told("pay");
                    for held in ["span", "word", "mixed"] {
                        assert_eq!(
                            told(held),
                            of_numbers,
                            "{session}: {name}() of {prefix}{held} by `{fold}`"
                        );
                    }
                    let words = of_numbers.to_lowercase();
                    for kind in ["duration", "integer", "string"] {
                        assert!(
                            !words.contains(kind),
                            "{session}: `{fold}` names a type: {of_numbers}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn with_it_the_answer_is_the_plain_propertys() {
    let g = shifts();
    let all: Vec<String> = HELD
        .iter()
        .flat_map(|n| [format!("r_{n}"), format!("s_{n}")])
        .collect();
    let gr = grants(&all, &all);
    let mut answered = 0;
    for prefix in ["r_", "s_"] {
        for name in ["sum", "avg"] {
            // The plain fold and the ones by a name carried on: no DISTINCT or
            // dynamic key, which an encrypted property has rules of its own for.
            for fold in [FOLDS[0], FOLDS[2], FOLDS[3], FOLDS[8]] {
                for held in ["span", "pay"] {
                    let of = |property: &str| {
                        outcome(&g, &gr, &fold.replace('F', name).replace('X', property))
                    };
                    let plain = of(held);
                    assert!(plain.is_ok(), "{plain:?}");
                    assert_eq!(
                        of(&format!("{prefix}{held}")),
                        plain,
                        "{name}() of {prefix}{held} by `{fold}`"
                    );
                    answered += 1;
                }
            }
        }
    }
    assert_eq!(answered, 32);
}
