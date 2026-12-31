//! The query language of full-text questions opens no road round what a session may see. Under one scope, two graphs that
//! differ only in what the scope hides answer every question alike, byte for byte: of a hidden label or type, of a
//! hidden end, of a denied property, by the hits, by their scores, by a refusal and by its place in the question. And an
//! index left over an encrypted property is asked nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, Visibility, run_stmt, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const REALM: Realm = Realm(7);

/// Signs of every kind, a field each index has, one it hasn't, one that is denied, and what is no question.
const QUESTIONS: [&str; 15] = [
    "late AND parcel",
    "+late -parcel",
    "NOT late",
    "*:* NOT late",
    "*:*",
    "lat*",
    "note:late",
    "note:*",
    "price:late",
    "price:* OR late^2",
    "nowhere:late",
    "\"late parcel\"",
    "late AND",
    "price:(late",
    "l?te",
];

const OPEN: &[&str] = &[
    "CREATE FULLTEXT INDEX pages FOR (p:Page) ON EACH [p.note]",
    "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT]-() ON EACH [r.note]",
    "CREATE (:Page {k: 1, note: 'late parcel'}), (:Page {k: 2, note: 'late late crate'}), (:Page {k: 3, note: 'salt'})",
    "CREATE (a:Depot {k: 1}), (b:Depot {k: 2}), (a)-[:SENT {k: 1, note: 'late parcel'}]->(b), \
     (b)-[:SENT {k: 2, note: 'late late crate'}]->(a), (a)-[:SENT {k: 3, note: 'salt'}]->(a)",
];

const HIDDEN_TYPE: &[&str] = &[
    "MATCH (a:Depot {k: 1}), (b:Depot {k: 2}) UNWIND range(10, 30) AS k CREATE (a)-[:COVERT {k: k, note: 'late'}]->(b)",
    "CREATE FULLTEXT INDEX covert FOR ()-[r:COVERT]-() ON EACH [r.note]",
    "CREATE FULLTEXT INDEX both FOR ()-[r:SENT|COVERT]-() ON EACH [r.note]",
];

const HIDDEN_END: &[&str] =
    &["MATCH (a:Depot {k: 1}) UNWIND range(50, 70) AS k CREATE (a)-[:SENT {k: k, note: 'late'}]->(:Vault {k: k})"];

const HIDDEN_LABEL: &[&str] = &[
    "UNWIND range(10, 30) AS k CREATE (:Vault:Page {k: k, note: 'late'})",
    "CREATE FULLTEXT INDEX vaults FOR (p:Vault) ON EACH [p.note]",
];

const HIDDEN_VALUES: &[&str] = &[
    "MATCH ()-[r:SENT]->() SET r.price = 'late dear dear'",
    "MATCH (p:Page) SET p.price = 'late dear dear'",
    "CREATE FULLTEXT INDEX prices FOR ()-[r:SENT]-() ON EACH [r.price]",
    "CREATE FULLTEXT INDEX page_prices FOR (p:Page) ON EACH [p.note, p.price]",
];

fn run(g: &Graph, src: &str, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::from([("q".to_string(), Value::Str(q.to_string()))])).map(|r| r.rows)
}

fn graph(hidden: &[&str]) -> Graph {
    let g = Graph::new(Store::new(), REALM, Namespace(1));
    for src in OPEN.iter().chain(hidden) {
        run(&g, src, "").unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
    g
}

/// Each index there is on one graph or the other, asked by each name it can be asked under.
fn statements() -> Vec<String> {
    let mut out = Vec::new();
    for index in ["pages", "vaults", "page_prices"] {
        out.push(format!("CALL db.index.fulltext.queryNodes('{index}', $q) YIELD node, score RETURN node.k AS k, score"));
        out.push(format!("MATCH (p) SEARCH p IN (FULLTEXT INDEX {index} FOR $q LIMIT 9) SCORE AS s RETURN p.k AS k, s"));
    }
    for index in ["notes", "covert", "both", "prices"] {
        out.push(format!(
            "CALL db.index.fulltext.queryRelationships('{index}', $q) YIELD relationship, score RETURN relationship.k AS k, score"
        ));
        out.push(format!("MATCH ()-[r]->() SEARCH r IN (FULLTEXT INDEX {index} FOR $q LIMIT 9) SCORE AS s RETURN r.k AS k, s"));
    }
    out
}

#[test]
fn a_scope_is_answered_alike_with_and_without_what_it_hides() {
    let set = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    let hide = |x: &str| Visibility { only: None, hidden: set(&[x]) };
    let labels = |v: Visibility| AccessScope { labels: v, ..AccessScope::default() };
    let types = |v: Visibility| AccessScope { types: v, ..AccessScope::default() };
    let denied = AccessScope { denied_props: set(&["price"]), ..AccessScope::default() };
    let never = graph(&[]);
    for (which, scope, hides, answered) in [
        ("a hidden type", types(hide("COVERT")), HIDDEN_TYPE, false),
        ("a hidden end", labels(hide("Vault")), HIDDEN_END, false),
        ("a hidden label", labels(hide("Vault")), HIDDEN_LABEL, false),
        ("a denied property", denied, HIDDEN_VALUES, true),
    ] {
        let scope = Arc::new(scope);
        let holds = graph(hides);
        let (mut rows, mut apart) = (0, false);
        for src in statements() {
            for q in QUESTIONS {
                let told = |g: &Graph| with_access(Some(Arc::clone(&scope)), || run(g, &src, q));
                let (with, without) = (told(&holds), told(&never));
                rows += with.as_ref().map_or(0, Vec::len);
                assert_eq!(
                    format!("{with:?}"),
                    format!("{without:?}"),
                    "under {which}, `{q}` by `{src}` tells a graph that holds it from one that doesn't"
                );
                apart |= format!("{:?}", run(&holds, &src, q)) != format!("{:?}", run(&never, &src, q));
            }
        }
        assert!(apart, "{which}: who sees everything is answered alike too, so the fixture hides nothing");
        // A session that sees only some rows is refused all of it; one denied a property is answered by the others.
        assert_eq!(rows > 0, answered, "{which}: {rows} rows");
    }
}

/// An index that is left over a property when it is encrypted is not asked, by either road, by whoever may decrypt it.
#[test]
fn an_index_over_an_encrypted_property_is_asked_nothing() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), REALM, Namespace(1));
    ring.provision(REALM, 1).expect("tenant key");
    g.set_columns(ColumnCatalog::default()).expect("no columns yet");
    for src in OPEN {
        run(&g, src, "").unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
    let asked = [
        "CALL db.index.fulltext.queryNodes('pages', $q) YIELD node RETURN node.k AS k",
        "CALL db.index.fulltext.queryRelationships('notes', $q) YIELD relationship RETURN relationship.k AS k",
    ];
    for src in asked {
        assert_eq!(run(&g, src, "late AND parcel").expect("answered"), [[Value::Int(1)]], "the fixture: `{src}`");
    }
    let mut catalogue = g.column_catalog();
    let key = ring.create_column_key(REALM, 1).expect("column key");
    catalogue.columns.insert(
        "note".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(catalogue).expect("encrypt");
    let may = ColumnGrants { decrypt: BTreeSet::from(["note".to_string()]), search: Default::default() };
    for src in asked {
        for q in ["late", "late AND parcel", "*:*", "lat*"] {
            let said = g.with_columns(&may, || run(&g, src, q)).expect("keys").0;
            match said {
                Err(e) => assert!(e.to_string().contains("neither built nor served"), "`{q}` by `{src}`: {e}"),
                Ok(rows) => panic!("`{q}` by `{src}` was answered over an encrypted property: {rows:?}"),
            }
        }
    }
}
