//! A stage after a WITH that produced nothing refuses no name that WITH bound (ledger L-2360).
//!
//! A WITH with ORDER BY or LIMIT ends a stage, and the next stage checks its MATCH's WHERE for unbound names before it
//! scans. It read the names in scope from its first input row, so a stage with no input row had none in scope, and
//! every name its WHERE read from the WITH looked undefined: a statement that should answer no rows was refused
//! `Variable `m` not defined`. On a loaded server that was the platform's day listing for a account with no memory in the
//! window (the replay's errors, 2026-11-17), which Neo4j answers with no rows.
//!
//! A name no clause binds is still refused, with input rows and without.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// An application's day listing, as it is sent.
const DAY_MEMORIES: &str = "MATCH (m:Oriole {chestnutMist: $chestnutMist})
       WHERE m.acornSpread >= $from AND m.acornSpread < $to AND m.id IS NOT NULL
       WITH m ORDER BY m.acornSpread ASC LIMIT toInteger($limit)
       OPTIONAL MATCH (e:Bracken {id: m.episodeId})-[:RECALLED]->(old:Oriole)
       WHERE e.chestnutMist = $chestnutMist AND old.id IS NOT NULL AND old.id <> m.id
       WITH m, collect(DISTINCT old.id)[..4] AS recalled
       RETURN m.id AS id, m.valence AS valence, m.accessCount AS accessCount, m.consolidation AS consolidation,
              m.charge AS charge, m.chestnutBloom AS chestnutBloom, recalled,
              EXISTS { MATCH (t:Dunlin {chestnutMist: $chestnutMist})-[:ABOUT]->(m) WHERE EXISTS { MATCH (t)-[:ANCHORS_RIPPLES_TO]->(:AcornCaraway) } } AS concernLinked";

fn graph(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ddl = |s: &str| {
        run_stmt(&g, &parse_any(s).expect("parse"), BTreeMap::new()).expect("ddl");
    };
    if indexed {
        // A loaded server's indexes on these labels.
        ddl("CREATE INDEX oriole_persona_at FOR (n:Oriole) ON (n.chestnutMist, n.acornSpread)");
        ddl("CREATE INDEX oriole_app_id FOR (n:Oriole) ON (n.id)");
        ddl("CREATE CONSTRAINT bracken_id FOR (n:Bracken) REQUIRE n.id IS UNIQUE");
        ddl("CREATE INDEX narrative_persona FOR (n:Dunlin) ON (n.chestnutMist)");
        ddl("CREATE CONSTRAINT persona_concern_id FOR (n:AcornCaraway) REQUIRE n.id IS UNIQUE");
    }
    ddl("CREATE (m1:Oriole {chestnutMist: 'p', id: 'm1', acornSpread: 10, episodeId: 'e1', valence: 0.5}),
                (m2:Oriole {chestnutMist: 'p', id: 'm2', acornSpread: 20}),
                (old:Oriole {chestnutMist: 'p', id: 'old', acornSpread: 1}),
                (e:Bracken {id: 'e1', chestnutMist: 'p'}),
                (t:Dunlin {chestnutMist: 'p', id: 't1'}),
                (c:AcornCaraway {id: 'c'}),
                (e)-[:RECALLED]->(old), (t)-[:ABOUT]->(m1), (t)-[:ANCHORS_RIPPLES_TO]->(c)");
    g
}

fn params(persona: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("chestnutMist".to_string(), Value::Str(persona.into())),
        ("from".to_string(), Value::Int(0)),
        ("to".to_string(), Value::Int(100)),
        ("limit".to_string(), Value::Int(120)),
    ])
}

fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, RunError> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).map(|r| r.rows)
}

#[test]
fn a_day_listing_answers_no_rows_for_an_owner_with_none() {
    for indexed in [false, true] {
        let g = graph(indexed);
        let rows = run(&g, DAY_MEMORIES, &params("nobody"))
            .unwrap_or_else(|e| panic!("indexed {indexed}: a persona with no memory was refused: {e}"));
        assert!(rows.is_empty(), "indexed {indexed}: {rows:?}");
        // And the account with memories is answered as before: its three, m1 recalling `old` and concern-linked.
        let rows = run(&g, DAY_MEMORIES, &params("p")).expect("the persona with memories");
        assert_eq!(rows.len(), 3, "indexed {indexed}: {rows:?}");
        let m1 = rows.iter().find(|r| r[0] == Value::Str("m1".into())).expect("m1");
        assert_eq!((&m1[6], &m1[7]), (&Value::List(vec![Value::Str("old".into())].into()), &Value::Bool(true)), "{m1:?}");
    }
}

#[test]
fn a_match_after_an_ordered_or_limited_with_that_produced_nothing_answers_no_rows() {
    let g = graph(false);
    let p = params("nobody");
    for src in [
        "MATCH (m:Oriole {chestnutMist: $chestnutMist}) WITH m LIMIT 10 \
         OPTIONAL MATCH (e:Bracken {id: m.episodeId}) WHERE e.chestnutMist = m.chestnutMist RETURN m.id AS id",
        "MATCH (m:Oriole {chestnutMist: $chestnutMist}) WITH m ORDER BY m.acornSpread DESC \
         MATCH (e:Bracken) WHERE e.id = m.episodeId RETURN m.id AS id",
        "MATCH (m:Oriole {chestnutMist: $chestnutMist}) WITH m ORDER BY m.acornSpread LIMIT 5 \
         MATCH (e:Bracken) WHERE e.chestnutMist = m.chestnutMist WITH e LIMIT 3 \
         MATCH (x:Oriole) WHERE x.episodeId = e.id RETURN x.id AS id",
    ] {
        let rows = run(&g, src, &p).unwrap_or_else(|e| panic!("refused `{src}`: {e}"));
        assert!(rows.is_empty(), "`{src}`: {rows:?}");
    }
}

#[test]
fn a_name_no_clause_binds_is_still_refused_with_input_rows_and_without() {
    let g = graph(false);
    let src = "MATCH (m:Oriole {chestnutMist: $chestnutMist}) WITH m LIMIT 10 \
               MATCH (e:Bracken) WHERE e.id = zz.episodeId RETURN e.id AS id";
    for persona in ["p", "nobody"] {
        match run(&g, src, &params(persona)) {
            Err(e) => assert!(e.to_string().contains("Variable `zz` not defined"), "persona {persona}: {e}"),
            Ok(rows) => panic!("persona {persona}: an undefined name was answered: {rows:?}"),
        }
    }
}
