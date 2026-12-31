//! Statements Neo4j answers that engram read otherwise, read as Neo4j reads
//! them (batch 3p, from a loaded server of 2026-11-04).
//!
//! - A comment after a projection item is not part of the column's name. The
//!   item's text was cut at the NEXT token's start, so `WITH p // why` named
//!   its column `p // why`, and every later reference to `p` was out of
//!   scope: every create of that shape failed so.
//! - Neo4j 5's `CREATE RANGE INDEX`, and its TEXT, POINT and LOOKUP index
//!   types, are schema statements: a range index, a text index declared as
//!   the trigram index it is, and the two Engram has nothing to build for
//!   read whole, to be refused by name when they run — never a syntax error.
//! - Planner hints after a MATCH's pattern (`USING INDEX`, `USING INDEX
//!   SEEK`, `USING SCAN`, `USING JOIN ON`) are read and set aside.

use engram_cypher::{Clause, Query, SchemaCmd, Stmt, parse_any, parse_statement};

fn single(src: &str) -> Vec<Clause> {
    match parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")) {
        Query::Single(q) => q.clauses,
        other => panic!("expected a single query, got {other:?}"),
    }
}

/// The text each unaliased item of the projection at `clause` keeps, and
/// each item's alias.
fn items(src: &str, clause: usize) -> Vec<(Option<String>, Option<String>)> {
    let clauses = single(src);
    let proj = match &clauses[clause] {
        Clause::With { proj, .. } | Clause::Return { proj } => proj,
        other => panic!("`{src}`: clause {clause} is {other:?}"),
    };
    proj.items.iter().map(|i| (i.text.clone(), i.alias.clone())).collect()
}

fn text(t: &str) -> (Option<String>, Option<String>) {
    (Some(t.to_string()), None)
}

#[test]
fn a_comment_after_a_projection_item_is_not_part_of_its_name() {
    assert_eq!(items("WITH 1 AS p RETURN p // c", 1), vec![text("p")]);
    assert_eq!(items("WITH 1 AS p RETURN p /* c */", 1), vec![text("p")]);
    assert_eq!(items("WITH 1 AS p WITH p // c\nRETURN p", 1), vec![text("p")]);
    assert_eq!(items("WITH 1 AS p WITH p /* c */ RETURN p", 1), vec![text("p")]);
    assert_eq!(items("WITH 1 AS p WITH p\n  // c\n  RETURN p", 1), vec![text("p")]);
    // Every item of a list keeps its own text; the comment took the second.
    assert_eq!(items("WITH 1 AS p, 2 AS q WITH p, q // c\nRETURN p, q", 1), vec![text("p"), text("q")]);
    assert_eq!(items("WITH 1 AS p, 2 AS q WITH p /* c */, q RETURN p", 1), vec![text("p"), text("q")]);
    // The expression's own text is kept as written, spaces inside it too.
    assert_eq!(items("RETURN 1 +  2 // sum", 0), vec![text("1 +  2")]);
    assert_eq!(items("WITH 1 AS p RETURN p AS p // c", 1), vec![(Some("p".into()), Some("p".into()))]);
}

/// A create that carries its variable through `WITH p` clauses with
/// comments between them, the shape the replay's failing creates had.
const CREATE_WITH_COMMENTS: &str = "CREATE (p:Crocus {id: $id, status: 'pending'})
      WITH p
      MERGE (u:User {userId: $userId})
      CREATE (p)-[:ANCHORS_BASKS_IN]->(u)
      WITH p
      // Merged only where the key is given: a null key would merge one
      // shared node, as `{chestnutBloom: null}` names it — one
      FOREACH (_ IN CASE WHEN $chestnutBloom IS NULL THEN [] ELSE [1] END |
        MERGE (c:Kingfisher {chestnutBloom: $chestnutBloom})
        CREATE (p)-[:ANCHORS_BLANKETS]->(c)
      )
      // An optional parent: a null id matches nothing.
      WITH p
      OPTIONAL MATCH (parent:Crocus {id: $acornGrain})
      RETURN p.id AS id";

#[test]
fn a_long_create_carries_its_variable_past_its_comments() {
    let clauses = single(CREATE_WITH_COMMENTS);
    let names: Vec<Vec<Option<String>>> = clauses
        .iter()
        .filter_map(|c| match c {
            Clause::With { proj, .. } => Some(proj.items.iter().map(|i| i.text.clone()).collect()),
            _ => None,
        })
        .collect();
    assert_eq!(names, vec![vec![Some("p".to_string())]; 3], "each `WITH p` projects `p`, not `p // …`");
}

fn schema(src: &str) -> SchemaCmd {
    match parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")) {
        Stmt::Schema(cmd) => cmd,
        other => panic!("`{src}` is not a schema statement: {other:?}"),
    }
}

#[test]
fn a_range_index_in_neo4j_5s_form_is_the_range_index_create_index_declares() {
    for (src, want_name, want_label, want_props) in [
        (
            "CREATE RANGE INDEX basin_first_idx IF NOT EXISTS FOR (a:Basin) ON (a.sownOn)",
            "basin_first_idx",
            "Basin",
            vec!["sownOn"],
        ),
        (
            "CREATE RANGE INDEX thyme_rank_idx IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.nodeType, n.chestnutKnot)",
            "thyme_rank_idx",
            "Alder",
            vec!["userId", "nodeType", "chestnutKnot"],
        ),
        (
            "create range index brook_state_idx if not exists for (s:Brook) on (s.status, s.acornHue)",
            "brook_state_idx",
            "Brook",
            vec!["status", "acornHue"],
        ),
    ] {
        match schema(src) {
            SchemaCmd::CreateRangeIndex {
                name,
                if_not_exists,
                label,
                props,
                on_relationships,
            } => {
                assert_eq!(name.as_deref(), Some(want_name), "{src}");
                assert!(if_not_exists, "{src}");
                assert_eq!(label, want_label, "{src}");
                assert_eq!(props, want_props, "{src}");
                assert!(!on_relationships, "{src}");
            }
            other => panic!("`{src}`: {other:?}"),
        }
    }
    match schema("CREATE RANGE INDEX rel_at FOR ()-[r:SENT]-() ON (r.at)") {
        SchemaCmd::CreateRangeIndex {
            label,
            on_relationships,
            ..
        } => {
            assert_eq!(label, "SENT");
            assert!(on_relationships);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_text_index_is_declared_as_the_trigram_index_it_is() {
    match schema("CREATE TEXT INDEX leaf_text IF NOT EXISTS FOR (t:Leaf) ON (t.text) OPTIONS {indexProvider: 'text-2.0'}") {
        SchemaCmd::CreateTrigramIndex {
            name,
            if_not_exists,
            label,
            prop,
        } => {
            assert_eq!((name.as_str(), label.as_str(), prop.as_str()), ("leaf_text", "Leaf", "text"));
            assert!(if_not_exists);
        }
        other => panic!("{other:?}"),
    }
    match schema("CREATE TEXT INDEX FOR (t:Leaf) ON (t.text)") {
        SchemaCmd::CreateTrigramIndex { name, .. } => assert_eq!(name, "text_Leaf_text"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_point_index_over_nodes_is_declared_with_a_name_or_without_and_its_options() {
    for (src, want_name, once, options) in [
        ("CREATE POINT INDEX place_at IF NOT EXISTS FOR (p:Place) ON (p.location)", Some("place_at"), true, false),
        ("CREATE POINT INDEX FOR (p:Place) ON (p.location) OPTIONS {indexConfig: {`spatial.wgs-84.min`: [-180, -90]}}", None, false, true),
    ] {
        match schema(src) {
            SchemaCmd::CreatePointIndex { name, if_not_exists, label, prop, options: given } => {
                assert_eq!((name.as_deref(), if_not_exists, given.is_some()), (want_name, once, options), "{src}");
                assert_eq!((label.as_str(), prop.as_str()), ("Place", "location"), "{src}");
            }
            other => panic!("`{src}`: {other:?}"),
        }
    }
    for src in ["CREATE POINT INDEX FOR (p:Place) ON (p.x, p.y)", "CREATE POINT INDEX FOR (p:Place:Town) ON (p.at)", "CREATE POINT INDEX FOR (p:Place)"] {
        assert!(parse_any(src).is_err(), "`{src}`");
    }
}

#[test]
fn a_relationship_point_index_a_lookup_or_a_relationship_text_index_is_read_whole_to_be_refused_by_name() {
    for (src, want_kind, want_rels) in [
        ("CREATE POINT INDEX lies_at IF NOT EXISTS FOR ()-[r:LIES]-() ON (r.at)", "POINT", true),
        ("CREATE LOOKUP INDEX node_label_lookup IF NOT EXISTS FOR (n) ON EACH labels(n)", "LOOKUP", false),
        ("CREATE LOOKUP INDEX rel_type_lookup FOR ()-[r]-() ON EACH type(r)", "LOOKUP", true),
        ("CREATE TEXT INDEX said FOR ()-[r:SAID]-() ON (r.text)", "TEXT", true),
    ] {
        match schema(src) {
            SchemaCmd::CreateUnsupportedIndex {
                kind,
                on_relationships,
                ..
            } => {
                assert_eq!(kind, want_kind, "{src}");
                assert_eq!(on_relationships, want_rels, "{src}");
            }
            other => panic!("`{src}`: {other:?}"),
        }
    }
    // The words stay usable as names everywhere else.
    assert!(parse_any("CREATE (n:Range {text: 1, point: 2, lookup: 3}) RETURN n.text AS text").is_ok());
}

#[test]
fn a_planner_hint_after_a_match_is_read_and_set_aside() {
    for src in [
        "MATCH (t:Heather) USING INDEX t:Heather(cinderFrost) \
         WHERE t.cinderFrost = 'pending' RETURN t.id AS id",
        "MATCH (c:Opal) USING INDEX c:Opal(cinderTide, lastAt) \
         WHERE c.cinderTide = $cinderRind AND c.lastAt >= toInteger($since) RETURN c",
        "MATCH (n:AcornAlder)\n       USING INDEX SEEK n:AcornAlder(cinderLoam, cinderSilt)\n       \
         WHERE n.cinderLoam = toString($cinderLoam) RETURN count(n) AS n",
        "MATCH (n:Doc) USING SCAN n:Doc WHERE n.x = 1 RETURN n",
        "MATCH (a:A)-[r:R]->(b:B) USING JOIN ON b USING INDEX a:A(id) WHERE a.id = 1 RETURN b",
        "MATCH ()-[r:R]->() USING RANGE INDEX r:R(at) WHERE r.at > 1 RETURN r",
        "OPTIONAL MATCH (n:Doc) USING TEXT INDEX n:Doc(body) WHERE n.body CONTAINS 'x' RETURN n",
    ] {
        let clauses = single(src);
        let Clause::Match { where_, .. } = &clauses[0] else {
            panic!("`{src}`: {:?}", clauses[0]);
        };
        assert!(where_.is_some(), "`{src}`: the WHERE after the hint is the MATCH's");
        // The hint changes nothing the statement means: it parses to what the
        // same statement without it does.
        let unhinted = src
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .split(" USING ")
            .enumerate()
            .map(|(i, part)| {
                if i == 0 {
                    part.to_string()
                } else {
                    part.split_once(" WHERE ").map(|(_, rest)| format!("WHERE {rest}")).unwrap_or_default()
                }
            })
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(clauses, single(&unhinted), "`{src}` against `{unhinted}`");
    }
    let refused = parse_statement("MATCH (n:Doc) USING n:Doc(x) RETURN n").expect_err("a hint with no kind");
    assert!(refused.to_string().contains("INDEX, SCAN or JOIN ON after USING"), "{refused}");
}

/// A HINT'S LABEL IS TAKEN FROM ITS MATCH'S WHERE when its pattern does not
/// give it (ledger L-2144), as Neo4j reads it: a label predicate on the
/// hinted variable joined by `AND` at the WHERE's top, a node's or a
/// relationship's, and never one under `OR` or `NOT`, one on another
/// variable, one a subquery's WHERE holds, or one on a variable the pattern
/// does not bind.
#[test]
fn a_hints_label_is_taken_from_its_matchs_where_when_its_pattern_gives_none() {
    let hinted = |src: &str| -> Vec<(bool, bool)> {
        engram_cypher::index_hints(src).into_iter().map(|h| (h.on_pattern, h.on_relationships)).collect()
    };
    for (src, want) in [
        ("MATCH (n) USING INDEX n:L(p) WHERE n:L AND n.p = 1 RETURN n", (true, false)),
        ("MATCH (n) USING INDEX n:L(p) WHERE n.p = 1 AND (n:K:L AND n.q = 2) RETURN n", (true, false)),
        ("MATCH (a)-[r]->(b) USING INDEX r:T(p) WHERE r:T AND r.p = 1 RETURN r", (true, true)),
        ("MATCH (n:L) USING INDEX n:L(p) WHERE n.p = 1 RETURN n", (true, false)),
        ("MATCH (n) USING INDEX n:L(p) WHERE n.p = 1 RETURN n", (false, false)),
        ("MATCH (n) USING INDEX n:L(p) WHERE n:L OR n.p = 1 RETURN n", (false, false)),
        ("MATCH (n) USING INDEX n:L(p) WHERE NOT n:L AND n.p = 1 RETURN n", (false, false)),
        ("MATCH (n), (m) USING INDEX n:L(p) WHERE m:L AND n.p = 1 RETURN n", (false, false)),
        ("MATCH (n) USING INDEX x:L(p) WHERE x:L RETURN n", (false, false)),
        ("MATCH (n) USING INDEX n:L(p) WHERE n:K AND n.p = 1 RETURN n", (false, false)),
    ] {
        assert_eq!(hinted(src), vec![want], "`{src}`");
    }
    // A subquery's hint is its own MATCH's: the outer WHERE gives it nothing,
    // and its own WHERE gives the outer hint nothing.
    assert_eq!(
        hinted(
            "MATCH (n) USING INDEX n:L(p) WHERE n:L AND EXISTS { MATCH (m) USING INDEX m:L(p) WHERE m.p = 1 } RETURN n"
        ),
        vec![(true, false), (false, false)]
    );
    assert_eq!(
        hinted("MATCH (n) USING INDEX n:L(p) WHERE EXISTS { MATCH (n) WHERE n:L } RETURN n"),
        vec![(false, false)]
    );
}

/// AN INDEX HINT IS RECORDED WITH THE NAMESPACE ITS MATCH READS (L-2124's
/// re-review): the one a `USE NAMESPACE` opening its query names, or the
/// query around it, and none for the statement's own. Every hint was looked
/// up in the session's own graph, so a hint under `USE NAMESPACE 5` was
/// refused when only namespace 5 held its index, and answered when only the
/// session's graph did. A union's arm reads what the query around the union
/// reads, not what the arm before it named; a subquery inside an arm reads
/// the arm's namespace unless it names its own.
#[test]
fn an_index_hint_is_recorded_with_the_namespace_its_match_reads() {
    let namespaces = |src: &str| -> Vec<(String, Option<u32>)> {
        engram_cypher::index_hints(src).into_iter().map(|h| (h.label, h.namespace)).collect()
    };
    assert_eq!(
        namespaces("USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(code) RETURN d"),
        vec![("Caraway".to_string(), Some(5))]
    );
    assert_eq!(namespaces("MATCH (d:Caraway) USING INDEX d:Caraway(code) RETURN d"), vec![("Caraway".to_string(), None)]);
    assert_eq!(
        namespaces(
            "MATCH (p:Islet) USING INDEX p:Islet(name) WITH p.drug AS code \
             CALL (code) { USE NAMESPACE 5 MATCH (d:Caraway {code: code}) USING INDEX d:Caraway(code) \
             WHERE EXISTS { MATCH (d)-[:OF]->(c:Class) USING INDEX c:Class(id) } RETURN d } \
             MATCH (q:Islet) USING INDEX q:Islet(drug) RETURN d, q"
        ),
        vec![
            ("Islet".to_string(), None),
            ("Caraway".to_string(), Some(5)),
            ("Class".to_string(), Some(5)),
            ("Islet".to_string(), None),
        ]
    );
    assert_eq!(
        namespaces(
            "USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(code) RETURN d.name AS n \
             UNION MATCH (d:Caraway) USING INDEX d:Caraway(name) RETURN d.name AS n \
             UNION USE NAMESPACE 6 MATCH (u:Unit) USING INDEX u:Unit(name) RETURN u.name AS n"
        ),
        vec![("Caraway".to_string(), Some(5)), ("Caraway".to_string(), None), ("Unit".to_string(), Some(6))]
    );
}
