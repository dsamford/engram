//! An EXISTS body that runs from a start the row does not bind to an end it
//! does, its WHERE reading nothing of the row, is answered from the set of
//! ends the path reaches, found once per statement (ledger L-2172).
//!
//! A listing that tests every `:Aster` with
//!
//! ```cypher
//! EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' }
//! OR EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[tm:FLOWS_INTO]->(:Onyx)-[:SWIMS_TO]->(p)
//!             WHERE coalesce(tm.state,'active') = 'active' }
//! OR (p.sorrelKey = $sorrelKey AND NOT EXISTS { (:Sorrel)-[:FLOWS_INTO]->(p) })
//! ```
//!
//! walked the start's seek and memberships again for every row. The nodes a
//! start reaches are a few, found once, and each row is then a lookup.
//!
//! The set is walked at a body's second ask in the statement, from a start
//! that is a seek of a few nodes; a statement of one row, or a start that
//! names a whole label, is matched per row as before.
//!
//! Every answer is checked against the same bodies ending in a RETURN, which
//! the general subquery path runs per row and the memo never sees.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WALKED: &str = "interp.exists body's end set walked once for the statement";
const ANSWERED: &str = "interp.exists body answered from its end set";
const UNSELECTIVE: &str = "interp.exists body's start is no seek of a few nodes: matched per row";
const DEFERRED: &str =
    "interp.exists body's end set reread deferred: the rows asked since its last walk had not paid for it";

const PROJECTS: i64 = 2_000;

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

/// 2,000 projects, 40 sorrels, 10 teams. Each sorrel is a member of the
/// projects `p % 40 == u` (every fourth membership removed), and of team
/// `u % 10` (removed for every fifth sorrel); each team grants the projects
/// `p % 97 == t`. A project of every 13th id is owned outright by sorrel 3 and
/// has no member.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE INDEX sorrel_key FOR (u:Sorrel) ON (u.sorrelKey)");
    let mut projects = Vec::new();
    for p in 0..PROJECTS {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), s(&format!("proj-{p:04}")));
        if p % 13 == 0 {
            m.insert("sorrelKey".to_string(), s("sorrel-3"));
        }
        m.insert("updatedAt".to_string(), Value::Int(p));
        projects.push(g.create_node(&["Aster".into()], &m).expect("project"));
    }
    let mut teams = Vec::new();
    for t in 0..10i64 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), s(&format!("team-{t}")));
        let team = g.create_node(&["Onyx".into()], &m).expect("team");
        for p in 0..PROJECTS {
            if p % 97 == t {
                g.create_rel(team, "SWIMS_TO", projects[p as usize], &BTreeMap::new()).expect("grants");
            }
        }
        teams.push(team);
    }
    for u in 0..40i64 {
        let mut m = BTreeMap::new();
        m.insert("sorrelKey".to_string(), s(&format!("sorrel-{u}")));
        let sorrel = g.create_node(&["Sorrel".into()], &m).expect("sorrel");
        let mut k = 0;
        for p in 0..PROJECTS {
            if p % 13 != 0 && p % 40 == u {
                let mut r = BTreeMap::new();
                if k % 4 == 3 {
                    r.insert("state".to_string(), s("removed"));
                }
                k += 1;
                g.create_rel(sorrel, "FLOWS_INTO", projects[p as usize], &r).expect("member");
            }
        }
        let mut r = BTreeMap::new();
        if u % 5 == 4 {
            r.insert("state".to_string(), s("removed"));
        }
        g.create_rel(sorrel, "FLOWS_INTO", teams[(u % 10) as usize], &r).expect("team member");
    }
    g
}

fn traced(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, params.clone())
            .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
            .rows
    });
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn sorrel(k: &str) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("sorrelKey".to_string(), s(k));
    p
}

const LISTING: &str = "MATCH (p:Aster)
    WHERE (
      EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' }
      OR EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[tm:FLOWS_INTO]->(:Onyx)-[:SWIMS_TO]->(p) WHERE coalesce(tm.state,'active') = 'active' }
      OR (p.sorrelKey = $sorrelKey AND NOT EXISTS { (:Sorrel)-[:FLOWS_INTO]->(p) })
    )
    RETURN p.id AS id ORDER BY id";

/// The listing with each body ending in a RETURN: a general body, run per
/// row, which the memo never sees — the oracle.
const LISTING_ORACLE: &str = "MATCH (p:Aster)
    WHERE (
      EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' RETURN m }
      OR EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[tm:FLOWS_INTO]->(:Onyx)-[:SWIMS_TO]->(p) WHERE coalesce(tm.state,'active') = 'active' RETURN tm }
      OR (p.sorrelKey = $sorrelKey AND NOT EXISTS { MATCH (:Sorrel)-[mm:FLOWS_INTO]->(p) RETURN mm })
    )
    RETURN p.id AS id ORDER BY id";

#[test]
fn the_project_listing_walks_each_membership_body_once() {
    let g = corpus();
    for u in ["sorrel-3", "sorrel-4", "sorrel-17", "nobody"] {
        let (rows, c) = traced(&g, LISTING, &sorrel(u));
        let (want, oc) = traced(&g, LISTING_ORACLE, &sorrel(u));
        assert_eq!(count_of(&oc, WALKED), 0, "the oracle met the memo: {oc:#?}");
        assert_eq!(rows, want, "{u}");
        assert!(count_of(&c, WALKED) <= 3, "{u}: a body's ends walked more than once: {c:#?}");
        assert!(count_of(&c, ANSWERED) >= PROJECTS as u64 - 2, "{u}: the projects were not answered from the sets: {c:#?}");
    }
    // The answer's shape, for one sorrel: its active direct projects, the ones
    // its team grants, and the ones it owns with no member.
    let (rows, _) = traced(&g, LISTING, &sorrel("sorrel-3"));
    assert!(!rows.is_empty());
}

/// A body asked again after the statement's own write to what it reaches
/// is not answered from the set walked before it: a membership made by the
/// second row, after the set was walked for it, is seen by the third.
#[test]
fn a_body_asked_again_after_a_new_membership_reads_it_again() {
    let g = corpus();
    // proj-0001 is sorrel-1's only by `p % 40 == 1`: sorrel-9 reaches it neither
    // directly nor (team 9 grants p % 97 == 9) through a team.
    let src = "UNWIND [1, 2, 3] AS x
        CALL {
          WITH x
          MATCH (p:Aster {id: 'proj-0001'})
          WHERE NOT EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' }
          MATCH (u:Sorrel {sorrelKey: $sorrelKey})
          FOREACH (_ IN CASE WHEN x = 2 THEN [1] ELSE [] END | CREATE (u)-[:FLOWS_INTO {state: 'active'}]->(p))
          RETURN p.id AS id
        }
        RETURN x, id";
    let (rows, c) = traced(&g, src, &sorrel("sorrel-9"));
    assert_eq!(
        rows,
        vec![vec![Value::Int(1), s("proj-0001")], vec![Value::Int(2), s("proj-0001")]],
        "the third row was answered from before the second's write"
    );
    // The budget (ledger L-2418): one row asked since the walk has not paid
    // for a walk of the sorrel's memberships, so the third row is the
    // matcher's, where the set was walked again for it.
    assert_eq!(count_of(&c, WALKED), 1, "walked at the second ask: {c:#?}");
    assert_eq!(count_of(&c, DEFERRED), 1, "the third row, after the write, was not the matcher's: {c:#?}");
}

/// A WRITE TO A PROPERTY NO INDEX KEEPS, a membership's state, made by the
/// statement between two asks of one body, is seen by the second. sorrel-9's
/// membership of proj-0129 is its fourth, removed, until the first row
/// makes it active.
#[test]
fn a_body_asked_again_after_a_membership_is_made_active_reads_it_again() {
    let g = corpus();
    let src = "UNWIND [1, 2, 3] AS x
        CALL {
          WITH x
          MATCH (p:Aster {id: 'proj-0129'})
          WHERE NOT EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' }
          MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p)
          FOREACH (_ IN CASE WHEN x = 2 THEN [1] ELSE [] END | SET m.state = 'active')
          RETURN p.id AS id
        }
        RETURN x, id";
    let (rows, c) = traced(&g, src, &sorrel("sorrel-9"));
    assert_eq!(
        rows,
        vec![vec![Value::Int(1), s("proj-0129")], vec![Value::Int(2), s("proj-0129")]],
        "the third row was answered from before the second's write"
    );
    // The budget (ledger L-2418): one row asked since the walk has not paid
    // for a walk of the sorrel's memberships, so the third row is the
    // matcher's, where the set was walked again for it.
    assert_eq!(count_of(&c, WALKED), 1, "walked at the second ask: {c:#?}");
    assert_eq!(count_of(&c, DEFERRED), 1, "the third row, after the write, was not the matcher's: {c:#?}");
}

/// A STATEMENT THAT WRITES AT EVERY ROW reads the set again after a commit
/// only once the rows asked since its last walk have paid for that walk
/// (ledger L-2418): ten rows each creating a node, against a walk of the
/// sorrel's memberships, which costs more than the ten rows, walk it once, and
/// the rows after each commit are the matcher's.
#[test]
fn a_body_read_again_after_every_row_waits_for_its_rows_to_pay_for_the_walk() {
    let g = corpus();
    let src = "UNWIND range(1, 10) AS x
        CALL {
          WITH x
          MATCH (p:Aster {id: 'proj-0001'})
          WHERE NOT EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' }
          CREATE (:Marker {x: x})
          RETURN p.id AS id
        }
        RETURN count(*)";
    let (rows, c) = traced(&g, src, &sorrel("sorrel-9"));
    assert_eq!(rows, vec![vec![Value::Int(10)]]);
    // The walk's cost is at least the sorrel's memberships it reads and its
    // seek: the bound on walks is one, and one more for each such cost of
    // rows asked (the budget), where the fixed four walked it five times.
    let (members, _) = traced(&g, "MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->() RETURN count(m)", &sorrel("sorrel-9"));
    let [ref row] = members[..] else { panic!("{members:?}") };
    let Value::Int(members) = row[0] else { panic!("{row:?}") };
    let cost = u64::try_from(members).expect("a count") + 1;
    assert!(cost > 10, "the fixture: a walk of {cost} is no dearer than the ten rows");
    assert!(count_of(&c, WALKED) <= 1 + 10 / cost, "{c:#?}");
    assert_eq!(count_of(&c, WALKED), 1, "{c:#?}");
    // Every row asked after a commit, with the walk not yet paid for, is the
    // matcher's: rows 3 to 10.
    assert_eq!(count_of(&c, DEFERRED), 8, "{c:#?}");
}

/// A STATEMENT OF ONE ROW is matched from its row: the set is walked at a
/// body's second ask, and this body is asked once.
#[test]
fn a_body_asked_once_is_matched_from_its_row() {
    let g = corpus();
    let src = "MATCH (p:Aster {id: 'proj-0003'})
        WHERE EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' }
        RETURN p.id";
    let (rows, c) = traced(&g, src, &sorrel("sorrel-3"));
    assert_eq!(rows, vec![vec![s("proj-0003")]]);
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");
}

/// A START THAT NAMES A WHOLE LABEL is no anchor: walking every sorrel's
/// memberships to answer each project is the matcher's few edges per row
/// read many times over.
#[test]
fn a_body_from_a_start_of_a_whole_label_is_matched_per_row() {
    let g = corpus();
    let src = "MATCH (p:Aster) WHERE EXISTS { MATCH (:Sorrel)-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' } RETURN count(p)";
    let oracle = "MATCH (p:Aster) WHERE EXISTS { MATCH (:Sorrel)-[m:FLOWS_INTO]->(p) WHERE coalesce(m.state,'active') = 'active' RETURN m } RETURN count(p)";
    let (rows, c) = traced(&g, src, &sorrel("sorrel-3"));
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");
    assert_eq!(count_of(&c, UNSELECTIVE), 1, "{c:#?}");
    assert_eq!(rows, traced(&g, oracle, &sorrel("sorrel-3")).0);
}

/// A WHERE that reads the row's end is the matcher's, as before.
#[test]
fn a_body_whose_where_reads_the_end_is_matched_per_row() {
    let g = corpus();
    let src = "MATCH (p:Aster) WHERE EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE p.updatedAt > 1000 } RETURN count(p)";
    let oracle = "MATCH (p:Aster) WHERE EXISTS { MATCH (:Sorrel {sorrelKey: $sorrelKey})-[m:FLOWS_INTO]->(p) WHERE p.updatedAt > 1000 RETURN m } RETURN count(p)";
    let (rows, c) = traced(&g, src, &sorrel("sorrel-5"));
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");
    assert_eq!(rows, traced(&g, oracle, &sorrel("sorrel-5")).0);
}
