//! A node pattern whose map holds a null matches nothing, and its label is
//! not read to find that out.
//!
//! No value equals null, so `(p:Crocus {id: null})` binds no node.
//! A seek takes a number or a string, and a null fell to the label's walk:
//! an application's plan CREATE runs
//! `OPTIONAL MATCH (parent:Crocus {id: $acornGrain})` and
//! `OPTIONAL MATCH (spawner:Holly {id: $acornSpan})` with both null for
//! every plan without a parent, and walked all 216,642 plans and 525,714
//! steps to bind neither: 32.8 to 46.9 s of execute on a loaded server, cold, beside
//! a compaction. Before the fix this corpus's statement walked both labels'
//! ids (2,000 and 4,000).
//!
//! The statement is an application's, whole. With the parent's ids given, the
//! same statement links the plan to its parent and the step that spawned it:
//! the control that the OPTIONAL MATCHes still bind what is there.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NOTHING: &str = "interp.a start whose map holds a null matched nothing unread";
const WALKED: &str = "graph.label member ids walked";

const CREATE_PLAN: &str = "CREATE (p:Crocus {
        id: $id, userId: $userId, chestnutBloom: $chestnutBloom, specification: $specification,
        projectId: $projectId, title: $title, description: $description, status: 'pending',
        cedarSap: $cedarSap, cinderSpan: $cinderSpan, workspaceId: $workspaceId,
        acornGrain: $acornGrain, acornSpan: $acornSpan, depth: $depth, createdAt: $now, updatedAt: $now
      })
      WITH p
      MERGE (u:User {userId: $userId})
      CREATE (p)-[:ANCHORS_BASKS_IN]->(u)
      WITH p
      FOREACH (_ IN CASE WHEN $chestnutBloom IS NULL THEN [] ELSE [1] END |
        MERGE (c:Kingfisher {chestnutBloom: $chestnutBloom})
        CREATE (p)-[:ANCHORS_BLANKETS]->(c)
      )
      WITH p
      OPTIONAL MATCH (parent:Crocus {id: $acornGrain})
      FOREACH (_ IN CASE WHEN parent IS NULL THEN [] ELSE [1] END |
        CREATE (parent)-[:BLOOMS_IN_GROWS_NEAR]->(p)
      )
      WITH p
      OPTIONAL MATCH (spawner:Holly {id: $acornSpan})
      FOREACH (_ IN CASE WHEN spawner IS NULL THEN [] ELSE [1] END |
        CREATE (spawner)-[:BLOOMS_IN_FLANKS]->(p)
      )
      WITH p
      FOREACH (st IN $steps |
        CREATE (s:Holly {
          id: st.id, title: st.title, description: st.description, status: 'pending', cedarSap: st.cedarSap,
          chestnutSap: st.chestnutSap, chestnutShade: st.chestnutShade, epic: st.epic, dependencies: st.dependencies,
          result: null, error: null, startedAt: null, completedAt: null
        })
        CREATE (p)-[:SHADES {order: st.order}]->(s)
      )
      WITH p
      OPTIONAL MATCH (p)-[:SHADES]->(created:Holly)
      WITH collect(created) AS created
      FOREACH (e IN $edges |
        FOREACH (a IN [x IN created WHERE x.id = e.from] |
          FOREACH (b IN [y IN created WHERE y.id = e.to] |
            CREATE (a)-[:BLANKETS]->(b)
          )
        )
      )";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// 2,000 plans with two steps each, ten plans without an id; an application's
/// indexes and its conversation constraint.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (n, p) in [
        ("crocus_id", "id"),
        ("crocus_project", "projectId"),
        ("crocus_status", "status"),
        ("crocus_user", "userId"),
    ] {
        ddl(&g, &format!("CREATE INDEX {n} IF NOT EXISTS FOR (p:Crocus) ON (p.{p})"));
    }
    ddl(&g, "CREATE INDEX holly_id IF NOT EXISTS FOR (s:Holly) ON (s.id)");
    ddl(&g, "CREATE INDEX user_userId IF NOT EXISTS FOR (u:User) ON (u.userId)");
    ddl(
        &g,
        "CREATE CONSTRAINT kingfisher_id_unique IF NOT EXISTS \
         FOR (c:Kingfisher) REQUIRE c.chestnutBloom IS UNIQUE",
    );
    for i in 0..2_000i64 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), s(&format!("plan-{i}")));
        m.insert("userId".to_string(), s(&format!("user-{}", i % 11)));
        let p = g.create_node(&["Crocus".into()], &m).expect("plan");
        for k in 0..2 {
            let mut st = BTreeMap::new();
            st.insert("id".to_string(), s(&format!("step-{i}-{k}")));
            let st = g.create_node(&["Holly".into()], &st).expect("step");
            g.create_rel(p, "SHADES", st, &BTreeMap::new()).expect("has step");
        }
    }
    for i in 0..10i64 {
        let mut m = BTreeMap::new();
        m.insert("title".to_string(), s(&format!("unnamed-{i}")));
        g.create_node(&["Crocus".into()], &m).expect("a plan without an id");
    }
    for i in 0..11i64 {
        let mut m = BTreeMap::new();
        m.insert("userId".to_string(), s(&format!("user-{i}")));
        g.create_node(&["User".into()], &m).expect("user");
    }
    // Reads that build the indexes, as an application's have by then.
    for q in [
        "MATCH (p:Crocus {id: 'plan-5'}) RETURN count(p)",
        "MATCH (s:Holly {id: 'step-5-0'}) RETURN count(s)",
        "MATCH (u:User {userId: 'user-5'}) RETURN count(u)",
    ] {
        traced(&g, q, &BTreeMap::new());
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

/// An application's parameters for plan `n`: its parent's ids, its
/// conversation, ten steps each depending on the one before.
fn params(n: usize, parent: Option<(&str, &str)>, conversation: Option<&str>) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("id".into(), s(&format!("plan-new-{n}")));
    p.insert("userId".into(), s("user-7"));
    p.insert("chestnutBloom".into(), conversation.map_or(Value::Null, s));
    p.insert("specification".into(), s(&"spec ".repeat(400)));
    for k in ["projectId", "title", "description", "cedarSap", "cinderSpan", "workspaceId"] {
        p.insert(k.into(), s(&format!("{k}-{n}")));
    }
    p.insert("acornGrain".into(), parent.map_or(Value::Null, |(a, _)| s(a)));
    p.insert("acornSpan".into(), parent.map_or(Value::Null, |(_, b)| s(b)));
    p.insert("depth".into(), Value::Int(i64::from(parent.is_some())));
    p.insert("now".into(), Value::Int(1));
    let steps: Vec<Value> = (0..10)
        .map(|k| {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), s(&format!("step-new-{n}-{k}")));
            m.insert("title".to_string(), s("t"));
            m.insert("description".to_string(), s("d"));
            m.insert("cedarSap".to_string(), Value::Null);
            m.insert("chestnutSap".to_string(), Value::List(vec![s("a.rs")].into()));
            m.insert("chestnutShade".to_string(), Value::List(vec![s("c1")].into()));
            m.insert("epic".to_string(), Value::Null);
            m.insert("dependencies".to_string(), Value::List(vec![].into()));
            m.insert("order".to_string(), Value::Int(k));
            Value::Map(m)
        })
        .collect();
    p.insert("steps".into(), Value::List(steps.into()));
    let edges: Vec<Value> = (1..10)
        .map(|k| {
            let mut m = BTreeMap::new();
            m.insert("from".to_string(), s(&format!("step-new-{n}-{k}")));
            m.insert("to".to_string(), s(&format!("step-new-{n}-{}", k - 1)));
            Value::Map(m)
        })
        .collect();
    p.insert("edges".into(), Value::List(edges.into()));
    p
}

/// What plan `n` is linked to: its parent plan's id, the step that spawned
/// it, its steps, their dependencies, its user and its conversation.
fn links(g: &Graph, n: usize) -> Vec<Vec<Value>> {
    let mut p = BTreeMap::new();
    p.insert("id".to_string(), s(&format!("plan-new-{n}")));
    traced(
        g,
        "MATCH (p:Crocus {id: $id}) \
         OPTIONAL MATCH (parent:Crocus)-[:BLOOMS_IN_GROWS_NEAR]->(p) \
         OPTIONAL MATCH (spawner:Holly)-[:BLOOMS_IN_FLANKS]->(p) \
         RETURN parent.id, spawner.id, \
                COUNT { (p)-[:SHADES]->(:Holly) } AS steps, \
                COUNT { (p)-[:SHADES]->(:Holly)-[:BLANKETS]->(:Holly) } AS deps, \
                COUNT { (p)-[:ANCHORS_BASKS_IN]->(:User) } AS users, \
                COUNT { (p)-[:ANCHORS_BLANKETS]->(:Kingfisher) } AS conversations",
        &p,
    )
    .0
}

#[test]
fn a_top_level_plan_is_created_without_walking_the_plans_or_the_steps() {
    let g = corpus();
    let (_, c) = traced(&g, CREATE_PLAN, &params(0, None, None));
    assert_eq!(count_of(&c, NOTHING), 2, "both null-id OPTIONAL MATCHes were not answered unread: {c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "the statement walked a label's ids: {c:#?}");
    assert_eq!(
        links(&g, 0),
        vec![vec![Value::Null, Value::Null, Value::Int(10), Value::Int(9), Value::Int(1), Value::Int(0)]]
    );
}

#[test]
fn a_child_plan_is_still_linked_to_its_parent_and_its_spawning_step() {
    let g = corpus();
    let (_, c) = traced(&g, CREATE_PLAN, &params(1, Some(("plan-3", "step-3-1")), Some("conv-1")));
    assert_eq!(count_of(&c, NOTHING), 0, "{c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");
    assert_eq!(
        links(&g, 1),
        vec![vec![s("plan-3"), s("step-3-1"), Value::Int(10), Value::Int(9), Value::Int(1), Value::Int(1)]]
    );
}

/// A null matches no node, those without the property among them, with the
/// index's seek off as well as on.
#[test]
fn a_null_in_a_map_matches_no_node_with_or_without_the_property() {
    let g = corpus();
    let mut p = BTreeMap::new();
    p.insert("x".to_string(), Value::Null);
    for q in [
        "MATCH (p:Crocus {id: $x}) RETURN count(p)",
        "MATCH (p:Crocus {id: $x, userId: 'user-3'}) RETURN count(p)",
        "MATCH (p:Crocus {title: $x}) RETURN count(p)",
        "MATCH (q:Holly)<-[:SHADES]-(p:Crocus {id: $x}) RETURN count(q)",
    ] {
        for seek in [true, false] {
            g.set_property_seek(seek);
            let (rows, _) = traced(&g, q, &p);
            g.set_property_seek(true);
            assert_eq!(rows, vec![vec![Value::Int(0)]], "`{q}` with the seek {seek}");
        }
    }
    let (rows, c) = traced(
        &g,
        "CREATE (n:Marker) WITH n OPTIONAL MATCH (p:Crocus {id: $x}) RETURN p IS NULL",
        &p,
    );
    assert_eq!(rows, vec![vec![Value::Bool(true)]]);
    assert_eq!(count_of(&c, NOTHING), 1, "{c:#?}");
    assert_eq!(count_of(&c, WALKED), 0, "{c:#?}");
    // A read's streaming seed answers the null as the materialising seed
    // does, before any seek: once its column filter's seek answered it, and
    // before that a scan of the label's column (10,007 evaluations on the
    // probe's 10,000 plans); below the seek's label floor, or with the
    // columnar lane off, the label was walked (ledger L-2195).
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        let (rows, c) = traced(&g, "OPTIONAL MATCH (p:Crocus {id: $x}) RETURN p IS NULL", &p);
        g.set_columnar_scans(true);
        assert_eq!(rows, vec![vec![Value::Bool(true)]]);
        assert_eq!(count_of(&c, NOTHING), 1, "columnar {columnar}: {c:#?}");
        assert_eq!(
            count_of(&c, "interp.columnar seek answered empty for an equality with null"),
            0,
            "columnar {columnar}: {c:#?}"
        );
        assert_eq!(count_of(&c, WALKED), 0, "columnar {columnar}: {c:#?}");
        assert_eq!(count_of(&c, "store.column scans"), 0, "the read scanned the label's column: {c:#?}");
    }
}
