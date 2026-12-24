#![allow(clippy::disallowed_methods)]
//! Statements Neo4j answers that a loaded server refused under full load of
//! 2026-11-04, answered over TLS by a server configured as production is
//! (batch 3p, A1 to A3).
//!
//! - A create that carries `p` through a dozen `WITH p` clauses, several
//!   followed by a `//` comment. The comment became part of the column's
//!   name (`p // …`), so the next clause's `p` was out of scope and every
//!   create of that shape failed.
//! - Boot statements that declare indexes in Neo4j 5's `CREATE RANGE
//!   INDEX` form, which was parsed as a query and refused.
//! - Reads, and a count, that carry a planner hint (`USING INDEX`, `USING
//!   INDEX SEEK`), refused as an unknown clause.
//!
//! Each is answered as Neo4j answers it, and the hinted reads answer what the
//! same reads without the hint answer.

use std::collections::BTreeMap;
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// A server configured as production is: TLS, no development profile.
fn serve() -> (Host, std::net::SocketAddr, engram_server::host::ServerHandle) {
    let cfg = ServerConfig {
        security: Some(std::sync::Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        ..ServerConfig::default()
    };
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    (host, addr, handle)
}

fn params(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn row(values: Vec<Value>) -> Value {
    Value::List(values.into())
}

/// A long create that carries `p` through `WITH p` clauses with comments
/// between them, the shape the replay's failing creates had.
const CREATE_WITH_COMMENTS: &str = "CREATE (p:Crocus {
        id: $id,
        userId: $userId,
        chestnutBloom: $chestnutBloom,
        specification: $specification,
        projectId: $projectId,
        title: $title,
        description: $description,
        status: 'pending',
        cedarSap: $cedarSap,
        cinderSpan: $cinderSpan,
        workspaceId: $workspaceId,
        acornGrain: $acornGrain,
        acornSpan: $acornSpan,
        depth: $depth,
        createdAt: $now,
        updatedAt: $now
      })
      WITH p
      MERGE (u:User {userId: $userId})
      CREATE (p)-[:ANCHORS_BASKS_IN]->(u)
      WITH p
      // Merged only where the key is given: a null key would merge one
      // shared node, as `{chestnutBloom: null}` names it — one node that
      // every create without the key would hang off, and that a later
      // read by the key would match for nobody.
      FOREACH (_ IN CASE WHEN $chestnutBloom IS NULL THEN [] ELSE [1] END |
        MERGE (c:Kingfisher {chestnutBloom: $chestnutBloom})
        CREATE (p)-[:ANCHORS_BLANKETS]->(c)
      )
      // An optional parent: a null id matches nothing.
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
          id: st.id,
          title: st.title,
          description: st.description,
          status: 'pending',
          cedarSap: st.cedarSap,
          chestnutSap: st.chestnutSap,
          chestnutShade: st.chestnutShade,
          epic: st.epic,
          dependencies: st.dependencies,
          result: null,
          error: null,
          startedAt: null,
          completedAt: null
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

fn step(id: &str, order: i64, dependencies: &[&str]) -> Value {
    let deps: Vec<Value> = dependencies.iter().map(|d| s(d)).collect();
    Value::Map(
        [
            ("id", s(id)),
            ("title", s(&format!("step {order}"))),
            ("description", s("a step")),
            ("cedarSap", Value::Null),
            ("chestnutSap", Value::List(vec![s("src/lib.rs")].into())),
            ("chestnutShade", Value::List(Vec::new().into())),
            ("epic", Value::Null),
            ("dependencies", Value::List(deps.into())),
            ("order", Value::Int(order)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
    )
}

fn edge(from: &str, to: &str) -> Value {
    Value::Map([("from".to_string(), s(from)), ("to".to_string(), s(to))].into_iter().collect())
}

#[test]
fn a_comment_after_a_projected_variable_leaves_it_in_scope() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for (q, want) in [
        ("WITH 1 AS p WITH p // c\nRETURN p", vec![row(vec![Value::Int(1)])]),
        ("WITH 1 AS p WITH p /* c */ RETURN p", vec![row(vec![Value::Int(1)])]),
        ("WITH 1 AS p WITH p\n// c\nRETURN p", vec![row(vec![Value::Int(1)])]),
        ("WITH 1 AS p, 2 AS q WITH p, q // c\nRETURN q", vec![row(vec![Value::Int(2)])]),
        ("CALL { UNWIND [1] AS p RETURN p // c\n} RETURN p", vec![row(vec![Value::Int(1)])]),
    ] {
        assert_eq!(c.query(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), want, "`{q}`");
    }

    let created = c.query_with(
        CREATE_WITH_COMMENTS,
        params(&[
            ("id", s("crocus-1")),
            ("userId", s("user-1")),
            ("chestnutBloom", s("conv-1")),
            ("specification", Value::Null),
            ("projectId", Value::Null),
            ("title", s("a crocus")),
            ("description", s("its description")),
            ("cedarSap", Value::Null),
            ("cinderSpan", Value::Null),
            ("workspaceId", Value::Null),
            ("acornGrain", Value::Null),
            ("acornSpan", Value::Null),
            ("depth", Value::Int(0)),
            ("now", s("2026-11-04T09:00:00.000Z")),
            ("steps", Value::List(vec![step("s-1", 0, &[]), step("s-2", 1, &["s-1"])].into())),
            ("edges", Value::List(vec![edge("s-2", "s-1")].into())),
        ]),
    );
    assert!(created.is_ok(), "the long create was refused: {created:?}");
    assert_eq!(
        c.query(
            "MATCH (p:Crocus {id: 'crocus-1'})-[:SHADES]->(s:Holly) \
             OPTIONAL MATCH (s)-[:BLANKETS]->(d:Holly) \
             RETURN s.id AS step, d.id AS dependsOn ORDER BY step"
        )
        .expect("the crocus's hollies"),
        vec![row(vec![s("s-1"), Value::Null]), row(vec![s("s-2"), s("s-1")])],
        "the crocus, its hollies and their dependency were created"
    );
    assert_eq!(
        c.query("MATCH (:Crocus {id: 'crocus-1'})-[:ANCHORS_BLANKETS]->(c) RETURN c.chestnutBloom")
            .expect("the crocus's kingfisher"),
        vec![row(vec![s("conv-1")])]
    );
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}

/// Six declarations in Neo4j 5's RANGE form, single-key and composite, as a
/// boot runs them.
const RANGE_INDEXES: [&str; 6] = [
    "CREATE RANGE INDEX basin_first_idx IF NOT EXISTS FOR (a:Basin) ON (a.sownOn)",
    "CREATE RANGE INDEX basin_first_ms_idx IF NOT EXISTS FOR (a:Basin) ON (a.cinderHollow)",
    "CREATE RANGE INDEX thyme_sent_idx IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.nodeType, n.sentAt)",
    "CREATE RANGE INDEX thyme_rank_idx IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.nodeType, n.chestnutKnot)",
    "CREATE RANGE INDEX brook_state_idx IF NOT EXISTS FOR (s:Brook) ON (s.status, s.acornHue)",
    "CREATE RANGE INDEX heather_state_idx IF NOT EXISTS FOR (n:Heather) ON (n.cinderFrost)",
];

#[test]
fn neo4j_5s_index_declarations_are_declared_or_refused_by_name() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for q in RANGE_INDEXES {
        c.query(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        // IF NOT EXISTS: the boot runs every declaration again at each start.
        c.query(q).unwrap_or_else(|e| panic!("`{q}` again: {e}"));
    }
    let declared = c
        .query("SHOW RANGE INDEXES YIELD name RETURN name ORDER BY name")
        .expect("the range indexes");
    for name in [
        "heather_state_idx",
        "basin_first_idx",
        "basin_first_ms_idx",
        "brook_state_idx",
        "thyme_sent_idx",
        "thyme_rank_idx",
    ] {
        assert!(declared.contains(&row(vec![s(name)])), "`{name}` is not among the range indexes: {declared:?}");
    }
    c.query("CREATE TEXT INDEX heather_text IF NOT EXISTS FOR (t:Heather) ON (t.cinderSwell)")
        .expect("a text index, declared as a trigram index");
    assert_eq!(
        c.query("SHOW INDEXES YIELD name, type WHERE name = 'heather_text' RETURN type").expect("the text index"),
        vec![row(vec![s("TRIGRAM")])]
    );
    for (q, why) in [
        ("CREATE POINT INDEX place_at IF NOT EXISTS FOR (p:Place) ON (p.location)", "no spatial index"),
        ("CREATE LOOKUP INDEX node_label_lookup IF NOT EXISTS FOR (n) ON EACH labels(n)", "memberships"),
    ] {
        let refused = c.query(q).expect_err(q).to_string();
        assert!(refused.contains("NotSupported") && refused.contains(why), "`{q}`: {refused}");
        assert!(!refused.contains("SyntaxError"), "`{q}` was refused as a syntax error: {refused}");
    }
    c.query("DROP INDEX heather_text").expect("a text index drops by name");
    c.query("DROP INDEX basin_first_idx IF EXISTS").expect("a range index drops by name");
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}

#[test]
fn a_hinted_read_answers_what_the_same_read_without_its_hint_answers() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query(RANGE_INDEXES[5]).expect("the heather status index");
    c.query("CREATE INDEX opal_last_idx FOR (c:Opal) ON (c.cinderTide, c.lastAt)")
        .expect("the opal index");
    c.query("CREATE INDEX acorn_alder_idx FOR (n:AcornAlder) ON (n.cinderLoam, n.cinderSilt)").expect("the acorn alder index");
    c.query(
        "UNWIND range(1, 40) AS i CREATE (:Heather {id: 't' + i, cinderFrost: CASE WHEN i % 3 = 0 \
         THEN 'pending' ELSE 'done' END, cinderPitch: null, cinderCrest: 'kept', \
         cinderHusk: i, cinderShade: 'o', cinderSwell: 'h' + i, cinderEbb: 'r' + i, cinderStalk: 1})",
    )
    .expect("the heathers");
    c.query(
        "UNWIND range(1, 20) AS i CREATE (:Opal {id: 'c' + i, cinderTide: 'room-' + (i % 2), lastAt: i * 10, \
         chestnutMist: 'p', kind: 'session', status: 'open'})",
    )
    .expect("the opals");
    c.query("UNWIND range(1, 10) AS i CREATE (:AcornAlder {cinderLoam: 'who', cinderSilt: '2026-11-0' + (i % 9)})")
        .expect("the acorn alders");

    // Three hinted reads, with the hint and without it.
    let heathers = |hint: &str| {
        format!(
            "MATCH (t:Heather) {hint}
       WHERE t.cinderFrost = 'pending' AND t.cinderPitch IS NULL AND t.cinderCrest = 'kept'
         AND coalesce(t.cinderHusk, 0) < toInteger($settleBefore)
       WITH t ORDER BY t.cinderHusk ASC LIMIT toInteger($limit)
       RETURN t.id AS cinderMist, t.cinderShade AS ownerId, t.cinderSwell AS first, t.cinderEbb AS second,
              t.cinderStalk AS version"
        )
    };
    let rooms = |hint: &str| {
        format!(
            "MATCH (c:Opal) {hint}
       WHERE c.cinderTide = $cinderRind AND c.lastAt >= toInteger($since)
         AND c.chestnutMist = $chestnutMist AND c.kind = 'session' AND c.status = 'open'
       WITH c ORDER BY c.lastAt DESC LIMIT toInteger($limit)
       RETURN c.id AS id, c.lastAt AS lastAt
       ORDER BY lastAt DESC"
        )
    };
    let pulls = |hint: &str| {
        format!(
            "MATCH (n:AcornAlder)
       {hint}
       WHERE n.cinderLoam = toString($cinderLoam) AND n.cinderSilt >= toString($since)
       WITH n.cinderSilt AS at
       ORDER BY at ASC
       RETURN count(at) AS n, collect(at)[..toInteger($cap)] AS earliest"
        )
    };
    for (with_hint, without, ps, at_least) in [
        (
            heathers("USING INDEX t:Heather(cinderFrost)"),
            heathers(""),
            params(&[("settleBefore", Value::Int(100)), ("limit", Value::Int(50))]),
            13,
        ),
        (
            rooms("USING INDEX c:Opal(cinderTide, lastAt)"),
            rooms(""),
            params(&[
                ("cinderRind", s("room-1")),
                ("since", Value::Int(50)),
                ("chestnutMist", s("p")),
                ("limit", Value::Int(5)),
            ]),
            5,
        ),
        (
            pulls("USING INDEX SEEK n:AcornAlder(cinderLoam, cinderSilt)"),
            pulls(""),
            params(&[("cinderLoam", s("who")), ("since", s("2026-11-03")), ("cap", Value::Int(3))]),
            1,
        ),
    ] {
        let hinted = c.query_with(&with_hint, ps.clone()).unwrap_or_else(|e| panic!("`{with_hint}`: {e}"));
        let plain = c.query_with(&without, ps).unwrap_or_else(|e| panic!("`{without}`: {e}"));
        assert!(hinted.len() >= at_least, "the fixture: `{without}` answered {} row(s)", hinted.len());
        assert_eq!(hinted, plain, "a hint changed the answer of `{without}`");
    }
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}

/// A PLANNER HINT NAMING AN INDEX THE GRAPH DOES NOT HOLD IS REFUSED BY NAME,
/// AS NEO4J REFUSES IT (ledger L-2124; the owner, 2026-11-05: "Refuse by
/// name, as Neo4j"). Every hint was read and set aside, so one naming no
/// index was answered as if it named one, where Neo4j refuses it. Now a hint
/// is looked up as the statement is planned: one a range index, a text index
/// or a uniqueness constraint on its label and properties serves is answered
/// as before; one naming properties no index holds, a text index where there
/// is a range index, a point index, or properties in another order, is
/// refused with Neo4j's status, naming the hint; and one naming a label its
/// variable does not carry in its pattern is refused as Neo4j refuses it.
#[test]
fn a_planner_hint_naming_an_index_the_graph_does_not_hold_is_refused_by_name() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query("CREATE INDEX heather_status FOR (t:Heather) ON (t.cinderFrost)").expect("the range index");
    c.query("CREATE INDEX heather_owner_at FOR (t:Heather) ON (t.cinderShade, t.cinderHusk)")
        .expect("the composite index");
    c.query("CREATE TEXT INDEX heather_heard FOR (t:Heather) ON (t.cinderSwell)").expect("the text index");
    c.query("CREATE CONSTRAINT heather_id FOR (t:Heather) REQUIRE t.id IS UNIQUE").expect("the constraint");
    c.query(
        "CREATE (:Heather {id: 't1', cinderFrost: 'pending', cinderSwell: 'hello', cinderShade: 'o', \
         cinderHusk: 1})",
    )
    .expect("a heather");
    let read = |hint: &str| format!("MATCH (t:Heather) {hint} WHERE t.cinderFrost = 'pending' RETURN t.id AS id");
    for hint in [
        "USING INDEX t:Heather(cinderFrost)",
        "USING RANGE INDEX t:Heather(cinderFrost)",
        "USING INDEX SEEK t:Heather(cinderFrost)",
        "USING INDEX t:Heather(cinderShade, cinderHusk)",
        "USING TEXT INDEX t:Heather(cinderSwell)",
        "USING INDEX t:Heather(cinderSwell)",
        "USING INDEX t:Heather(id)",
        "USING SCAN t:Heather",
    ] {
        let q = read(hint);
        assert_eq!(c.query(&q).unwrap_or_else(|e| panic!("`{q}`: {e}")), vec![row(vec![s("t1")])], "`{q}`");
    }
    for (hint, named) in [
        ("USING INDEX t:Heather(missing)", "USING INDEX t:Heather(missing)"),
        ("USING INDEX t:Heather(cinderHusk, cinderShade)", "t:Heather(cinderHusk, cinderShade)"),
        ("USING TEXT INDEX t:Heather(cinderFrost)", "USING TEXT INDEX t:Heather(cinderFrost)"),
        ("USING RANGE INDEX t:Heather(cinderSwell)", "USING RANGE INDEX t:Heather(cinderSwell)"),
        ("USING POINT INDEX t:Heather(cinderFrost)", "USING POINT INDEX t:Heather(cinderFrost)"),
    ] {
        let q = read(hint);
        let refused = c.query(&q).expect_err(&q).to_string();
        assert!(
            refused.contains("Neo.ClientError.Schema.IndexNotFound") && refused.contains(named),
            "`{q}` was not refused by name for its missing index: {refused}"
        );
    }
    let q = read("USING INDEX t:Opal(cinderFrost)");
    let refused = c.query(&q).expect_err(&q).to_string();
    assert!(
        refused.contains("Neo.ClientError.Statement.SyntaxError") && refused.contains("USING INDEX t:Opal(cinderFrost)"),
        "a hint naming a label its variable does not carry was not refused by name: {refused}"
    );
    assert_eq!(c.query(&read("")).expect("the read without a hint"), vec![row(vec![s("t1")])]);
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}

/// A PLANNER HINT WHOSE LABEL ITS MATCH'S WHERE GIVES IS LOOKED UP, AS NEO4J
/// READS IT (ledger L-2144). A hint's label was taken from its MATCH pattern
/// alone, the hints being parsed before the WHERE, so `MATCH (t) USING INDEX
/// t:Heather(cinderFrost) WHERE t:Heather AND …`, which
/// Neo4j answers, was refused as a syntax error. Now a label predicate on the
/// hinted variable conjoined at the WHERE's top gives it its label, a node's
/// as a relationship's type: the hint is looked up and answered as the same
/// read without it, or refused by name for a missing index. A hint whose
/// label neither the pattern nor such a predicate gives — one under `OR` or
/// `NOT`, or none at all — is still refused as Neo4j refuses it.
#[test]
fn a_planner_hint_whose_label_its_where_gives_is_looked_up_as_neo4j_reads_it() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query("CREATE INDEX heather_status FOR (t:Heather) ON (t.cinderFrost)").expect("the range index");
    c.query("CREATE INDEX said_at FOR ()-[r:SAID]-() ON (r.at)").expect("the relationship index");
    c.query(
        "CREATE (:Heather {id: 't1', cinderFrost: 'pending'})-[:SAID {at: 1}]->(:Cedar {id: 'p1'}), \
         (:Heather {id: 't2', cinderFrost: 'done'})",
    )
    .expect("the heathers");
    for (hinted, plain) in [
        (
            "MATCH (t) USING INDEX t:Heather(cinderFrost) \
             WHERE t:Heather AND t.cinderFrost = 'pending' RETURN t.id AS id",
            "MATCH (t) WHERE t:Heather AND t.cinderFrost = 'pending' RETURN t.id AS id",
        ),
        (
            "MATCH (t) USING RANGE INDEX t:Heather(cinderFrost) \
             WHERE t.cinderFrost = 'pending' AND (t:Heather AND t.id = 't1') RETURN t.id AS id",
            "MATCH (t) WHERE t.cinderFrost = 'pending' AND (t:Heather AND t.id = 't1') RETURN t.id AS id",
        ),
        (
            "MATCH (t)-[r]->(p:Cedar) USING INDEX r:SAID(at) WHERE r:SAID AND r.at = 1 RETURN p.id AS id",
            "MATCH (t)-[r]->(p:Cedar) WHERE r:SAID AND r.at = 1 RETURN p.id AS id",
        ),
    ] {
        let want = c.query(plain).unwrap_or_else(|e| panic!("`{plain}`: {e}"));
        assert_eq!(want.len(), 1, "the fixture: `{plain}` answered {want:?}");
        assert_eq!(
            c.query(hinted).unwrap_or_else(|e| panic!("a hint whose label its WHERE gives was refused: `{hinted}`: {e}")),
            want,
            "`{hinted}` answered otherwise than the same read without its hint"
        );
    }
    let q = "MATCH (t) USING INDEX t:Heather(missing) WHERE t:Heather AND t.missing = 1 RETURN t";
    let refused = c.query(q).expect_err(q).to_string();
    assert!(
        refused.contains("Neo.ClientError.Schema.IndexNotFound") && refused.contains("USING INDEX t:Heather(missing)"),
        "a hint whose label its WHERE gives, naming no index, was not refused by name for its index: {refused}"
    );
    for q in [
        "MATCH (t) USING INDEX t:Heather(cinderFrost) WHERE t.cinderFrost = 'pending' RETURN t.id",
        "MATCH (t) USING INDEX t:Heather(cinderFrost) WHERE t:Heather OR t.cinderFrost = 'pending' RETURN t.id",
        "MATCH (t) USING INDEX t:Heather(cinderFrost) WHERE NOT t:Heather AND t.cinderFrost = 'x' RETURN t.id",
        "MATCH (t), (u) USING INDEX t:Heather(cinderFrost) WHERE u:Heather AND t.cinderFrost = 'x' RETURN t.id",
        "MATCH (t) USING INDEX t:Heather(cinderFrost) RETURN t.id",
    ] {
        let refused = c.query(q).expect_err(q).to_string();
        assert!(
            refused.contains("Neo.ClientError.Statement.SyntaxError")
                && refused.contains("USING INDEX t:Heather(cinderFrost)"),
            "a hint whose label neither its pattern nor its WHERE's top gives was not refused by name: `{q}`: {refused}"
        );
    }
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}

/// A key manager in another process, simulated: the keystore's custodian
/// under a name of its own, saying an unwrap is a round trip, so a
/// statement resolves its realm's keys at its start.
struct Remote(engram_crypto::LocalCustodian);

impl engram_crypto::Custodian for Remote {
    fn name(&self) -> &str {
        "remote:hints"
    }
    fn root_epoch(&self) -> u32 {
        self.0.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(
        &self,
        id: engram_crypto::KeyId,
        m: &engram_crypto::KeyMaterial,
    ) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
        let mut w = self.0.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(
        &self,
        id: engram_crypto::KeyId,
        w: &engram_crypto::WrappedKey,
    ) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
        self.0.unwrap(id, w)
    }
}

/// A HINTED READ WHOSE KEYS ARE UNAVAILABLE IS REFUSED BY REFERENCE OVER
/// TLS, AS AN UNHINTED ONE IS (L-2124's re-review). A statement's planner
/// hints are looked up before it runs, under its key view, whose keys are
/// resolved first: the lookup's refusal was answered as `ExecutionFailed`,
/// which no driver retries, with the key manager's own answer in its
/// message. A client's index-hinted reads would have been told the
/// custodian's error during an outage and never retried. Here realm
/// 1's keys are at a key manager the store reaches through a key table that
/// goes offline once the ring has given the realm's keys up: the hinted read
/// is refused as `DatabaseUnavailable`, by reference alone, and answered
/// once the table is back.
#[test]
fn a_hinted_read_whose_keys_are_unavailable_is_refused_by_reference_alone() {
    use engram_crypto::{Custodian, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    let dir = std::env::temp_dir().join(format!("engram-hint-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir");
    let rng = std::sync::Arc::new(SystemKeyRng::new());
    let table = std::sync::Arc::new(MemoryKeyTable::new());
    let ring = std::sync::Arc::new(KeyRing::new(
        std::sync::Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        std::sync::Arc::clone(&table) as std::sync::Arc<dyn KeyTable>,
        rng.clone(),
        KeyRingConfig::default(),
    ));
    let remote = std::sync::Arc::new(Remote(LocalCustodian::new(vec![(1, [8; 32])], rng)));
    ring.register(std::sync::Arc::clone(&remote) as std::sync::Arc<dyn Custodian>);
    ring.bind_realm(Realm(1), remote as std::sync::Arc<dyn Custodian>);
    let store = Store::with_at_rest(engram_store::AtRest::new(std::sync::Arc::clone(&ring), std::sync::Arc::new(|| 1)));
    let phc = engram_authz::hash_password("pw", &SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = dir.join("wendy.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("a verifier");
    let text = format!(
        "[auth]\nadmin_step_up = false\n\n{}\n\
         [[auth.role]]\nname = \"ones\"\n\
         [[auth.grant]]\nrole = \"ones\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"ones\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"ones\"\naction = \"schema_write\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"file:{}\"\nrealms = [1]\nroles = [\"ones\"]\n",
        pki().tls_section(),
        verifier.display().to_string().replace('\\', "/")
    );
    let cfg = ServerConfig {
        security: Some(std::sync::Arc::new(SecurityConfig::parse(&text).expect("the test configuration parses"))),
        workers: 2,
        ..ServerConfig::default()
    };
    let host = Host::start(
        move || (store, Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect_with_credentials(addr, "wendy", "pw").expect("connect");
    c.query("CREATE INDEX kept_v FOR (n:Kept) ON (n.v)").expect("the index");
    c.query("CREATE (:Kept {v: 1})").expect("a node");
    let hinted = "MATCH (n:Kept) USING INDEX n:Kept(v) WHERE n.v = 1 RETURN n.v AS v";
    assert_eq!(c.query(hinted).expect("the hinted read"), vec![row(vec![Value::Int(1)])], "the fixture");
    // The ring gives the realm's keys up, and the key table cannot be read.
    ring.evict(Realm(1));
    table.set_offline(true);
    for q in [hinted, "MATCH (n:Kept) USING INDEX n:Kept(v) RETURN count(n) AS n"] {
        let refused = c.query(q).expect_err(q).to_string();
        assert!(
            refused.contains("Neo.TransientError.General.DatabaseUnavailable") && refused.contains("keys unavailable (reference "),
            "`{q}` was not refused as retryable, by reference: {refused}"
        );
        assert!(
            !refused.contains("offline") && !refused.contains("key table"),
            "`{q}` was told the key manager's answer: {refused}"
        );
    }
    table.set_offline(false);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match c.query(hinted) {
            Ok(rows) => {
                assert_eq!(rows, vec![row(vec![Value::Int(1)])], "the hinted read once its keys are back");
                break;
            }
            Err(e) => assert!(std::time::Instant::now() < deadline, "the hinted read was refused once its keys were back: {e}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A PLANNER HINT IN A STATEMENT A CALL RUNS IS LOOKED UP WHERE IT RUNS
/// (L-2124's re-review). The server looked up the hints of the statement it
/// was sent, and not those of a statement text `engram.snapshot.run` runs,
/// which was parsed without them: one naming an index the graph does not
/// hold was answered. Now the call looks them up as it runs the text, on the
/// graph as it stood at the bookmark's point, under the statement's scope:
/// an index declared after the point serves no hint there.
#[test]
fn a_planner_hint_in_a_statement_a_call_runs_is_looked_up_where_it_runs() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query("CREATE INDEX heather_status FOR (t:Heather) ON (t.cinderFrost)").expect("the range index");
    c.query("CREATE (:Heather {id: 't1', cinderFrost: 'pending', owner: 'o'})").expect("a heather");
    let pinned = c.query("CALL engram.snapshot.pin('hinted', 60) YIELD bookmark RETURN bookmark").expect("a pin");
    let bookmark = match pinned.first() {
        Some(Value::List(r)) => r.first().cloned().expect("a bookmark"),
        other => panic!("no bookmark: {other:?}"),
    };
    c.query("CREATE INDEX heather_owner FOR (t:Heather) ON (t.owner)").expect("an index after the point");
    let at_the_point = |c: &mut engram_test_tls::Client, hint: &str| {
        c.query_with(
            "CALL engram.snapshot.run($bm, $q) YIELD value RETURN value.id AS id",
            params(&[
                ("bm", bookmark.clone()),
                ("q", s(&format!("MATCH (t:Heather) {hint} WHERE t.cinderFrost = 'pending' RETURN t.id AS id"))),
            ]),
        )
    };
    assert_eq!(
        at_the_point(&mut c, "USING INDEX t:Heather(cinderFrost)").expect("a hint the point's index serves"),
        vec![row(vec![s("t1")])]
    );
    for (hint, code) in [
        ("USING INDEX t:Heather(missing)", "Neo.ClientError.Schema.IndexNotFound"),
        ("USING INDEX t:Heather(owner)", "Neo.ClientError.Schema.IndexNotFound"),
        ("USING INDEX t:Opal(cinderFrost)", "Neo.ClientError.Statement.SyntaxError"),
    ] {
        let refused = at_the_point(&mut c, hint).expect_err(hint).to_string();
        assert!(refused.contains(code) && refused.contains(hint), "`{hint}` run at a point was not refused by name: {refused}");
    }
    // The index declared after the point serves the hint at the graph as it
    // stands.
    assert_eq!(
        c.query("MATCH (t:Heather) USING INDEX t:Heather(owner) RETURN t.id AS id").expect("the live hint"),
        vec![row(vec![s("t1")])]
    );
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}
