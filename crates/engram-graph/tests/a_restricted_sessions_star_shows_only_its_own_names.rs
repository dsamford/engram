//! A restricted session's `*` shows the statement's own names and no name the
//! engine gave its patterns.
//!
//! A session whose rows are restricted has every anonymous node, relationship
//! and path of its statement named by the engine (`access.rs`, a NUL-led
//! `node<n>`, `rel<n>` or `path<n>`), so each can be held to what the session
//! may see. Those names are the engine's, never columns: a `*` expands to the
//! names the statement bound. Each shape here runs under a restricted scope
//! and unrestricted, and the columns must be the same, with none led by a NUL,
//! whichever projector answers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::parse_any;
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for n in 0..80 {
        let q = format!("CREATE (:P {{n: {n}}})-[:R]->(:Q {{n: {n}}})");
        let stmt = parse_any(&q).expect("parse");
        run_stmt(&g, &stmt, BTreeMap::new()).expect("create");
    }
    let stmt = parse_any("CREATE (:P:Secret {n: 999})-[:R]->(:Q {n: 999})").expect("parse");
    run_stmt(&g, &stmt, BTreeMap::new()).expect("create");
    g
}

/// The columns and the row count of `src` under `scope`, and the interpreter's
/// counters, for a failure to name the road that answered.
fn columns(g: &Graph, scope: Option<&Arc<AccessScope>>, src: &str) -> (Vec<String>, usize, String) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| with_access(scope.cloned(), || run_stmt(g, &stmt, BTreeMap::new())));
    let r = r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
    let roads: Vec<String> =
        c.iter().filter(|(k, n)| **n > 0 && k.starts_with("interp.")).map(|(k, n)| format!("{k}: {n}")).collect();
    (r.columns.clone(), r.rows.len(), roads.join("; "))
}

#[test]
fn a_restricted_sessions_star_shows_only_the_statements_own_names() {
    let g = graph();
    let restricted = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect::<BTreeSet<_>>() },
        ..AccessScope::default()
    });
    for (src, want) in [
        ("MATCH (a:P)-[:R]->(:Q) RETURN *", &["a"][..]),
        ("MATCH (a:P)-[:R]->(:Q) RETURN * ORDER BY a.n LIMIT 3", &["a"]),
        ("MATCH (a:P)-[:R]->(:Q) WITH * RETURN *", &["a"]),
        ("MATCH (a:P)-[:R]->(:Q) WITH * ORDER BY a.n DESC LIMIT 5 RETURN *", &["a"]),
        ("MATCH (a:P)-[:R]->(b) RETURN *, b.n AS m", &["a", "b", "m"]),
        ("MATCH (a:P)-[:R*1..2]->(:Q) RETURN *", &["a"]),
        ("MATCH (a:P) MATCH (a)-[:R]->() RETURN DISTINCT *", &["a"]),
        ("MATCH (a:P)-[:R]->(:Q) WHERE a.n < 40 RETURN * LIMIT 10", &["a"]),
    ] {
        let (open, open_rows, open_roads) = columns(&g, None, src);
        let (held, held_rows, held_roads) = columns(&g, Some(&restricted), src);
        assert_eq!(open, want, "an unrestricted `{src}` ({open_roads})");
        assert_eq!(
            held, want,
            "a restricted session's `{src}` answered other columns than its own names ({held_roads})"
        );
        assert!(held_rows > 0, "`{src}`: the restricted session saw no row ({held_roads})");
        assert!(held_rows <= open_rows, "`{src}`: the restricted session saw more rows ({held_rows} > {open_rows})");
    }
}
