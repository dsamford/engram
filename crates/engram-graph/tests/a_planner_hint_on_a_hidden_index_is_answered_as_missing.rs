//! A planner hint held to the session's scope (ledger L-2124, remediation
//! plan M8). A hint naming an index the graph does not hold is refused by
//! name, as Neo4j refuses it; one naming an index on a label, a relationship
//! type or a property the session's scope hides is refused alike, so the
//! hint tells the session nothing `SHOW INDEXES` would not. The visibility is
//! judged in the dimension the hinted variable is in, a node's labels or a
//! relationship's types, as `SHOW INDEXES` judges an index: judged in both, a
//! scope hiding a label alone answered a hint on that label whenever the
//! index existed, and the session learned which indexes and constraints a
//! label it may not see carries.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{IndexHint, parse_any};
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

/// The indexes and constraints of `show_indexes_names_nothing_the_session_cannot_see`,
/// over what every session sees and over the `Secret` label, the `COVERT`
/// type and the `salary` property one of the scopes below hides.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for ddl in [
        "CREATE INDEX ix_person_name FOR (n:Person) ON (n.name)",
        "CREATE INDEX ix_secret_code FOR (n:Secret) ON (n.code)",
        "CREATE INDEX ix_person_salary FOR (n:Person) ON (n.salary)",
        "CREATE INDEX ix_knows_since FOR ()-[r:KNOWS]-() ON (r.since)",
        "CREATE INDEX ix_covert_since FOR ()-[r:COVERT]-() ON (r.since)",
        "CREATE TRIGRAM INDEX ix_tri_secret FOR (n:Secret) ON (n.note)",
        "CREATE CONSTRAINT c_secret_id FOR (n:Secret) REQUIRE n.id IS UNIQUE",
    ] {
        let stmt = parse_any(ddl).unwrap_or_else(|e| panic!("parse `{ddl}`: {e}"));
        run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{ddl}`: {e}"));
    }
    g
}

/// The hints `src` carries.
fn hints(src: &str) -> Vec<IndexHint> {
    let hints = engram_cypher::index_hints(src);
    assert!(!hints.is_empty(), "`{src}` carries no index hint");
    hints
}

/// Whether the graph answers the hints of `src` under `scope`: `true` when it
/// holds, and the scope may see, every index they name.
fn served(g: &Graph, scope: Option<&Arc<AccessScope>>, src: &str) -> bool {
    let hints = hints(src);
    with_access(scope.cloned(), || g.index_hint_unserved(&hints, scope.map(|s| &**s)))
        .unwrap_or_else(|e| panic!("`{src}`: {e}"))
        .is_none()
}

const SECRET_CODE: &str = "MATCH (n:Secret) USING INDEX n:Secret(code) RETURN n";
const SECRET_OTHER: &str = "MATCH (n:Secret) USING INDEX n:Secret(other) RETURN n";
const SECRET_ID: &str = "MATCH (n:Secret) USING INDEX n:Secret(id) RETURN n";
const SECRET_NOTE: &str = "MATCH (n:Secret) USING TEXT INDEX n:Secret(note) RETURN n";
const PERSON_NAME: &str = "MATCH (n:Person) USING INDEX n:Person(name) RETURN n";
const PERSON_SALARY: &str = "MATCH (n:Person) USING INDEX n:Person(salary) RETURN n";
const KNOWS_SINCE: &str = "MATCH ()-[r:KNOWS]->() USING INDEX r:KNOWS(since) RETURN r";
const COVERT_SINCE: &str = "MATCH ()-[r:COVERT]->() USING INDEX r:COVERT(since) RETURN r";

/// A HINT ON A LABEL, TYPE OR PROPERTY THE SCOPE HIDES IS ANSWERED AS ONE
/// NAMING NO INDEX, whether or not the index exists. The scope is the one
/// `SHOW INDEXES` is tested with: it hides the `Secret` label and the
/// `COVERT` type and denies `salary`, so it restricts labels and types
/// both, each by a name the other does not hide. Judged in both dimensions,
/// a hint on `Secret` passed as a type the scope does not hide, and was
/// answered when `ix_secret_code` existed and refused when nothing did.
#[test]
fn a_hint_on_what_the_scope_hides_is_refused_as_one_naming_no_index() {
    let g = graph();
    let open = Arc::new(AccessScope::unrestricted());
    let denied = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility { only: None, hidden: set(&["COVERT"]) },
        denied_props: set(&["salary"]),
    });
    // Unscoped, and unrestricted: every index held is answered, and the one
    // that is not held refused.
    for scope in [None, Some(&open)] {
        for src in [SECRET_CODE, SECRET_ID, SECRET_NOTE, PERSON_NAME, PERSON_SALARY, KNOWS_SINCE, COVERT_SINCE] {
            assert!(served(&g, scope, src), "`{src}` was refused under {scope:?}, which hides nothing");
        }
        assert!(!served(&g, scope, SECRET_OTHER), "`{SECRET_OTHER}` names no index, and was answered");
    }
    // The scope that hides: what it hides is refused exactly as what is
    // missing is, and what it shows is answered.
    for src in [SECRET_CODE, SECRET_OTHER, SECRET_ID, SECRET_NOTE, PERSON_SALARY, COVERT_SINCE] {
        assert!(
            !served(&g, Some(&denied), src),
            "`{src}` names what the scope hides, and was answered: the hint told the session the index exists"
        );
    }
    for src in [PERSON_NAME, KNOWS_SINCE] {
        assert!(served(&g, Some(&denied), src), "`{src}` names what the scope shows, and was refused");
    }
}

/// A SCOPE THAT HIDES A LABEL ALONE hides that label's indexes from a hint:
/// its types are unrestricted, and a label is not a type.
#[test]
fn a_scope_hiding_a_label_alone_hides_its_indexes_from_a_hint() {
    let g = graph();
    let labels_only = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        ..AccessScope::default()
    });
    for src in [SECRET_CODE, SECRET_OTHER, SECRET_ID, SECRET_NOTE] {
        assert!(!served(&g, Some(&labels_only), src), "`{src}` names a hidden label's index, and was answered");
    }
    for src in [PERSON_NAME, PERSON_SALARY, KNOWS_SINCE, COVERT_SINCE] {
        assert!(served(&g, Some(&labels_only), src), "`{src}` names what the scope shows, and was refused");
    }
    let types_only = Arc::new(AccessScope {
        types: Visibility { only: None, hidden: set(&["COVERT"]) },
        ..AccessScope::default()
    });
    assert!(!served(&g, Some(&types_only), COVERT_SINCE), "a hidden type's index was answered");
    for src in [SECRET_CODE, SECRET_ID, PERSON_NAME, KNOWS_SINCE] {
        assert!(served(&g, Some(&types_only), src), "`{src}` names what the scope shows, and was refused");
    }
}

/// A HINT IS ANSWERED ONLY BY AN INDEX ON ITS OWN POPULATION: a node's hint
/// by a node index or constraint, a relationship's by a relationship's. A
/// relationship type spelt like a label, or a label like a type, names no
/// index the graph holds.
#[test]
fn a_hint_is_answered_only_by_an_index_on_its_variables_own_population() {
    let g = graph();
    for src in [
        "MATCH ()-[r:Person]->() USING INDEX r:Person(name) RETURN r",
        "MATCH ()-[r:Secret]->() USING INDEX r:Secret(id) RETURN r",
        "MATCH (n:KNOWS) USING INDEX n:KNOWS(since) RETURN n",
    ] {
        assert!(!served(&g, None, src), "`{src}` was answered by an index on the other population");
    }
}
