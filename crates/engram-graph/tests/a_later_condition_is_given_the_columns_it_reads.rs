//! A condition asked only of the rows the ones before it left has the columns it reads gathered for those rows, and
//! no other: a long text one condition reads is not copied for the rest.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const GATHERED: &str = "interp.columnar predicate values gathered for a later conjunct";
const BY_BATCHES: &str = "interp.columnar projection predicate evaluated column-at-a-time";

fn ask(g: &Graph, q: &str) -> (Rows, BTreeMap<String, u64>) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &parsed, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows, c)
}

/// Two batches of reeds. `n` is under 1 for one in sixteen, whose `m` is 0 to 7 in turn; `s` is a text.
#[test]
fn each_condition_has_its_own_columns_and_no_other() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ask(
        &g,
        "UNWIND range(0, 8191) AS k CREATE (:Reed {k: k, n: k % 16, m: (k / 16) % 8, \
         s: CASE WHEN k % 3 = 0 THEN 'a quill' ELSE 'some words' END})",
    );
    for (conditions, gathered) in [
        // 512 rows are left for `m`, and 256 of them for `s`.
        ("e.n < 1 AND e.m < 4 AND e.s CONTAINS 'quill'", 512 + 256),
        // A condition of two columns has both, and one that reads none has none.
        ("e.n < 1 AND coalesce(e.m, 0) < size(e.s)", 2 * 512),
        ("e.n < 1 AND true AND e.s CONTAINS 'quill'", 512),
        // One column in two of the conditions is gathered for each.
        ("e.n < 1 AND e.s CONTAINS 'q' AND NOT e.s CONTAINS 'z'", 512 + (0..8_192).filter(|k| k % 48 == 0).count() as u64),
    ] {
        let q = format!("MATCH (e:Reed) WHERE {conditions} RETURN e.k AS k ORDER BY k");
        g.set_columnar_scans(false);
        let (general, _) = ask(&g, &q);
        g.set_columnar_scans(true);
        assert!(!general.is_empty(), "the premise: `{conditions}` finds some");
        // The first asking keeps the columns.
        assert_eq!(ask(&g, &q).0, general, "other rows than the general plan's, asked first: `{conditions}`");
        let (rows, c) = ask(&g, &q);
        assert_eq!(rows, general, "other rows than the general plan's: `{conditions}`");
        assert_eq!(c.get(BY_BATCHES), Some(&1), "the premise: judged by batches: `{conditions}`: {c:?}");
        assert_eq!(c.get(GATHERED), Some(&gathered), "values of columns the condition doesn't read were copied: `{conditions}`");
    }
}
