//! What a list sought by a constraint's markers does with a value they have
//! no form for (ledger L-2670), asked of the seek itself: the statements'
//! candidates leave such a list out before it, so no statement shows it.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::interp::marker_seek_each;
use crate::{Graph, run_stmt};

/// A list with a sparse vector, which a node can hold as its key and the
/// markers do not encode, keeps the caller's seek: taken to own nothing, its
/// node would be missing from the answer. A null and a NaN equal nothing and
/// own nothing, and the keys beside them are sought.
#[test]
fn a_list_with_a_value_the_markers_do_not_encode_keeps_the_callers_seek() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let run = |q: &str| {
        run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
    };
    run("CREATE CONSTRAINT l_k FOR (e:L) REQUIRE e.k IS UNIQUE");
    run("CREATE (:L {k: 'a'}), (:L {k: 'b'}), (:L {k: engram.sparse([1, 5], [0.5, 1.5])})");
    let sparse = run("RETURN engram.sparse([1, 5], [0.5, 1.5])").remove(0).remove(0);
    let sought = |vs: Vec<Value>| {
        marker_seek_each(&g, &["L".to_string()], &[("k".to_string(), vs)], usize::MAX, false)
            .expect("the seek")
            .map(|(_, _, ids)| ids.len())
    };
    let (a, b) = (Value::Str("a".into()), Value::Str("b".into()));
    assert_eq!(sought(vec![a.clone(), b.clone()]), Some(2), "the premise: a list is sought by the markers");
    assert_eq!(sought(vec![a.clone(), Value::Null, Value::Float(f64::NAN), b.clone()]), Some(2), "a null and a NaN");
    assert_eq!(sought(vec![a, sparse, b]), None, "a value with no marker form was taken to own nothing");
}
