//! The one place the read path makes a node or relationship value (security
//! milestone §4.5, step 9).
//!
//! A `Value::Node` carries its whole property map, so authorization that
//! looked only at `n.salary` in the statement would miss `RETURN n`,
//! `properties(n)`, `n {.*}`, a node inside a path or a list, and every node a
//! planner builds as a stand-in. Every construction therefore comes here, and
//! a property the running statement may not read is dropped on the way out —
//! absent, as if the node had none. `cargo xtask hygiene` refuses a
//! `Value::Node { … }` or `Value::Rel { … }` built anywhere else in this crate,
//! so a new planner cannot route around it.
//!
//! With no restriction in force the cost is one thread-local flag read per
//! value: the property map passes through untouched.

use std::collections::BTreeMap;

use engram_cypher::Value;

/// A node value, as the running statement may see it.
pub(crate) fn node(id: u64, labels: Vec<String>, props: BTreeMap<String, Value>) -> Value {
    Value::Node {
        id,
        labels,
        props: crate::access::strip(props),
    }
}

/// A relationship value, as the running statement may see it.
pub(crate) fn rel(id: u64, src: u64, dst: u64, rel_type: String, props: BTreeMap<String, Value>) -> Value {
    Value::Rel {
        id,
        src,
        dst,
        rel_type,
        props: crate::access::strip(props),
    }
}
