//! WHICH KINDS OF VALUE a start is sought by, beside the numbers and strings
//! every seek takes.

use engram_cypher::Value;

use crate::{Graph, GraphError};

/// A property a start is fixed by, and the values it may have.
type Fixed = (String, Vec<Value>);

/// Whether `v` is of a kind every seek takes, declared index or none.
pub(crate) fn is_always_sought(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::Float(_) | Value::Str(_))
}

/// Whether an index or a constraint's markers may be asked for `v`.
pub(crate) fn may_be_sought(v: &Value) -> bool {
    is_always_sought(v) || is_keyed_besides(v)
}

/// THE SEEKS A START OF `labels` OFFERS: `always`, those of numbers and strings,
/// as ever and in their order; and after them those of `besides`, whose values
/// are of another kind, which an index declared for them or a uniqueness
/// constraint's markers serve.
///
/// NO BOOLEAN IS PUT BEFORE A NUMBER OR A STRING. A declared key outranks an
/// undeclared one, and a boolean's may name half the label: beside others none
/// of which is declared it is left to the row's test. `{id: 7, done: true}` with
/// `done` alone declared keeps its seek of `id`.
pub(crate) fn offered(graph: &Graph, labels: &[String], mut always: Vec<Fixed>, besides: Vec<Fixed>) -> Result<Vec<Fixed>, GraphError> {
    if besides.is_empty() {
        return Ok(always);
    }
    let single: Vec<&str> = always.iter().chain(&besides).filter(|(_, vs)| vs.len() == 1).map(|(k, _)| k.as_str()).collect();
    let marked = graph.marker_constraint_for(labels, &single)?.map_or_else(Vec::new, |c| c.props);
    let mut none_outranked = always.is_empty();
    for (key, _) in &always {
        none_outranked = none_outranked || graph.declared_scope_for(labels, key)?.is_some();
    }
    for (key, values) in besides {
        let may_outrank = none_outranked || !values.iter().any(|v| matches!(v, Value::Bool(_)));
        let served = marked.contains(&key)
            || (values.len() > 1 && graph.marker_constraint_for(labels, &[key.as_str()])?.is_some())
            || (may_outrank && graph.declared_scope_for(labels, &key)?.is_some());
        if served {
            always.push((key, values));
        }
    }
    Ok(always)
}

/// Whether a start of `labels` fixed by `key` alone is sought by `v`.
pub(crate) fn is_sought(graph: &Graph, labels: &[String], key: &str, v: &Value) -> Result<bool, GraphError> {
    if is_always_sought(v) || !is_keyed_besides(v) {
        return Ok(is_always_sought(v));
    }
    Ok(!offered(graph, labels, Vec::new(), vec![(key.to_string(), vec![v.clone()])])?.is_empty())
}

/// Whether `v` is a date, a time or a datetime.
pub(crate) fn is_a_time(v: &Value) -> bool {
    matches!(
        v,
        Value::Date(_) | Value::Time { .. } | Value::LocalTime(_) | Value::DateTime { .. } | Value::LocalDateTime { .. }
    )
}

/// Whether `v` is of a kind, neither a number nor a string, that an index files
/// under a key of its own: a time, or what has `=` and no order.
pub(crate) fn is_keyed_besides(v: &Value) -> bool {
    is_a_time(v) || crate::unordered_key::has_no_order(v)
}

/// Whether `v` equals no property there is or will be: a null, and what no
/// property can hold.
pub(crate) fn equals_no_property(v: &Value) -> bool {
    matches!(
        v,
        Value::Null | Value::Node { .. } | Value::Rel { .. } | Value::Path(_) | Value::Peer { .. } | Value::Map(_)
    )
}
