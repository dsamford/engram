//! Nodes and relationships that are in no graph: those
//! `db.schema.visualization()` answers, one node standing for each label and
//! one relationship for each way a type runs between two of them.
//!
//! # How one is kept from being taken for a stored one
//!
//! It is a [`Value::Peer`], as an entity read from another namespace is, whose
//! source is [`REALM`] and [`NAMESPACE`], where no graph is. So every place that
//! would look an entity up by its id, walk from it or write it refuses it or
//! finds nothing for it, as it does a peer, and none can take it for the entity
//! of its own graph that has its id: a [`Value::Node`] is never what it is. It
//! equals only another made-up one.
//!
//! Its id is negative besides, as Neo4j's are, and no graph's id is. `id()`,
//! `elementId()` and both encodings of a result say it so. In the value it is
//! that number's two's complement, past every id a graph mints.
//!
//! What it carries is all there is of it: its labels or its type, and its
//! properties, which are read off it as off any peer.

use std::collections::BTreeMap;

use crate::{EvalError, GraphHooks, Value};

/// The realm of what is in no graph. It is among those the server keeps for
/// itself, and none of the ones it keeps its own rows or keys under.
pub const REALM: u32 = 0xFFFF_FFFB;

/// The namespace of what is in no graph, kept back as [`REALM`] is.
pub const NAMESPACE: u32 = 0xFFFF_FFFB;

/// How many of its low bits an id is: with its sign, a number every client's
/// arithmetic holds exactly, a double's included.
const ID_BITS: u32 = 52;

/// The id of what `names` name, by those names alone: the same whenever and
/// wherever it is asked, so it says nothing of what else a graph holds. `again`
/// tells two apart whose first ids are one.
pub fn id(names: &[&str], again: u32) -> u64 {
    // FNV-1a, each name closed by a byte no UTF-8 text has, then SplitMix64's
    // finaliser.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut take = |b: u8| {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    };
    for name in names {
        name.bytes().for_each(&mut take);
        take(0xFF);
    }
    again.to_be_bytes().into_iter().for_each(&mut take);
    h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 31;
    // One more, so that it is never zero, and negated.
    ((h & ((1 << ID_BITS) - 1)) + 1).wrapping_neg()
}

/// A made-up node.
pub fn node(id: u64, label: &str, props: BTreeMap<String, Value>) -> Value {
    entity(Value::Node { id, labels: vec![label.to_string()], props })
}

/// A made-up relationship from the made-up node `src` to `dst`.
pub fn relationship(id: u64, src: u64, dst: u64, rel_type: &str, props: BTreeMap<String, Value>) -> Value {
    entity(Value::Rel { id, src, dst, rel_type: rel_type.to_string(), props })
}

fn entity(value: Value) -> Value {
    Value::Peer { realm: REALM, ns: NAMESPACE, value: Box::new(value) }
}

/// The node or relationship `v` carries, where it is a made-up one.
fn of(v: &Value) -> Option<&Value> {
    match v {
        Value::Peer { realm, ns, value } if (*realm, *ns) == (REALM, NAMESPACE) => Some(value.as_ref()),
        _ => None,
    }
}

/// The properties of `v`, where it is a made-up node or relationship.
pub(crate) fn props(v: &Value) -> Option<&BTreeMap<String, Value>> {
    match of(v) {
        Some(Value::Node { props, .. } | Value::Rel { props, .. }) => Some(props),
        _ => None,
    }
}

/// The id a client is told of the entity `id` of namespace `ns`, where it is a
/// made-up one's: negative. `None` for one of a graph, whose id is told as it is.
pub fn signed(ns: Option<u32>, id: u64) -> Option<i64> {
    (ns == Some(NAMESPACE)).then_some(id as i64).filter(|id| *id < 0)
}

/// What `elementId()` says of `value` of namespace `ns`, where it is a made-up
/// one: `n:-<id>` or `r:-<id>`, which no graph writes of its own and none reads.
pub(crate) fn element_id(ns: u32, value: &Value) -> Option<String> {
    let (kind, id) = match value {
        Value::Node { id, .. } => ('n', *id),
        Value::Rel { id, .. } => ('r', *id),
        _ => return None,
    };
    signed(Some(ns), id).map(|id| format!("{kind}:{id}"))
}

/// What function `name` answers of `value` of namespace `ns`, where it is a
/// made-up one and the function is one of those a peer's graph would be needed
/// for; `None` for any other.
pub(crate) fn call(name: &str, ns: u32, value: &Value) -> Result<Option<Value>, EvalError> {
    let (Value::Node { id, .. } | Value::Rel { id, .. }) = value else {
        return Ok(None);
    };
    let Some(id) = signed(Some(ns), *id) else {
        return Ok(None);
    };
    match name {
        "id" => Ok(Some(Value::Int(id))),
        "startnode" | "endnode" => Err(EvalError::GraphDependent(
            "an end of a relationship db.schema.visualization() made up",
        )),
        _ => Ok(None),
    }
}

/// `startNode(r)` or `endNode(r)`, as `name` says, of a made-up relationship
/// `r`: the made-up node, made again by the graph's hooks. `None` for any other
/// value, and without a graph.
///
/// Of its own, not an arm of the evaluator, whose frame is a level's worth of
/// stack.
#[inline(never)]
pub(crate) fn end_of(name: &str, r: Option<&Value>, hooks: Option<&dyn GraphHooks>) -> Result<Option<Value>, EvalError> {
    let (Some(Value::Rel { src, dst, .. }), Some(h)) = (r.and_then(of), hooks) else {
        return Ok(None);
    };
    h.made_up_node(if name == "startnode" { *src } else { *dst }).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_negative_exact_in_a_double_and_its_names_alone() {
        let of_boat = id(&["node", "Boat"], 0);
        assert_eq!(of_boat, id(&["node", "Boat"], 0), "one name, two ids");
        // Where one name ends and the next begins is part of what they name.
        let others = [id(&["node", "Boa", "t"], 0), id(&["node", "Boat"], 1), id(&["node", "Bob"], 0)];
        assert!(!others.contains(&of_boat), "two names, one id: {of_boat} in {others:?}");
        for i in others.into_iter().chain([of_boat]) {
            let told = signed(Some(NAMESPACE), i).expect("a made-up id is told as a negative one");
            assert!((-(1 << 53)..0).contains(&told), "{told}");
            assert_eq!(told as f64 as i64, told, "a double does not hold {told}");
        }
    }

    #[test]
    fn only_a_made_up_one_is_told_as_one() {
        let n = node(id(&["node", "Boat"], 0), "Boat", BTreeMap::new());
        assert!(of(&n).is_some() && props(&n).is_some());
        assert_eq!((signed(None, 7), signed(Some(3), u64::MAX), signed(Some(NAMESPACE), 7)), (None, None, None));
        let Value::Peer { value, .. } = n else { panic!("a made-up node is no peer") };
        assert!(of(&value).is_none(), "a node is taken for a made-up one");
        let read = Value::Peer { realm: 1, ns: 3, value };
        assert!(of(&read).is_none(), "a node of another namespace is taken for a made-up one");
    }
}
