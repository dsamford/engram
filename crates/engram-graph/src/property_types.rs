//! Property type constraints: `REQUIRE n.x IS :: T`.
//!
//! What such a constraint asks of an entity ([`broken_by`]), what a refusal of
//! it says, and the row it is stored as. When it is asked is every required
//! property's: of what a transaction leaves, at its commit (`owed_at_commit`),
//! and at once with no transaction and in the build of the constraint.
//!
//! THE ROW IS ONE 0.3.1 READS, AND KEEPS THE RULE BY. It is a required
//! property's over TWO properties, the second the rule itself in words
//! ([`stored_props`]). No node has a property of that name, so 0.3.1 refuses
//! every write that could break the rule, saying why, and lists and drops it.
//! A row of a kind it does not know would refuse it every write of the graph,
//! and one it does not look at would be a rule silently gone.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::Value;
use engram_cypher::stmt::ConstraintKind;
use engram_cypher::types::constraint::PropertyType;
use engram_observe::sometimes;

use crate::GraphError;
use crate::schema::{ConstraintDef, REFUSED};

/// What stands before the type in the row's second property.
const OPENS: &str = "IS :: ";
/// What stands behind it: read by whoever meets the row in 0.3.1.
const CLOSES: &str = " (needs engram 0.3.2 or newer)";

/// The properties `def` is stored with: its own, and for a type rule the type
/// as one more.
pub(crate) fn stored_props(def: &ConstraintDef) -> Vec<String> {
    let mut props = def.props.clone();
    props.extend(def.of_type.as_ref().map(|t| format!("{OPENS}{}{CLOSES}", t.text())));
    props
}

/// What a row of `kind` over `props` declares: a type rule where it is one,
/// whose type is then taken out of `props`. A type this version does not read
/// is a later one's, and the row stays what it says: two required properties.
pub(crate) fn read_back(kind: ConstraintKind, props: &mut Vec<String>) -> (ConstraintKind, Option<PropertyType>) {
    let asked = match (kind, props.as_slice()) {
        (ConstraintKind::NotNull, [_, rule]) => rule
            .strip_prefix(OPENS)
            .and_then(|r| r.strip_suffix(CLOSES))
            .and_then(|text| PropertyType::from_text(text).ok()),
        _ => None,
    };
    if asked.is_none() {
        return (kind, None);
    }
    props.truncate(1);
    (ConstraintKind::Typed, asked)
}

/// Refuse a declaration that is no whole rule: a type rule asks one property
/// for a type, and no other kind names one. The grammar writes none, so this
/// is a caller's that built the command itself.
pub(crate) fn whole(kind: ConstraintKind, props: &[String], of_type: Option<&PropertyType>) -> Result<(), GraphError> {
    let typed = kind == ConstraintKind::Typed;
    if typed != of_type.is_some() || (typed && props.len() != 1) {
        return Err(GraphError::SchemaConflict(
            "a property type constraint asks one property for a type, and no other constraint names one".into(),
        ));
    }
    Ok(())
}

/// Whether an entity of `def`'s population holding `props` holds a value of a
/// type `def` does not allow. A missing property meets every type.
pub(crate) fn broken_by(def: &ConstraintDef, props: &BTreeMap<String, Value>) -> bool {
    def.of_type
        .as_ref()
        .is_some_and(|t| def.props.iter().any(|p| props.get(p).is_some_and(|v| !meets(t, v))))
}

/// Whether a property given `v` is of type `t`, as the store will hold it.
///
/// A vector is judged as the list of its coordinates: floats of either width
/// are FLOAT, integers of any are INTEGER. Neo4j 5.26 stores what
/// `db.create.setNodeVectorProperty` is given as an array of 32-bit floats,
/// which meets `LIST<FLOAT NOT NULL>`. What `x IS :: T` answers of a vector is
/// another question: there it is a VECTOR and no list.
fn meets(t: &PropertyType, v: &Value) -> bool {
    if let Value::Vector(x) = v {
        let one = if x.is_integer() { Value::Int(0) } else { Value::Float(0.0) };
        return t.admits(&Value::List(Arc::new(vec![one])));
    }
    t.admits(v) || (stored_as_floats(v) && t.admits(&Value::List(Arc::new(vec![Value::Float(0.0)]))))
}

/// Whether `v` is a list of integers and floats, which is stored as one of
/// floats (`encode_prop`): a write that makes an entity asks before it is
/// stored, and is told what a write to one that stands is.
fn stored_as_floats(v: &Value) -> bool {
    let Value::List(items) = v else {
        return false;
    };
    items.iter().all(|x| matches!(x, Value::Int(_) | Value::Float(_)))
        && items.iter().any(|x| matches!(x, Value::Float(_)))
}

/// A write refused for a value of the wrong type: the type asked for, and
/// never the value, its type or the entity. A session `SHOW CONSTRAINTS`
/// leaves the constraint out for is told no more than of any other.
pub(crate) fn wrong_type(def: &ConstraintDef) -> GraphError {
    sometimes!("graph.constraint refused", true);
    GraphError::ConstraintViolation(match &def.of_type {
        Some(t) if crate::access::sees_constraint(def) => {
            format!("`{}`.`{}` must be {}", def.label, def.props.join("`, `"), t.text())
        }
        _ => REFUSED.into(),
    })
}

/// Why the constraint `name` is not made over what is there: `what` is the
/// kind of entity, and which one it is, or what it holds, is not said.
pub(crate) fn misfit(what: &str, name: &str, def: &ConstraintDef) -> GraphError {
    GraphError::ConstraintViolation(format!(
        "an existing {what} holds a value of `{}` that `{name}` does not allow",
        def.props.join("`, `")
    ))
}

/// Whether two constraints ask one property for different types.
pub(crate) fn conflict(a: &ConstraintDef, b: &ConstraintDef) -> bool {
    let typed = |c: &ConstraintDef| c.kind == ConstraintKind::Typed;
    typed(a)
        && typed(b)
        && a.on_relationships == b.on_relationships
        && a.label == b.label
        && a.props == b.props
        && a.of_type != b.of_type
}

/// The type `def` asks for, as a message about the constraint ends its schema.
pub(crate) fn in_message(def: &ConstraintDef) -> String {
    def.of_type.as_ref().map_or_else(String::new, |t| format!(", propertyType={}", t.text()))
}

/// The type `def` asks for, as `SHOW CONSTRAINTS` lists it.
pub(crate) fn listed(of_type: Option<&PropertyType>) -> Value {
    of_type.map_or(Value::Null, |t| Value::Str(t.text()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Graph, run_stmt};
    use engram_cypher::{json, parse_any};
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    /// The row a type rule is stored as, field by field: what 0.3.1 reads as two required
    /// properties, with its markers built and nothing building.
    #[test]
    fn a_type_rule_is_stored_as_a_row_an_older_version_keeps_it_by() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let q = "CREATE CONSTRAINT age_type FOR (p:Person) REQUIRE p.age IS :: INTEGER | FLOAT";
        run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new()).expect("declared");
        let rows = g.store.scan_body_prefix(&g.kv, b"con:");
        assert_eq!(rows.len(), 1, "one constraint, one row");
        let text = String::from_utf8(rows[0].1.to_vec()).expect("text");
        let want = "{\"label\":\"Person\",\"props\":[\"age\",\"IS :: INTEGER | FLOAT (needs engram 0.3.2 or newer)\"],\
                    \"kind\":\"notnull\",\"on_rel\":false,\"markers\":true}";
        assert_eq!(
            json::from_json(&text),
            json::from_json(want),
            "the row is not the one an older version keeps the rule by: {text}"
        );
    }

    /// A row whose union stands in another order is the same rule, in its one form.
    #[test]
    fn a_row_in_another_order_reads_back_as_the_one_form() {
        for union in ["INTEGER | FLOAT", "FLOAT | INTEGER"] {
            let mut props = vec!["age".to_string(), format!("{OPENS}{union}{CLOSES}")];
            let (kind, asked) = read_back(ConstraintKind::NotNull, &mut props);
            assert_eq!((kind, props.len()), (ConstraintKind::Typed, 1), "{union}");
            assert_eq!(asked.map(|t| t.text()).as_deref(), Some("INTEGER | FLOAT"), "{union}");
        }
    }

    /// A row this version cannot read a type from asks for what it says, and nothing is lost of it.
    #[test]
    fn a_row_of_a_later_type_stays_two_required_properties() {
        for rule in [
            "IS :: INTEGER (needs engram 9.0.0 or newer)",
            "IS :: TESSERACT (needs engram 0.3.2 or newer)",
            "IS :: LIST<INTEGER> (needs engram 0.3.2 or newer)",
            "place",
        ] {
            let mut props = vec!["age".to_string(), rule.to_string()];
            assert_eq!(read_back(ConstraintKind::NotNull, &mut props), (ConstraintKind::NotNull, None), "{rule}");
            assert_eq!(props, ["age", rule], "a row's property was lost");
        }
        let mut key = vec!["age".to_string(), format!("{OPENS}INTEGER{CLOSES}")];
        assert_eq!(read_back(ConstraintKind::NodeKey, &mut key).0, ConstraintKind::NodeKey);
        assert_eq!(key.len(), 2);
    }
}
