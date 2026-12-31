//! The names of constraints and indexes declared without one.
//!
//! A made-up name says what the rule is: a constraint's kind, whether it is
//! over nodes or relationships, the label or type, and every property. So two
//! different rules get two names, but for a node's range index and a text
//! index, whose names join a label and properties that may hold a `_`
//! themselves. A name that another rule holds all the same is never taken for
//! the rule declared (`RuleCatalogue::decide_by_name`): the statement is
//! refused, `IF NOT EXISTS` or not, unless an equivalent rule stands.
//!
//! Only a create is given one. A rule stored under any other name keeps it,
//! and is found by what it is.

use engram_cypher::stmt::ConstraintKind;

use crate::IndexDef;
use crate::schema::NewRule;

/// An unnamed constraint's name: `constraint_unique_node_Person_age`.
pub(crate) fn of_constraint(kind: ConstraintKind, on_relationships: bool, label: &str, props: &[String]) -> String {
    let kind = match kind {
        ConstraintKind::Unique => "unique",
        ConstraintKind::NotNull => "exists",
        ConstraintKind::NodeKey => "key",
        ConstraintKind::Typed => "type",
    };
    let over = if on_relationships { "rel" } else { "node" };
    told_apart(&format!("constraint_{kind}_{over}"), label, props)
}

/// An unnamed range index's name: `range_Person_age` over nodes,
/// `rel_range_KNOWS_since` over relationships.
pub(crate) fn of_range_index(on_relationships: bool, label: &str, props: &[String]) -> String {
    if on_relationships {
        told_apart("rel_range", label, props)
    } else {
        format!("range_{label}_{}", props.join("_"))
    }
}

/// An unnamed point index's name: `point_Shop_at`.
pub(crate) fn of_point_index(label: &str, prop: &str) -> String {
    told_apart("point", label, std::slice::from_ref(&prop.to_string()))
}

/// `prefix`, the label and the properties joined by `_`; and where one of them
/// holds a `_` itself, the length of each after them, so that `(a, b)` and
/// `a_b` are two names.
fn told_apart(prefix: &str, label: &str, props: &[String]) -> String {
    let parts: Vec<&str> = std::iter::once(label).chain(props.iter().map(String::as_str)).collect();
    let mut name = format!("{prefix}_{}", parts.join("_"));
    if parts.iter().any(|p| p.contains('_')) {
        for p in &parts {
            name.push('_');
            name.push_str(&p.len().to_string());
        }
    }
    name
}

/// Whether `name` is the one `rule` is given where its statement writes none.
/// A statement that writes that very name is answered as one that wrote none.
pub(crate) fn is_made_up(name: &str, rule: NewRule<'_>) -> bool {
    match rule {
        NewRule::Constraint(c) => name == of_constraint(c.kind, c.on_relationships, &c.label, &c.props),
        NewRule::Index(IndexDef::Range { label, props, on_relationships }) => {
            name == of_range_index(*on_relationships, label, props)
        }
        // As the parser names one (`CREATE TEXT INDEX`).
        NewRule::Index(IndexDef::Trigram { label, prop }) => name == format!("text_{label}_{prop}"),
        NewRule::Index(IndexDef::Point { label, prop }) => name == of_point_index(label, prop),
        NewRule::Index(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConstraintDef, Graph, GraphError};
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    fn unique(label: &str, prop: &str) -> ConstraintDef {
        ConstraintDef {
            label: label.into(),
            props: vec![prop.into()],
            kind: ConstraintKind::Unique,
            of_type: None,
            on_relationships: false,
        }
    }

    /// A name taken between a create's decision and its row: a made-up one is nothing under `IF NOT
    /// EXISTS` only where the constraint that took it is the one declared.
    #[test]
    fn a_made_up_name_taken_since_the_decision_is_nothing_only_to_its_own_rule() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let (asked, other) = (unique("P", "k"), unique("Q", "z"));
        let made_up = of_constraint(asked.kind, asked.on_relationships, &asked.label, &asked.props);
        for name in [made_up.as_str(), "written"] {
            g.create_constraint_decided(name, false, other.clone(), None).expect("the name is free");
        }
        let met = g.create_constraint_decided(&made_up, true, asked.clone(), None);
        assert!(
            matches!(met, Err(GraphError::SchemaRefused(_))),
            "a made-up name another constraint took was answered as declared: {met:?}"
        );
        g.create_constraint_decided("written", true, asked, None).expect("a written name that is taken is nothing");
        let own = of_constraint(other.kind, other.on_relationships, &other.label, &other.props);
        for if_not_exists in [false, true] {
            g.create_constraint_decided(&own, if_not_exists, other.clone(), None).expect("its own rule");
        }
    }
}
