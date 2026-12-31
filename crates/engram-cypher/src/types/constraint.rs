//! The type a constraint asks of a property: `REQUIRE n.x IS :: T`.
//!
//! The grammar is a type predicate's (`parse_type`); what may stand in a constraint is less. It is one of the
//! kinds a property can hold (BOOLEAN, STRING, INTEGER, FLOAT, the five temporal ones, DURATION, POINT), a list of one of
//! them that holds no null (`LIST<INTEGER NOT NULL>`), or a union of these. Everything else is refused by name.
//!
//! One type has one text, whatever order and synonyms it was written in, so two constraints that ask the same are equal:
//! a union's members stand once each, in Neo4j's order (`place`).

use super::{Base, Member, TypeSpec, VECTOR};
use crate::value::Value;

/// A type a constraint asks for, in its one form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyType {
    spec: TypeSpec,
}

impl PropertyType {
    /// `spec` as a constraint asks for it, or a sentence that says why none does.
    pub fn of(spec: TypeSpec) -> Result<PropertyType, String> {
        let mut members = spec.members;
        for m in &members {
            may_be_asked(m)?;
        }
        members.sort_by_key(|m| place(&m.base));
        members.dedup();
        Ok(PropertyType { spec: TypeSpec { members } })
    }

    /// The type a text names: [`PropertyType::text`]'s, or any the grammar reads and a constraint takes, its members in
    /// any order.
    pub fn from_text(text: &str) -> Result<PropertyType, String> {
        PropertyType::of(TypeSpec::from_text(text)?)
    }

    /// The type's one text, which [`PropertyType::from_text`] reads back as this type.
    pub fn text(&self) -> String {
        self.spec.canonical()
    }

    /// Whether a property of this value meets the constraint. A null, which is a missing property, meets every type; an
    /// empty list meets every list's.
    pub fn admits(&self, v: &Value) -> bool {
        self.spec.admits(v)
    }

    /// What the type owns, each allocation counted by `alloc`.
    pub(crate) fn owned(&self, alloc: fn(usize) -> usize) -> usize {
        owned(&self.spec, alloc)
    }
}

fn owned(spec: &TypeSpec, alloc: fn(usize) -> usize) -> usize {
    let lists = spec.members.iter().map(|m| match &m.base {
        Base::List(inner) => alloc(size_of::<TypeSpec>()) + owned(inner, alloc),
        _ => 0,
    });
    alloc(spec.members.capacity() * size_of::<Member>()) + lists.sum::<usize>()
}

/// Where a member stands in a union, as Neo4j sorts one (`TypeRepresentation.Ordering`): the single values from BOOLEAN to
/// POINT by their rank, and behind them the lists by what they hold. `SHOW CONSTRAINTS` and every message write it so.
fn place(base: &Base) -> (bool, u8) {
    match base {
        Base::Kind(rank, _) => (false, *rank),
        Base::List(inner) => (true, inner.members.first().map_or(0, |m| place(&m.base).1)),
        _ => (false, 0),
    }
}

/// Whether a constraint may ask for `m`, or a sentence that says why it may not.
fn may_be_asked(m: &Member) -> Result<(), String> {
    if m.not_null {
        return Err("A type is asked for without NOT NULL: a missing property meets every type, and `IS NOT NULL`, a \
                    constraint of its own, requires one."
            .into());
    }
    if is_scalar(&m.base) {
        return Ok(());
    }
    if m.base == VECTOR {
        return Err("A vector is held to `LIST<FLOAT NOT NULL>`, or to `LIST<INTEGER NOT NULL>` where its coordinates are \
                    integers."
            .into());
    }
    let Base::List(inner) = &m.base else {
        return Err(format!("No property is held to {}.", name(&m.base)));
    };
    match inner.members.as_slice() {
        [one] if matches!(one.base, Base::List(_)) => Err("A list in a property holds no lists.".into()),
        [one] if !is_scalar(&one.base) => Err(format!("No list in a property is held to {}.", name(&one.base))),
        [one] if !one.not_null => Err(format!(
            "A list in a property holds no null: write `LIST<{} NOT NULL>`.",
            name(&one.base)
        )),
        [_] => Ok(()),
        _ => Err("A list is held to one type: a union stands around lists, never in one (`LIST<INTEGER NOT NULL> | \
                  LIST<FLOAT NOT NULL>`)."
            .into()),
    }
}

/// A kind that is one value and can be a property's: BOOLEAN to POINT, in `valueType()`'s order.
fn is_scalar(base: &Base) -> bool {
    matches!(base, Base::Kind(1..=11, _))
}

/// A type's name in a refusal.
fn name(base: &Base) -> &'static str {
    match base {
        Base::Any => "ANY",
        Base::Nothing => "NOTHING",
        Base::Null => "NULL",
        Base::Kind(_, name) => name,
        Base::PropertyValue => "PROPERTY VALUE",
        Base::List(_) => "LIST",
    }
}
