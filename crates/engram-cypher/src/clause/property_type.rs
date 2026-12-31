//! What a constraint asks of a property's type, after `REQUIRE n.x`:
//!
//! ```text
//! IS :: T   |   IS TYPED T   |   :: T
//! ```
//!
//! `T` is read by a type predicate's grammar and held to what a constraint may
//! ask for ([`PropertyType::of`]).

use super::*;
use crate::types::constraint::PropertyType;

impl Parser<'_> {
    /// The type asked of the properties `props`, if one comes next; `None`,
    /// with nothing read, where none does. `is` is whether the word `IS` was
    /// read before it: without it only `::` opens a type. `on_relationships`
    /// is whose property it is, which a refusal names.
    ///
    /// A refusal points at the word that opens the type, or at the type's
    /// first word, never past the type.
    pub(super) fn type_asked_of(
        &mut self,
        props: &[String],
        is: bool,
        on_relationships: bool,
    ) -> Result<Option<PropertyType>, ParseError> {
        let opens = self.at;
        if !(is || self.at_type_colons()) || !self.eat_type_word() {
            return Ok(None);
        }
        if props.len() > 1 {
            self.at = opens;
            return self.refuse("a single property (a type is asked of one property: declare a constraint for each)");
        }
        let first = self.at;
        let spec = self.type_spec()?;
        let of_type = spec.canonical();
        match PropertyType::of(spec) {
            Ok(asked) => Ok(Some(asked)),
            Err(why) => {
                self.at = first;
                Err(ParseError::InvalidPropertyType { on_relationships, of_type, why, at: self.pos() })
            }
        }
    }
}
