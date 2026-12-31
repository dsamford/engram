//! The pieces `split()` gives.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::cancel::checkpoint;
use crate::eval::EvalError;

/// The pieces of `text` between the places `at` stands. Split at an empty text
/// it is its characters, each whole; an empty text is one empty piece.
///
/// Neo4j splits there between UTF-16 units, so a character past U+FFFF falls
/// into two halves, which are no text and are nothing this engine can hold.
pub(crate) fn pieces<'a>(text: &'a str, at: &'a str) -> impl Iterator<Item = &'a str> {
    let between = (!at.is_empty()).then(|| text.split(at));
    // Between every two characters, and before the first and behind the last.
    let each = at.is_empty().then(|| text.split("").filter(|p| !p.is_empty()));
    let none = (at.is_empty() && text.is_empty()).then_some("");
    between.into_iter().flatten().chain(each.into_iter().flatten()).chain(none)
}

/// Hand `put` the pieces of `text`, which is not empty, between the places any
/// of `separators` stands, as Neo4j finds them (`StringValue.split`):
///
/// - a text that IS one of them is two empty pieces, whatever the others are;
/// - with an empty one among them, each other is taken out of the text, one after
///   another in their order, and what is left falls into its characters: none, if
///   nothing is left;
/// - else the first place where any stands ends a piece, and where two stand at
///   one place the one that comes first in the list, not the longer;
/// - with none at all the text is one piece.
///
/// Each separator is looked for once along the text, and again only from where a
/// piece passed the place it was found at. A stop is heard at each look.
pub(crate) fn between_any(
    text: &str,
    separators: &[&str],
    mut put: impl FnMut(&str) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    if separators.contains(&text) {
        put("")?;
        return put("");
    }
    if separators.iter().any(|s| s.is_empty()) {
        let mut left = text.to_string();
        for s in separators.iter().filter(|s| !s.is_empty()) {
            checkpoint(0)?;
            if left.contains(s) {
                left = left.replace(s, "");
            }
        }
        return pieces(&left, "").filter(|p| !p.is_empty()).try_for_each(put);
    }
    // Where each stands next, the nearest first, and of two at one place the
    // earlier in the list, which `turned` makes the greater. One that stands
    // nowhere more is let go of.
    let turned = |which: usize| separators.len() - 1 - which;
    let mut next = BinaryHeap::new();
    for (which, s) in separators.iter().enumerate() {
        checkpoint(0)?;
        if let Some(at) = text.find(s) {
            next.push((Reverse(at), turned(which)));
        }
    }
    let mut from = 0;
    while let Some((Reverse(at), rank)) = next.pop() {
        checkpoint(0)?;
        let s = separators[turned(rank)];
        if at >= from {
            put(&text[from..at])?;
            from = at + s.len();
        }
        if let Some(again) = text[from..].find(s) {
            next.push((Reverse(from + again), rank));
        }
    }
    put(&text[from..])
}

/// How many pieces [`between_any`] gives; `None` where it was stopped.
pub(crate) fn count_between_any(text: &str, separators: &[&str]) -> Option<usize> {
    let mut n = 0;
    between_any(text, separators, |_| {
        n += 1;
        Ok(())
    })
    .ok()?;
    Some(n)
}
