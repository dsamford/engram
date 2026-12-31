//! What may recur in one path of a `MATCH` ([`PathMode`]).

use super::{PathMatch, PathStep};

/// What may stand twice in one path of a [`super::MatchPaths`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PathMode {
    /// A relationship once, a node as often as it is met: what every `MATCH` does that
    /// says nothing else. Among the paths of the `MATCH` a relationship stands once too.
    #[default]
    Trail,
    /// A node once, and so a relationship; among the paths of the `MATCH` a relationship
    /// once.
    Acyclic,
    /// Anything, any number of times, in the path and among the paths: `REPEATABLE
    /// ELEMENTS`. Every repetition of such a path has an upper bound, without which its
    /// walks have no end ([`PathMatch::is_bounded`]).
    Walk,
}

impl PathMode {
    /// Its word in a statement.
    pub fn word(self) -> &'static str {
        match self {
            PathMode::Trail => "TRAIL",
            PathMode::Acyclic => "ACYCLIC",
            PathMode::Walk => "WALK",
        }
    }
}

impl PathMatch {
    /// Whether each repetition of it has an upper bound.
    pub fn is_bounded(&self) -> bool {
        self.steps.iter().all(|(step, _)| match step {
            PathStep::Hop(r) => r.length.is_none_or(|l| l.max.is_some()),
            PathStep::Group(g) => g.max.is_some(),
        })
    }
}
