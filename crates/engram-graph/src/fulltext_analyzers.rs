//! Which analyzer a full-text index and a question of it are read by
//! ([`engram_store::fulltext::analyzers`]), and the list of them,
//! `db.index.fulltext.listAvailableAnalyzers`.
//!
//! An index names one when it is declared, its row in the catalogue holds the
//! name, and everything that reads its documents goes by the row: the build,
//! the catch-up, a transaction's own writes laid over it, and the scan that
//! answers where the index can't. Its place in the cache is the analyzer's
//! too ([`term_key`]): an index dropped and declared again by another
//! analyzer is never answered from its predecessor's words.
//!
//! A question's `{analyzer: ..}` is for its own text alone. The documents'
//! words stay what the index made them, so one that names another finds what
//! the two have in common.

use std::collections::BTreeMap;
use std::ops::Deref;

use engram_cypher::Value;
use engram_cypher::ast::Expr;
use engram_store::fulltext::analyzers::{Analyzer, NAMES, ReadBy};

use crate::interp::Row;
use crate::procbind::{Binding, ProcRow, emit_procedure_rows};
use crate::schema::{FulltextWindow, IndexDef};
use crate::{Graph, RunError, TermKey};

/// The properties an index covers, and the analyzer their texts are read by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Covered {
    props: Vec<String>,
    analyzer: Analyzer,
}

impl Deref for Covered {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.props
    }
}

/// The place of an index in its cache: its name, the labels or types and the
/// properties it is over, and its analyzer.
pub(crate) fn term_key(index: &str, names: &[String], props: &[String], analyzer: Analyzer) -> TermKey {
    (index.to_string(), names.to_vec(), Covered { props: props.to_vec(), analyzer })
}

/// The names there are, for a refusal.
pub(crate) fn names() -> String {
    NAMES.map(|n| n.name).join(", ")
}

impl FulltextWindow {
    /// The analyzers of a question of an index whose own is `documents`.
    pub(crate) fn read_by(self, documents: Analyzer) -> ReadBy {
        ReadBy { documents, question: self.analyzer.unwrap_or(documents) }
    }

    /// The analyzer a question of `def` is read by, before it is known to be
    /// a full-text index: of anything else it is refused later, and by name.
    pub(crate) fn asks_by(self, def: Option<&IndexDef>) -> Analyzer {
        let documents = match def {
            Some(IndexDef::Fulltext { analyzer, .. }) => *analyzer,
            _ => Analyzer::default(),
        };
        self.read_by(documents).question
    }
}

/// The analyzer a question's option `analyzer` names.
pub(crate) fn of_option(value: &Value) -> Result<Analyzer, RunError> {
    let Value::Str(name) = value else {
        return Err(RunError::Semantic(format!(
            "fulltext option `analyzer` must be the name of an analyzer, got {}",
            value.type_name()
        )));
    };
    Analyzer::named(name).ok_or_else(|| {
        RunError::Unsupported(format!("the fulltext analyzer `{name}` (the analyzers there are: {})", names()))
    })
}

/// `CALL db.index.fulltext.listAvailableAnalyzers() YIELD analyzer,
/// description, stopwords`: the same for every graph, and nothing of any.
pub(crate) fn list(
    graph: &Graph,
    bindings: &[Binding],
    where_: Option<&Expr>,
    rows: &[Row],
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    emit_procedure_rows(graph, rows, bindings, where_, params, |_| {
        let row = |n: &engram_store::fulltext::analyzers::Named| {
            let stopwords: Vec<Value> = n.analyzer.stop_words().iter().map(|w| Value::Str((*w).to_string())).collect();
            ProcRow(vec![
                ("analyzer", Value::Str(n.name.to_string())),
                ("description", Value::Str(n.says.to_string())),
                ("stopwords", Value::List(stopwords.into())),
            ])
        };
        Ok(NAMES.iter().map(row).collect())
    })
}
