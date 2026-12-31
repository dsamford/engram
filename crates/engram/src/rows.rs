//! A statement's result: its columns, and its rows.
//!
//! # What "rows" is today, and what the type promises
//!
//! The engine materialises a statement's whole result before it answers —
//! there is no cursor inside it to pull from. [`Rows`] says so plainly
//! ([`Rows::len`] is exact, and the rows are already in memory), and is
//! shaped as if it did not: it borrows its session, and yields
//! `Result<Row, Error>`. That is what a result that is still being produced
//! would need — the session busy until it is finished, and a row that can
//! fail to arrive — so the day the engine streams, this type can stream
//! without a program that uses it changing a line.
//!
//! [`Rows::into_result_set`] gives the whole result as an owned value, for
//! a program that wants to keep it and go on using the session.

use std::marker::PhantomData;
use std::sync::Arc;

use engram_cypher::Value as Engine;

use crate::error::Error;
use crate::value::{Value, ValueRef};

/// One row of a result.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    columns: Arc<[String]>,
    values: Vec<Engine>,
}

impl Row {
    /// How many values the row has: one per column.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether the row has no values (a result with no columns).
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The names of the row's columns, in order.
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    /// The value in column `i`.
    pub fn get(&self, i: usize) -> Option<ValueRef<'_>> {
        self.values.get(i).map(ValueRef::of)
    }

    /// The value in the column named `name`.
    pub fn by_name(&self, name: &str) -> Option<ValueRef<'_>> {
        let i = self.columns.iter().position(|c| c == name)?;
        self.get(i)
    }

    /// The row's values, in column order.
    pub fn values(&self) -> impl ExactSizeIterator<Item = ValueRef<'_>> + '_ {
        self.values.iter().map(ValueRef::of)
    }

    /// The row's values, owned, in column order.
    pub fn into_values(self) -> Vec<Value> {
        self.values.into_iter().map(Value).collect()
    }

    /// The integer in column `i`, if that is what is there.
    pub fn int(&self, i: usize) -> Option<i64> {
        self.get(i).and_then(|v| v.as_int())
    }

    /// The float in column `i`, if that is what is there.
    pub fn float(&self, i: usize) -> Option<f64> {
        self.get(i).and_then(|v| v.as_float())
    }

    /// The string in column `i`, if that is what is there.
    pub fn str(&self, i: usize) -> Option<&str> {
        self.get(i).and_then(|v| v.as_str())
    }

    /// The boolean in column `i`, if that is what is there.
    pub fn bool(&self, i: usize) -> Option<bool> {
        self.get(i).and_then(|v| v.as_bool())
    }

    /// The engine's own values. For the C ABI; not part of the stable API.
    #[doc(hidden)]
    pub fn engine_values(&self) -> &[Engine] {
        &self.values
    }
}

/// What a finished statement says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Summary {
    /// The bookmark after this statement: the point the session's graph
    /// had reached when it was answered. On a database that authenticates
    /// it is opaque and bound to its graph. `None` for a statement in a
    /// point-in-time transaction, which reads the past and names no point.
    pub bookmark: Option<String>,
    /// What the statement changed.
    pub counters: Counters,
}

/// What a statement changed, counted as Neo4j counts it in a result's
/// summary (`summary.counters` in its drivers, `stats` on the wire).
///
/// A property is counted for each write of it, whatever was there: setting
/// a property to the value it holds counts one, and so does removing one
/// that is present; removing one that is absent counts none. A label is
/// counted only where the node gained or lost it. A node deleted with
/// `DETACH DELETE` counts each relationship it took. A statement in a
/// transaction counts its own changes, whether the transaction then commits
/// or not; a statement that fails returns no result, and so no counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Counters {
    /// Nodes created.
    pub nodes_created: u64,
    /// Nodes deleted.
    pub nodes_deleted: u64,
    /// Relationships created.
    pub relationships_created: u64,
    /// Relationships deleted, those a detach took among them.
    pub relationships_deleted: u64,
    /// Property writes.
    pub properties_set: u64,
    /// Labels nodes gained.
    pub labels_added: u64,
    /// Labels nodes lost.
    pub labels_removed: u64,
    /// Indexes made.
    pub indexes_added: u64,
    /// Indexes dropped.
    pub indexes_removed: u64,
    /// Constraints made. A uniqueness or key constraint's own index is not
    /// counted among the indexes.
    pub constraints_added: u64,
    /// Constraints dropped.
    pub constraints_removed: u64,
}

impl Counters {
    /// Whether the statement changed anything: Neo4j's `containsUpdates`.
    pub fn contains_updates(&self) -> bool {
        *self != Counters::default()
    }

    pub(crate) fn of(c: &engram_graph::StatementCounts) -> Counters {
        Counters {
            nodes_created: c.nodes_created,
            nodes_deleted: c.nodes_deleted,
            relationships_created: c.relationships_created,
            relationships_deleted: c.relationships_deleted,
            properties_set: c.properties_set,
            labels_added: c.labels_added,
            labels_removed: c.labels_removed,
            indexes_added: c.indexes_added,
            indexes_removed: c.indexes_removed,
            constraints_added: c.constraints_added,
            constraints_removed: c.constraints_removed,
        }
    }
}

/// A whole result, owned: its columns and every row.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultSet {
    columns: Arc<[String]>,
    rows: Vec<Vec<Engine>>,
    summary: Summary,
    /// The imported identity (ledger L-2348) of each node the rows hold, or a
    /// relationship in them ends at, that has one, as the engine read it.
    node_identities: Arc<std::collections::BTreeMap<u64, String>>,
    /// The number its own element ids name, of a database beside a home.
    ids_number: Option<u32>,
}

impl ResultSet {
    pub(crate) fn new(
        columns: Vec<String>,
        rows: Vec<Vec<Engine>>,
        bookmark: Option<String>,
        node_identities: std::collections::BTreeMap<u64, String>,
        ids_number: Option<u32>,
        counters: Counters,
    ) -> ResultSet {
        ResultSet {
            columns: columns.into(),
            rows,
            summary: Summary { bookmark, counters },
            node_identities: Arc::new(node_identities),
            ids_number,
        }
    }

    /// The number the element ids of the result's own nodes and
    /// relationships name, where the statement ran on a database beside its
    /// namespace's home: `n:<number>:<id>`. For the C API's encoder.
    #[doc(hidden)]
    pub fn ids_number(&self) -> Option<u32> {
        self.ids_number
    }

    /// The imported identity (ledger L-2348) of each node the result holds
    /// that has one: the element id a node takes in place of `n:<id>`. For
    /// the C API's encoder, which writes element ids beside the values.
    #[doc(hidden)]
    pub fn node_identities(&self) -> &Arc<std::collections::BTreeMap<u64, String>> {
        &self.node_identities
    }

    /// The result's column names, in order.
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    /// How many rows it has.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// What the statement said about itself.
    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// The value in row `row`, column `column`.
    pub fn get(&self, row: usize, column: usize) -> Option<ValueRef<'_>> {
        self.rows.get(row)?.get(column).map(ValueRef::of)
    }

    /// The rows, each borrowed.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = RowRef<'_>> + '_ {
        self.rows.iter().map(|values| RowRef {
            columns: &self.columns,
            values,
        })
    }

    /// The rows, owned.
    pub fn into_rows(self) -> impl ExactSizeIterator<Item = Row> {
        let columns = self.columns;
        self.rows.into_iter().map(move |values| Row {
            columns: Arc::clone(&columns),
            values,
        })
    }

    /// The single value of a result that is one row of one column — a
    /// `RETURN count(n)`. `None` when the result is any other shape.
    pub fn single(&self) -> Option<ValueRef<'_>> {
        match self.rows.as_slice() {
            [row] if row.len() == 1 => row.first().map(ValueRef::of),
            _ => None,
        }
    }

    /// The engine's own rows. For the C ABI; not part of the stable API.
    #[doc(hidden)]
    pub fn engine_rows(&self) -> &[Vec<Engine>] {
        &self.rows
    }
}

/// One row of a [`ResultSet`], borrowed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RowRef<'a> {
    columns: &'a [String],
    values: &'a [Engine],
}

impl<'a> RowRef<'a> {
    /// How many values the row has.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The value in column `i`.
    pub fn get(&self, i: usize) -> Option<ValueRef<'a>> {
        self.values.get(i).map(ValueRef::of)
    }

    /// The value in the column named `name`.
    pub fn by_name(&self, name: &str) -> Option<ValueRef<'a>> {
        let i = self.columns.iter().position(|c| c == name)?;
        self.get(i)
    }

    /// The row's values, in column order.
    pub fn values(&self) -> impl ExactSizeIterator<Item = ValueRef<'a>> + 'a {
        self.values.iter().map(ValueRef::of)
    }
}

/// A statement's rows, as an iterator. See the module documentation.
#[derive(Debug)]
pub struct Rows<'s> {
    columns: Arc<[String]>,
    rows: std::vec::IntoIter<Vec<Engine>>,
    summary: Summary,
    node_identities: Arc<std::collections::BTreeMap<u64, String>>,
    ids_number: Option<u32>,
    session: PhantomData<&'s mut ()>,
}

impl<'s> Rows<'s> {
    pub(crate) fn new(set: ResultSet) -> Rows<'s> {
        Rows {
            columns: set.columns,
            rows: set.rows.into_iter(),
            summary: set.summary,
            node_identities: set.node_identities,
            ids_number: set.ids_number,
            session: PhantomData,
        }
    }

    /// The result's column names, in order.
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    /// How many rows are left to read.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether none are left.
    pub fn is_empty(&self) -> bool {
        self.rows.len() == 0
    }

    /// What the statement said about itself.
    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// The rows not yet read, with the columns and the summary, as one
    /// owned value: the session is free again.
    pub fn into_result_set(self) -> ResultSet {
        ResultSet {
            columns: self.columns,
            rows: self.rows.collect(),
            summary: self.summary,
            node_identities: self.node_identities,
            ids_number: self.ids_number,
        }
    }

    /// The single value of a result that is one row of one column, owned.
    /// `None` when what is left is any other shape.
    pub fn single(self) -> Option<Value> {
        let mut set = self.into_result_set();
        match set.rows.as_mut_slice() {
            [row] if row.len() == 1 => row.pop().map(Value),
            _ => None,
        }
    }
}

impl Iterator for Rows<'_> {
    type Item = Result<Row, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.rows.next().map(|values| {
            Ok(Row {
                columns: Arc::clone(&self.columns),
                values,
            })
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.rows.size_hint()
    }
}
