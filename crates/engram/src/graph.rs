//! Typed graph operations, for a program that would rather not write Cypher.
//!
//! Create a node, follow a relationship, seek an index, run an algorithm —
//! as method calls, with the names quoted and the values passed as
//! parameters for you.
//!
//! # These are statements, on purpose
//!
//! Every method here runs ONE statement on its session, and that is the
//! point. The engine's own primitives (`create_node`, `rels_of`, the index
//! probes) write under the session's write scope and do not check what it
//! may READ: row visibility is enforced by rewriting a statement, and a
//! primitive is not a statement. A typed API built on them would have been
//! a way around authorization for exactly the callers authorization exists
//! for. Built on statements, every call is authorized, limited, audited and
//! made durable as its session's principal — there is nothing here a
//! restricted session can do that it could not do by typing the Cypher.
//!
//! It also means a call costs a statement: a parse (cached per graph), a
//! plan, and a hand-off to an engine worker. For a loop of single calls
//! that is the price of each; for bulk work, pass a list
//! ([`Graph::create_nodes`]) and it is the price of one.
//!
//! # Ids
//!
//! A node's or relationship's id is its graph's own: it means nothing in
//! another graph, and nodes and relationships number separately.

use std::collections::BTreeMap;

use crate::error::{Error, ErrorCode};
use crate::rows::ResultSet;
use crate::session::{Session, Transaction};
use crate::value::{Param, Params, Value};

/// Which way a relationship is followed from a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Direction {
    /// Relationships that start at the node.
    Outgoing,
    /// Relationships that end at the node.
    Incoming,
    /// Both.
    Both,
}

/// A name — a label, a relationship type, a property key, an index name —
/// quoted so that whatever it contains, it is a name and nothing else.
fn quoted(name: &str) -> Result<String, Error> {
    if name.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "a name cannot be empty",
        ));
    }
    if name.contains('\0') {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "a name cannot contain a NUL character",
        ));
    }
    // A backtick inside the name is doubled, which the engine's lexer reads as
    // one backtick of the name, as Neo4j's does (ledger L-2387). Undoubled, it
    // would end the quoted name early and run what followed as statement text.
    Ok(format!("`{}`", name.replace('`', "``")))
}

fn labels(names: &[&str]) -> Result<String, Error> {
    names
        .iter()
        .map(|l| quoted(l).map(|q| format!(":{q}")))
        .collect()
}

/// A procedure's name: dotted segments of letters, digits and underscores.
/// A procedure name is not a parameter and cannot be quoted, so it is held
/// to the shape every procedure name has.
fn procedure(name: &str) -> Result<&str, Error> {
    let ok = !name.is_empty()
        && name.split('.').all(|seg| {
            !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    if ok {
        Ok(name)
    } else {
        Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{name}` is not a procedure name"),
        ))
    }
}

trait Runner {
    fn exec(&mut self, text: &str, params: Params) -> Result<ResultSet, Error>;
    /// Have each later [`Runner::exec`] run for so long at most.
    fn within(&mut self, timeout: std::time::Duration) -> Result<(), Error>;
}

impl Runner for Session {
    fn exec(&mut self, text: &str, params: Params) -> Result<ResultSet, Error> {
        // A detached transaction (the C ABI's: `Session::begin_detached`)
        // has no `Transaction` to ask for its graph, so the session's own
        // graph runs inside it. A Rust program never has one: while it holds
        // a `Transaction` it cannot reach the session at all.
        if self.in_detached_transaction() {
            return self.run_in_transaction(text, params);
        }
        let options = crate::RunOptions {
            timeout: self.typed_within,
            ..crate::RunOptions::default()
        };
        self.run_with(text, params, &options).map(|rows| rows.into_result_set())
    }

    fn within(&mut self, timeout: std::time::Duration) -> Result<(), Error> {
        self.typed_within = Some(timeout);
        Ok(())
    }
}

impl Runner for Transaction<'_> {
    fn exec(&mut self, text: &str, params: Params) -> Result<ResultSet, Error> {
        self.run(text, params).map(|rows| rows.into_result_set())
    }

    fn within(&mut self, _timeout: std::time::Duration) -> Result<(), Error> {
        Err(Error::new(
            ErrorCode::TransactionState,
            "a transaction's time is one for all its statements: give it as the transaction is opened \
             (TxOptions::timeout)",
        ))
    }
}

/// Typed operations on a session's graph. See the module documentation.
pub struct Graph<'a> {
    on: &'a mut dyn Runner,
}

impl Session {
    /// Typed operations on this session's graph. Each one is a statement
    /// of its own: a write is committed, and durable, when its call returns.
    pub fn graph(&mut self) -> Graph<'_> {
        self.typed_within = None;
        Graph { on: self }
    }
}

impl Transaction<'_> {
    /// Typed operations inside this transaction: published together when
    /// it commits.
    pub fn graph(&mut self) -> Graph<'_> {
        Graph { on: self }
    }
}

fn one_id(set: &ResultSet, what: &str) -> Result<u64, Error> {
    match set.single().and_then(|v| v.as_int()) {
        Some(id) if id >= 0 => Ok(id as u64),
        _ => Err(Error::new(
            ErrorCode::Protocol,
            format!("{what} did not answer with one id"),
        )),
    }
}

fn count(set: &ResultSet) -> u64 {
    set.single()
        .and_then(|v| v.as_int())
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0)
}

fn first_value(set: ResultSet) -> Option<Value> {
    set.into_rows()
        .next()
        .and_then(|r| r.into_values().into_iter().next())
}

fn id_param(id: u64) -> Result<Param, Error> {
    i64::try_from(id)
        .map(Param::Int)
        .map_err(|_| Error::new(ErrorCode::InvalidArgument, "an id that large names nothing"))
}

impl Graph<'_> {
    // ── Nodes ───────────────────────────────────────────────────────────

    /// Create a node with these labels and properties. Returns its id.
    pub fn create_node(
        &mut self,
        node_labels: &[&str],
        properties: impl Into<Params>,
    ) -> Result<u64, Error> {
        let text = format!(
            "CREATE (n{}) SET n = $props RETURN id(n)",
            labels(node_labels)?
        );
        let set = self.on.exec(
            &text,
            Params::new().with("props", Param::Map(properties.into().0)),
        )?;
        one_id(&set, "the create")
    }

    /// Create one node per entry of `rows`, all with these labels, in ONE
    /// statement. Returns their ids, in the order given.
    pub fn create_nodes(
        &mut self,
        node_labels: &[&str],
        rows: Vec<Params>,
    ) -> Result<Vec<u64>, Error> {
        let text = format!(
            "UNWIND $rows AS row CREATE (n{}) SET n = row RETURN id(n)",
            labels(node_labels)?
        );
        let rows = Param::List(rows.into_iter().map(|p| Param::Map(p.0)).collect());
        let set = self.on.exec(&text, Params::new().with("rows", rows))?;
        set.iter()
            .map(|r| match r.get(0).and_then(|v| v.as_int()) {
                Some(id) if id >= 0 => Ok(id as u64),
                _ => Err(Error::new(
                    ErrorCode::Protocol,
                    "a create did not answer with an id",
                )),
            })
            .collect()
    }

    /// The node with this id, or `None` if there is none the session may
    /// see.
    pub fn node(&mut self, id: u64) -> Result<Option<Value>, Error> {
        let set = self.on.exec(
            "MATCH (n) WHERE id(n) = $id RETURN n",
            Params::new().with("id", id_param(id)?),
        )?;
        Ok(first_value(set))
    }

    /// Set these properties on a node, keeping the others. A property set
    /// to `null` is removed. `false` when there is no such node.
    pub fn set_node_properties(
        &mut self,
        id: u64,
        properties: impl Into<Params>,
    ) -> Result<bool, Error> {
        let set = self.on.exec(
            "MATCH (n) WHERE id(n) = $id SET n += $props RETURN count(n)",
            Params::new()
                .with("id", id_param(id)?)
                .with("props", Param::Map(properties.into().0)),
        )?;
        Ok(count(&set) > 0)
    }

    /// Replace a node's properties with exactly these. `false` when there
    /// is no such node.
    pub fn replace_node_properties(
        &mut self,
        id: u64,
        properties: impl Into<Params>,
    ) -> Result<bool, Error> {
        let set = self.on.exec(
            "MATCH (n) WHERE id(n) = $id SET n = $props RETURN count(n)",
            Params::new()
                .with("id", id_param(id)?)
                .with("props", Param::Map(properties.into().0)),
        )?;
        Ok(count(&set) > 0)
    }

    /// Add labels to a node. `false` when there is no such node.
    pub fn add_labels(&mut self, id: u64, node_labels: &[&str]) -> Result<bool, Error> {
        if node_labels.is_empty() {
            return Ok(self.node(id)?.is_some());
        }
        let text = format!(
            "MATCH (n) WHERE id(n) = $id SET n{} RETURN count(n)",
            labels(node_labels)?
        );
        let set = self
            .on
            .exec(&text, Params::new().with("id", id_param(id)?))?;
        Ok(count(&set) > 0)
    }

    /// Remove labels from a node. `false` when there is no such node.
    pub fn remove_labels(&mut self, id: u64, node_labels: &[&str]) -> Result<bool, Error> {
        if node_labels.is_empty() {
            return Ok(self.node(id)?.is_some());
        }
        let text = format!(
            "MATCH (n) WHERE id(n) = $id REMOVE n{} RETURN count(n)",
            labels(node_labels)?
        );
        let set = self
            .on
            .exec(&text, Params::new().with("id", id_param(id)?))?;
        Ok(count(&set) > 0)
    }

    /// Delete a node. With `detach`, its relationships go with it; without,
    /// a node that still has relationships is refused
    /// ([`ErrorCode::ConstraintViolation`]). `false` when there is no such node.
    pub fn delete_node(&mut self, id: u64, detach: bool) -> Result<bool, Error> {
        let text = if detach {
            "MATCH (n) WHERE id(n) = $id WITH n, id(n) AS was DETACH DELETE n RETURN count(was)"
        } else {
            "MATCH (n) WHERE id(n) = $id WITH n, id(n) AS was DELETE n RETURN count(was)"
        };
        let set = self
            .on
            .exec(text, Params::new().with("id", id_param(id)?))?;
        Ok(count(&set) > 0)
    }

    /// The nodes carrying `label`, one per row, in a column named `n`.
    pub fn nodes_with_label(&mut self, label: &str) -> Result<ResultSet, Error> {
        self.on.exec(
            &format!("MATCH (n:{}) RETURN n", quoted(label)?),
            Params::new(),
        )
    }

    /// The nodes carrying `label` whose `property` equals `value`. Seeks a
    /// range index on that property when there is one.
    pub fn find_nodes(
        &mut self,
        label: &str,
        property: &str,
        value: impl Into<Param>,
    ) -> Result<ResultSet, Error> {
        let text = format!(
            "MATCH (n:{}) WHERE n.{} = $value RETURN n",
            quoted(label)?,
            quoted(property)?
        );
        self.on.exec(&text, Params::new().with("value", value))
    }

    /// The nodes carrying `label` whose `property` is at least `from` and
    /// below `to`.
    pub fn find_nodes_in_range(
        &mut self,
        label: &str,
        property: &str,
        from: impl Into<Param>,
        to: impl Into<Param>,
    ) -> Result<ResultSet, Error> {
        let p = quoted(property)?;
        let text = format!(
            "MATCH (n:{}) WHERE n.{p} >= $from AND n.{p} < $to RETURN n",
            quoted(label)?
        );
        self.on
            .exec(&text, Params::new().with("from", from).with("to", to))
    }

    /// How many nodes there are — carrying `label`, or of any label.
    pub fn count_nodes(&mut self, label: Option<&str>) -> Result<u64, Error> {
        let text = match label {
            Some(l) => format!("MATCH (n:{}) RETURN count(n)", quoted(l)?),
            None => "MATCH (n) RETURN count(n)".to_string(),
        };
        Ok(count(&self.on.exec(&text, Params::new())?))
    }

    // ── Relationships ───────────────────────────────────────────────────

    /// Create a relationship of `rel_type` from the node `start` to the
    /// node `end`. Returns its id; refused when either node is missing.
    pub fn create_relationship(
        &mut self,
        start: u64,
        rel_type: &str,
        end: u64,
        properties: impl Into<Params>,
    ) -> Result<u64, Error> {
        let text = format!(
            "MATCH (a), (b) WHERE id(a) = $start AND id(b) = $end \
             CREATE (a)-[r:{}]->(b) SET r = $props RETURN id(r)",
            quoted(rel_type)?
        );
        let set = self.on.exec(
            &text,
            Params::new()
                .with("start", id_param(start)?)
                .with("end", id_param(end)?)
                .with("props", Param::Map(properties.into().0)),
        )?;
        if set.is_empty() {
            return Err(Error::new(
                ErrorCode::ExecutionFailed,
                format!("no relationship was created: node {start} or node {end} does not exist"),
            ));
        }
        one_id(&set, "the create")
    }

    /// The relationship with this id, or `None`.
    pub fn relationship(&mut self, id: u64) -> Result<Option<Value>, Error> {
        let set = self.on.exec(
            "MATCH ()-[r]->() WHERE id(r) = $id RETURN r",
            Params::new().with("id", id_param(id)?),
        )?;
        Ok(first_value(set))
    }

    /// Set these properties on a relationship, keeping the others. `false`
    /// when there is no such relationship.
    pub fn set_relationship_properties(
        &mut self,
        id: u64,
        properties: impl Into<Params>,
    ) -> Result<bool, Error> {
        let set = self.on.exec(
            "MATCH ()-[r]->() WHERE id(r) = $id SET r += $props RETURN count(r)",
            Params::new()
                .with("id", id_param(id)?)
                .with("props", Param::Map(properties.into().0)),
        )?;
        Ok(count(&set) > 0)
    }

    /// Delete a relationship. `false` when there is no such relationship.
    pub fn delete_relationship(&mut self, id: u64) -> Result<bool, Error> {
        let set = self.on.exec(
            "MATCH ()-[r]->() WHERE id(r) = $id WITH r, id(r) AS was DELETE r RETURN count(was)",
            Params::new().with("id", id_param(id)?),
        )?;
        Ok(count(&set) > 0)
    }

    /// A node's neighbours: one row per relationship followed, the
    /// relationship in column `r` and the node at its other end in `m`.
    /// `rel_type` holds it to one type.
    pub fn neighbors(
        &mut self,
        id: u64,
        direction: Direction,
        rel_type: Option<&str>,
    ) -> Result<ResultSet, Error> {
        let t = match rel_type {
            Some(t) => format!(":{}", quoted(t)?),
            None => String::new(),
        };
        let pattern = match direction {
            Direction::Outgoing => format!("(n)-[r{t}]->(m)"),
            Direction::Incoming => format!("(n)<-[r{t}]-(m)"),
            Direction::Both => format!("(n)-[r{t}]-(m)"),
        };
        self.on.exec(
            &format!("MATCH {pattern} WHERE id(n) = $id RETURN r, m"),
            Params::new().with("id", id_param(id)?),
        )
    }

    /// How many relationships there are — of `rel_type`, or of any type.
    pub fn count_relationships(&mut self, rel_type: Option<&str>) -> Result<u64, Error> {
        let text = match rel_type {
            Some(t) => format!("MATCH ()-[r:{}]->() RETURN count(r)", quoted(t)?),
            None => "MATCH ()-[r]->() RETURN count(r)".to_string(),
        };
        Ok(count(&self.on.exec(&text, Params::new())?))
    }

    // ── Search ──────────────────────────────────────────────────────────

    /// The `k` nodes nearest `vector` in the vector index `index`: one row
    /// per node, the node in `node` and its similarity in `score`.
    pub fn vector_search(
        &mut self,
        index: &str,
        vector: Vec<f32>,
        k: u32,
    ) -> Result<ResultSet, Error> {
        // A list of floats, which every vector index takes.
        let query = Param::List(
            vector
                .into_iter()
                .map(|x| Param::Float(f64::from(x)))
                .collect(),
        );
        self.on.exec(
            "CALL db.index.vector.queryNodes($index, $k, $query) YIELD node, score RETURN node, score",
            Params::new()
                .with("index", index)
                .with("k", i64::from(k))
                .with("query", query),
        )
    }

    /// [`Graph::vector_search`] among some of the index's nodes: `options` are
    /// those of `engram.vector.search`, key for key. `filter` holds the
    /// properties the index was declared `WITH`, `ids` the only nodes that may be
    /// answered, `space` the embedding space `vector` is in, and `ownWrites`
    /// searches what this transaction wrote too. The nearest are found among
    /// those that pass, not thinned out after.
    pub fn vector_search_within(
        &mut self,
        index: &str,
        vector: Vec<f32>,
        k: u32,
        options: impl Into<Params>,
    ) -> Result<ResultSet, Error> {
        self.on.exec(
            "CALL engram.vector.search($index, $k, $query, $options) YIELD node, score RETURN node, score",
            Params::new()
                .with("index", index)
                .with("k", i64::from(k))
                .with("query", Param::Vector(vector))
                .with("options", Param::Map(options.into().0)),
        )
    }

    /// The `k` relationships nearest `vector` in the relationship vector index
    /// `index`: one row per relationship, the relationship in `relationship` and
    /// its similarity in `score`.
    pub fn vector_search_relationships(&mut self, index: &str, vector: Vec<f32>, k: u32) -> Result<ResultSet, Error> {
        self.on.exec(
            "CALL db.index.vector.queryRelationships($index, $k, $query) YIELD relationship, score RETURN relationship, score",
            Params::new()
                .with("index", index)
                .with("k", i64::from(k))
                .with("query", Param::Vector(vector)),
        )
    }

    /// The nodes matching `query` in the full-text index `index`: one row
    /// per node, the node in `node` and its relevance in `score`. `query` may
    /// be a passage of any length.
    pub fn fulltext_search(&mut self, index: &str, query: &str) -> Result<ResultSet, Error> {
        self.on.exec(
            "CALL engram.fulltext.search($index, $query) YIELD node, score RETURN node, score",
            Params::new().with("index", index).with("query", query),
        )
    }

    // ── Procedures and algorithms ───────────────────────────────────────

    /// Call a procedure by name with these arguments, in order. Its result
    /// is the procedure's own columns.
    pub fn call(&mut self, name: &str, arguments: Vec<Param>) -> Result<ResultSet, Error> {
        let name = procedure(name)?;
        let mut params = Params::new();
        let mut holes = Vec::with_capacity(arguments.len());
        for (i, a) in arguments.into_iter().enumerate() {
            let key = format!("a{i}");
            holes.push(format!("${key}"));
            params.set(key, a);
        }
        self.on
            .exec(&format!("CALL {name}({})", holes.join(", ")), params)
    }

    /// Each operation made with what this answers may run for `timeout`: past
    /// it it is stopped, and nothing it computed or wrote is kept
    /// ([`ErrorCode::StatementTimedOut`]), as [`RunOptions::timeout`](crate::RunOptions::timeout)
    /// says. Refused in a transaction,
    /// whose time is given as it is opened
    /// ([`TxOptions::timeout`](crate::TxOptions::timeout)).
    pub fn within(self, timeout: std::time::Duration) -> Result<Self, Error> {
        self.on.within(timeout)?;
        Ok(self)
    }

    /// Run a graph algorithm: `algorithm` is its name (`pageRank`, `wcc`,
    /// `louvain`, …), `mode` is `stream`, `stats`, `mutate` or `write`, and
    /// `config` is its configuration map: all that the procedure
    /// `engram.algo.<algorithm>.<mode>` takes, the labels and types it runs
    /// over, `orientation`, `relationshipWeightProperty` and the rest, by the
    /// same names. The rows have that procedure's own columns.
    ///
    /// What `mutate` published is read by [`Graph::call`] of
    /// `engram.algo.result.stream`, or `engram.algo.result.pairs` of an
    /// algorithm that compares nodes. A long run is bounded by
    /// [`Graph::within`] and ended by a [`Stopper`](crate::Stopper).
    pub fn algorithm(
        &mut self,
        algorithm: &str,
        mode: &str,
        config: impl Into<Params>,
    ) -> Result<ResultSet, Error> {
        let name = format!("engram.algo.{algorithm}.{mode}");
        self.call(&name, vec![Param::Map(config.into().0)])
    }

    // ── Schema ──────────────────────────────────────────────────────────

    /// Create a range index named `name` on `label`'s `properties` — one
    /// property, or several for a composite index.
    pub fn create_index(
        &mut self,
        name: &str,
        label: &str,
        properties: &[&str],
    ) -> Result<(), Error> {
        if properties.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "an index needs a property",
            ));
        }
        let props: Vec<String> = properties
            .iter()
            .map(|p| quoted(p).map(|q| format!("n.{q}")))
            .collect::<Result<_, _>>()?;
        let text = format!(
            "CREATE INDEX {} FOR (n:{}) ON ({})",
            quoted(name)?,
            quoted(label)?,
            props.join(", ")
        );
        self.on.exec(&text, Params::new()).map(|_| ())
    }

    /// Require `label`'s `property` to be unique, with a constraint named
    /// `name`.
    pub fn create_unique_constraint(
        &mut self,
        name: &str,
        label: &str,
        property: &str,
    ) -> Result<(), Error> {
        let text = format!(
            "CREATE CONSTRAINT {} FOR (n:{}) REQUIRE n.{} IS UNIQUE",
            quoted(name)?,
            quoted(label)?,
            quoted(property)?
        );
        self.on.exec(&text, Params::new()).map(|_| ())
    }

    /// Drop the index named `name`.
    pub fn drop_index(&mut self, name: &str) -> Result<(), Error> {
        self.on
            .exec(&format!("DROP INDEX {}", quoted(name)?), Params::new())
            .map(|_| ())
    }

    /// Drop the constraint named `name`.
    pub fn drop_constraint(&mut self, name: &str) -> Result<(), Error> {
        self.on
            .exec(&format!("DROP CONSTRAINT {}", quoted(name)?), Params::new())
            .map(|_| ())
    }

    /// The graph's indexes, as `SHOW INDEXES` lists them: the columns it
    /// answers without a `YIELD`. Run `SHOW INDEXES YIELD *` for its options and
    /// the statement that makes each again.
    pub fn indexes(&mut self) -> Result<ResultSet, Error> {
        self.on.exec("SHOW INDEXES", Params::new())
    }

    /// The graph's constraints, as `SHOW CONSTRAINTS` lists them.
    pub fn constraints(&mut self) -> Result<ResultSet, Error> {
        self.on.exec("SHOW CONSTRAINTS", Params::new())
    }

    /// The labels in use.
    pub fn labels(&mut self) -> Result<Vec<String>, Error> {
        self.strings("CALL db.labels()")
    }

    /// The relationship types in use.
    pub fn relationship_types(&mut self) -> Result<Vec<String>, Error> {
        self.strings("CALL db.relationshipTypes()")
    }

    /// The property keys in use.
    pub fn property_keys(&mut self) -> Result<Vec<String>, Error> {
        self.strings("CALL db.propertyKeys()")
    }

    fn strings(&mut self, text: &str) -> Result<Vec<String>, Error> {
        let set = self.on.exec(text, Params::new())?;
        Ok(set
            .iter()
            .filter_map(|r| r.get(0).and_then(|v| v.as_str()).map(str::to_string))
            .collect())
    }
}

/// A property map, built in place: `props([("name", "Ada".into())])`.
pub fn props<K: Into<String>, const N: usize>(pairs: [(K, Param); N]) -> Params {
    Params::from(
        pairs
            .map(|(k, v)| (k.into(), v))
            .into_iter()
            .collect::<BTreeMap<_, _>>(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_quoted_so_it_can_only_be_a_name() {
        assert_eq!(quoted("Person").expect("a name"), "`Person`");
        assert_eq!(
            quoted("a) DETACH DELETE (n) //").expect("a name"),
            "`a) DETACH DELETE (n) //`"
        );
        assert_eq!(
            quoted("a`) DETACH DELETE (n) //").expect("a name"),
            "`a``) DETACH DELETE (n) //`",
            "a backtick is doubled, which the lexer reads as one of the name (ledger L-2387)"
        );
        assert_eq!(quoted("`").expect("a name"), "````");
        assert!(quoted("").is_err());
        assert!(quoted("a\0b").is_err());
        assert_eq!(labels(&["A", "B c"]).expect("labels"), ":`A`:`B c`");
        assert_eq!(labels(&[]).expect("no labels"), "");
    }

    #[test]
    fn a_procedure_name_is_held_to_the_shape_every_procedure_name_has() {
        assert!(procedure("db.labels").is_ok());
        assert!(procedure("engram.algo.pageRank.stream").is_ok());
        assert!(procedure("db.labels() YIELD x MATCH (n) DETACH DELETE n //").is_err());
        assert!(procedure("db..labels").is_err());
        assert!(procedure("").is_err());
    }
}
