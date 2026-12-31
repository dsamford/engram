//! The procedure catalogue — every `CALL` surface, as data.
//!
//! # The defect this crate exists to end
//!
//! A procedure used to be three things in three places: an arm of a
//! hard-coded `match` in the interpreter, a name in an allow-list in the front
//! end that decided whether the call could mutate, and a paragraph in the
//! book. Nothing tied them together, so they drifted. `db.info` sat in the
//! read-only allow-list with no implementation at all — it parsed, passed the
//! classification, and then refused at run time. Three separate copies of the
//! `YIELD`-binding loop diverged from one another. And a procedure's default
//! output columns existed only as a literal inside its own body, which is why
//! a standalone `CALL` could not name its own result.
//!
//! This crate is the single declaration. A [`ProcedureSignature`] states the
//! name, the arguments, **the default output columns**, and the mutation
//! class; `engram-cypher` reads it to classify and to check arity, and
//! `engram-graph` reads it to bind `YIELD` fields and to shape the result.
//! Neither owns it.
//!
//! # Why a sorted slice and not a map
//!
//! [`CATALOG`] is a `&'static [ProcedureSignature]` kept sorted by name and
//! searched by binary search. A `BTreeMap` would have to be built at first use
//! behind a `OnceLock`, which is interior mutability and a warm-up ordering
//! that the simulation lane would then have to reason about; a `HashMap` is a
//! denied type for iteration-order reasons that apply here too, since the
//! catalogue is enumerated to generate the reference documentation. A `const`
//! slice is visible at build time and costs nothing at run time.
//!
//! The sortedness the binary search assumes is not asserted at run time — it
//! is PROVEN BY A TEST, because a run-time assertion over a `const` is a cost
//! paid for ever to catch a mistake that can only be made once, at compile
//! time.

#![forbid(unsafe_code)]

/// What an argument or an output column holds, at the coarseness the front end
/// can actually check.
///
/// This is deliberately a SHAPE and not a type. `engram-cypher` owns the value
/// model but may not export it here — this crate must stay free of it so that
/// both the front end and the graph can depend on the catalogue without a
/// cycle — so the catalogue speaks in categories each side maps onto its own
/// representation. `Any` is the escape for a genuinely polymorphic position,
/// and it is not a synonym for "unchecked": an `Any` argument still counts for
/// arity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcType {
    /// Any value, including null. Counted for arity, unchecked for shape.
    Any,
    /// An integer.
    Int,
    /// A floating-point number.
    Float,
    /// A string.
    Str,
    /// A boolean.
    Bool,
    /// A list of any element type.
    List,
    /// A map, which is how an algorithm configuration is passed.
    Map,
    /// A node.
    Node,
    /// A relationship.
    Rel,
    /// A path.
    Path,
}

/// One declared argument of a procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcArg {
    /// The argument's name, for diagnostics. Cypher calls procedures
    /// positionally, so this never appears in a query.
    pub name: &'static str,
    /// The shape this position accepts.
    pub ty: ProcType,
    /// Whether the call may omit this argument.
    ///
    /// Optional arguments must be declared LAST; a required argument after an
    /// optional one makes arity ambiguous. The catalogue test proves it.
    pub optional: bool,
}

/// One column a procedure yields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcColumn {
    /// The column's name, as it appears in `YIELD` and as it becomes a result
    /// column when `YIELD` is omitted. Case-sensitive, and spelled the way a
    /// driver expects to see it.
    pub name: &'static str,
    /// The shape of the values in this column.
    pub ty: ProcType,
}

/// Whether a call may mutate, and what it may mutate.
///
/// This replaces the name-prefix allow-list the front end used to carry. The
/// distinction matters most for the graph algorithms, whose execution modes
/// share a name stem and differ precisely here: a `.stream` or `.stats` call
/// is [`Read`] and a `.mutate` or `.write` call is [`Write`]. Classifying by
/// mode rather than by name means no part of the engine parses a procedure
/// name to decide what it is allowed to do.
///
/// [`Read`]: ProcMode::Read
/// [`Write`]: ProcMode::Write
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcMode {
    /// Reads the graph. Admissible in a read transaction.
    Read,
    /// Mutates graph data.
    Write,
    /// Mutates the schema — indexes, constraints.
    SchemaWrite,
    /// Acts on the server rather than on the graph.
    ///
    /// Read-only with respect to the graph, and classified separately because
    /// a future authorization model gates it on a different privilege.
    Dbms,
}

impl ProcMode {
    /// Whether a call in this mode leaves the graph unchanged.
    #[must_use]
    pub fn is_read_only(self) -> bool {
        matches!(self, ProcMode::Read | ProcMode::Dbms)
    }
}

/// What a procedure acts on, which decides who may call it (remediation plan
/// H3, decision D2).
///
/// A [`Graph`] procedure reads or writes the graph the session is bound to,
/// and is decided like any statement on it: its [`ProcMode`] says whether it
/// needs READ, WRITE or SCHEMA there. A [`Server`] procedure acts on the store
/// every tenant shares — a checkpoint seals, spills and syncs the whole of it,
/// and reports store-wide counts — so no grant on a tenant's graph reaches it:
/// it needs the server administrator's role, and a tenant's session is refused
/// it.
///
/// [`Graph`]: Scope::Graph
/// [`Server`]: Scope::Server
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The session's graph.
    Graph,
    /// The whole server: the store every tenant shares.
    Server,
}

/// What a call reads of the graph's properties by name, declared so that a
/// session that may not read some of them is held to it (remediation plan
/// M10).
///
/// A statement's own expressions are held to the session's scope before it
/// runs — `r.fee` is refused anywhere but the final `RETURN` of a session
/// that may not read `fee` — but a procedure reads properties the statement
/// never spells as an expression: an algorithm builds its projection from the
/// weight its configuration names, and a full-text or vector query reads the
/// properties its index covers. Each entry says which, and the engine holds
/// the call to the scope by what it says. One that says nothing is refused to
/// every session held to a scope, and the catalogue test refuses to let one
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyReads {
    /// Not declared. What the call reads cannot be checked, so it is refused
    /// to every session held to a scope; no catalogue entry may be this, and
    /// the catalogue test proves none is.
    Undeclared,
    /// No property, whatever the call names.
    NoProperty,
    /// The properties its configuration map names under these keys, each
    /// value a property's name, or a list or a map of them, at any depth.
    /// The engine reads all of them by one rule, and a value it cannot read
    /// as names counts as naming every property.
    ConfigKeys(&'static [&'static str]),
    /// The properties of the index whose name is the argument at this
    /// position.
    IndexArg(usize),
    /// Whatever the cached algorithm results it serves or lists were
    /// computed from. A result is cached for the graph, not for the statement
    /// that computed it, so it can reach a session that computed nothing; the
    /// result records what it was computed from, and is held to the scope by
    /// that.
    CachedResult,
    /// The graph's property names: a name the session may not read is left
    /// out of what it answers.
    PropertyNames,
    /// The property named by the argument at this position.
    PropertyArg(usize),
    /// The properties of every index its specification names. The indexes
    /// are named inside nested maps (a hybrid search's sources), so no
    /// argument position says which: the call holds each index as it
    /// resolves the name, as a search of that index alone would be held.
    NamedIndexes,
    /// Any property of the graph, named where no declaration can follow it:
    /// a change feed of every property. Refused to a session that may not
    /// read every property, so it fails closed.
    WholeGraph,
    /// Every property of the entities it returns, each read as `RETURN n`
    /// or `RETURN r` reads it — an export of a label's nodes or a type's
    /// relationships. The call holds what it reads to the running
    /// statement's scope itself, entity by entity, as `MATCH` is held: a
    /// label the scope denies, or a type it does not show, is refused by
    /// name, an entity it hides is left out, and a property it denies is
    /// dropped from every entity as it is from a returned node. To the
    /// column check it yields every encrypted property the session opens,
    /// as [`PropertyReads::WholeGraph`] does.
    AsReturned,
    /// What the clause it is read as reads and writes: the parser reads a
    /// call of it as a CREATE, a MERGE or a SET, which is held as one that is
    /// written, and no call of it is ever run. Its entry is what a session is
    /// told of it, and what a deny of EXECUTE names.
    AsItsClause,
    /// What the statement text at this argument position reads. The call
    /// runs it as a statement of its own, under the running statement's scope
    /// and every check the engine gives one, and an adapter authorizes its
    /// text as it would the statement itself — so it is held as it runs, not
    /// by a declaration of what it names.
    InnerStatement(usize),
}

/// The configuration keys every graph algorithm names a property by: the
/// relationship weight its projection is built from, the property its `write`
/// mode writes, those A* reads a node's place from, and those the nearest nodes
/// are found by. The algorithms share
/// one configuration parser, so every entry that parses one declares them all.
pub const ALGO_PROPERTY_KEYS: &[&str] = &[
    "relationshipWeightProperty",
    "writeProperty",
    "latitudeProperty",
    "longitudeProperty",
    "pointProperty",
    "nodeProperties",
];

/// Everything the engine knows about one procedure, other than how to run it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcedureSignature {
    /// The lower-cased, dot-joined name, exactly as the parser produces it.
    ///
    /// The parser lower-cases and dot-joins every procedure name it reads, so
    /// this is the lookup key and it is what an implementation table must be
    /// keyed by. It is NOT what a user sees; [`display`] is.
    ///
    /// [`display`]: ProcedureSignature::display
    pub name: &'static str,
    /// The spelling a driver and an error message should use.
    pub display: &'static str,
    /// The declared arguments, in order.
    pub args: &'static [ProcArg],
    /// **The default output signature**: the columns, in order, that a
    /// `YIELD`-less call produces when it is the final clause of a query.
    ///
    /// NEVER EMPTY. A procedure with no columns to yield cannot end a query
    /// that returns anything, and declaring an empty output would make a
    /// standalone call silently produce nothing — which is the exact behaviour
    /// this catalogue was introduced to end. The catalogue test proves no
    /// entry is empty.
    pub outputs: &'static [ProcColumn],
    /// Whether the call may mutate, and what.
    pub mode: ProcMode,
    /// What it acts on: the session's graph, or the whole server.
    pub scope: Scope,
    /// What it reads of the graph's properties by name.
    pub properties: PropertyReads,
    /// One line, used to generate the reference documentation.
    pub description: &'static str,
}

impl ProcedureSignature {
    /// The number of arguments that must be supplied.
    #[must_use]
    pub fn required_args(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < self.args.len() {
            if !self.args[i].optional {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Whether `n` arguments is an admissible count for this procedure.
    #[must_use]
    pub fn accepts_arity(&self, n: usize) -> bool {
        n >= self.required_args() && n <= self.args.len()
    }

    /// Whether this procedure declares an output column called `field`.
    #[must_use]
    pub fn yields(&self, field: &str) -> bool {
        self.outputs.iter().any(|c| c.name == field)
    }

    /// The declared output column names, comma-separated — the list an error
    /// message shows when a `YIELD` names something the procedure does not
    /// have.
    #[must_use]
    pub fn output_list(&self) -> String {
        let mut s = String::new();
        for (i, col) in self.outputs.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            s.push_str(col.name);
        }
        s
    }

    /// How a call of this procedure should be spelled, for a diagnostic that
    /// wants to show the user the shape they got wrong.
    #[must_use]
    pub fn call_shape(&self) -> String {
        let mut s = String::new();
        s.push_str(self.display);
        s.push('(');
        for (i, arg) in self.args.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            if arg.optional {
                s.push('[');
                s.push_str(arg.name);
                s.push(']');
            } else {
                s.push_str(arg.name);
            }
        }
        s.push(')');
        s
    }
}

/// Shorthand for a required argument.
const fn a(name: &'static str, ty: ProcType) -> ProcArg {
    ProcArg {
        name,
        ty,
        optional: false,
    }
}

/// Shorthand for an optional argument.
const fn opt(name: &'static str, ty: ProcType) -> ProcArg {
    ProcArg {
        name,
        ty,
        optional: true,
    }
}

/// Shorthand for an output column.
const fn c(name: &'static str, ty: ProcType) -> ProcColumn {
    ProcColumn { name, ty }
}

/// What every algorithm entry that parses an algorithm configuration reads:
/// the properties it names under [`ALGO_PROPERTY_KEYS`].
const ALGO: PropertyReads = PropertyReads::ConfigKeys(ALGO_PROPERTY_KEYS);

/// Every procedure the engine implements, **sorted by name**.
///
/// Sortedness is what [`lookup`]'s binary search assumes, and it is proven by
/// the catalogue test. Adding an entry out of order fails that test rather
/// than silently making the entry unfindable — which is the failure a linear
/// scan would have hidden.
pub const CATALOG: &[ProcedureSignature] = &[
    ProcedureSignature {
        name: "ai.text.embedbatch",
        display: "ai.text.embedBatch",
        args: &[
            a("resources", ProcType::List),
            a("provider", ProcType::Str),
            opt("configuration", ProcType::Map),
        ],
        outputs: &[
            c("index", ProcType::Int),
            c("resource", ProcType::Str),
            c("vector", ProcType::Any),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Embed a list of texts with an installed embedding provider, in one \
                      call: one row per text, its position, the text and its VECTOR<FLOAT32>.",
    },
    ProcedureSignature {
        name: "apoc.create.addlabels",
        display: "apoc.create.addLabels",
        args: &[
            a("nodes", ProcType::Any),
            a("labels", ProcType::List),
        ],
        outputs: &[c("node", ProcType::Node)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::AsItsClause,
        description: "Adds labels to a node, or to each node of a list, as SET does.",
    },
    ProcedureSignature {
        name: "apoc.create.node",
        display: "apoc.create.node",
        args: &[
            a("labels", ProcType::List),
            a("props", ProcType::Map),
        ],
        outputs: &[c("node", ProcType::Node)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::AsItsClause,
        description: "Creates a node with the labels and properties given, as CREATE does.",
    },
    ProcedureSignature {
        name: "apoc.create.relationship",
        display: "apoc.create.relationship",
        args: &[
            a("from", ProcType::Node),
            a("relType", ProcType::Str),
            a("props", ProcType::Map),
            a("to", ProcType::Node),
        ],
        outputs: &[c("rel", ProcType::Rel)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::AsItsClause,
        description: "Creates a relationship of the type given between two nodes, as CREATE does.",
    },
    ProcedureSignature {
        name: "apoc.merge.node",
        display: "apoc.merge.node",
        args: &[
            a("labels", ProcType::List),
            a("identProps", ProcType::Map),
            opt("onCreateProps", ProcType::Map),
            opt("onMatchProps", ProcType::Map),
        ],
        outputs: &[c("node", ProcType::Node)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::AsItsClause,
        description: "Finds the nodes with the labels and properties given, or creates one, as MERGE does.",
    },
    ProcedureSignature {
        name: "apoc.merge.relationship",
        display: "apoc.merge.relationship",
        args: &[
            a("startNode", ProcType::Node),
            a("relType", ProcType::Str),
            a("identProps", ProcType::Map),
            a("onCreateProps", ProcType::Map),
            a("endNode", ProcType::Node),
            opt("onMatchProps", ProcType::Map),
        ],
        outputs: &[c("rel", ProcType::Rel)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::AsItsClause,
        description: "Finds the relationships of the type and properties given between two nodes, or creates one, as MERGE does.",
    },
    ProcedureSignature {
        name: "db.awaitindex",
        display: "db.awaitIndex",
        args: &[a("indexName", ProcType::Str), opt("timeOutSeconds", ProcType::Int)],
        outputs: &[],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Waits until the index named is built, for up to the seconds given, 300 where none are: a \
                      full-text index is built after a start, once the server listens. Refused for a name no index \
                      has, and once the time is up.",
    },
    ProcedureSignature {
        name: "db.awaitindexes",
        display: "db.awaitIndexes",
        args: &[opt("timeOutSeconds", ProcType::Int)],
        outputs: &[c("ok", ProcType::Bool)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Returns true at once, also while the full-text indexes a start left for \
                      later are being built: every index can be used, and its first reader \
                      waits for its build or builds it. Drivers call it on connect. To wait \
                      for one index, call db.awaitIndex.",
    },
    ProcedureSignature {
        name: "db.cdc.current",
        display: "db.cdc.current",
        args: &[],
        outputs: &[c("id", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "The change identifier after this graph's last committed change: a query \
                      from it returns only later changes.",
    },
    ProcedureSignature {
        name: "db.cdc.earliest",
        display: "db.cdc.earliest",
        args: &[],
        outputs: &[c("id", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "The oldest change identifier the feed can still answer from.",
    },
    ProcedureSignature {
        name: "db.cdc.query",
        display: "db.cdc.query",
        args: &[
            a("from", ProcType::Str),
            opt("selectors", ProcType::List),
            opt("options", ProcType::Map),
        ],
        outputs: &[
            c("id", ProcType::Str),
            c("txId", ProcType::Str),
            c("seq", ProcType::Int),
            c("metadata", ProcType::Map),
            c("event", ProcType::Map),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::WholeGraph,
        description: "The changes to this graph's nodes and relationships from a change \
                      identifier, oldest first: at most `limit` (10,000) of them, filtered by \
                      Neo4j's selectors, with property values only under `{includeValues: true}`.",
    },
    ProcedureSignature {
        name: "db.create.setnodevectorproperty",
        display: "db.create.setNodeVectorProperty",
        args: &[
            a("node", ProcType::Node),
            a("key", ProcType::Str),
            a("vector", ProcType::Any),
        ],
        outputs: &[],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Set a node property to a vector in its compact form: a VECTOR<FLOAT32>, \
                      from a list of numbers or any VECTOR, written as SET writes it.",
    },
    ProcedureSignature {
        name: "db.create.setrelationshipvectorproperty",
        display: "db.create.setRelationshipVectorProperty",
        args: &[
            a("relationship", ProcType::Rel),
            a("key", ProcType::Str),
            a("vector", ProcType::Any),
        ],
        outputs: &[],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Set a relationship property to a vector in its compact form: a \
                      VECTOR<FLOAT32>, from a list of numbers or any VECTOR, written as SET \
                      writes it.",
    },
    ProcedureSignature {
        name: "db.index.fulltext.listavailableanalyzers",
        display: "db.index.fulltext.listAvailableAnalyzers",
        args: &[],
        outputs: &[
            c("analyzer", ProcType::Str),
            c("description", ProcType::Str),
            c("stopwords", ProcType::List),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "The analyzers a fulltext index may name in `fulltext.analyzer` and a fulltext \
                      query in its `analyzer` option, with what each does and the words it passes over.",
    },
    ProcedureSignature {
        name: "db.index.fulltext.querynodes",
        display: "db.index.fulltext.queryNodes",
        args: &[
            a("indexName", ProcType::Str),
            a("queryString", ProcType::Str),
            opt("options", ProcType::Map),
        ],
        outputs: &[c("node", ProcType::Node), c("score", ProcType::Float)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Full-text search over a declared fulltext index, returning each matching \
                      node with its relevance score, best first. `options` takes `skip` and \
                      `limit`, applied to the ranking; with a limit only the best `skip + \
                      limit` matches are selected and materialised. `analyzer` names the one \
                      the query's own text is read by.",
    },
    ProcedureSignature {
        name: "db.index.fulltext.queryrelationships",
        display: "db.index.fulltext.queryRelationships",
        args: &[
            a("indexName", ProcType::Str),
            a("queryString", ProcType::Str),
            opt("options", ProcType::Map),
        ],
        outputs: &[c("relationship", ProcType::Rel), c("score", ProcType::Float)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Full-text search over a declared RELATIONSHIP fulltext index \
                      (`FOR ()-[r:T]-()`), returning each matching relationship with its \
                      relevance score, best first. `options` takes `skip` and `limit`, \
                      applied to the ranking, and `analyzer`, the one the query's own text \
                      is read by.",
    },
    ProcedureSignature {
        name: "db.index.vector.querynodes",
        display: "db.index.vector.queryNodes",
        args: &[
            a("indexName", ProcType::Str),
            a("numberOfNearestNeighbours", ProcType::Int),
            a("query", ProcType::List),
        ],
        outputs: &[c("node", ProcType::Node), c("score", ProcType::Float)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Nearest-neighbour search over a declared vector index, by the index's \
                      similarity function, scored on Neo4j's [0, 1] scale.",
    },
    ProcedureSignature {
        name: "db.index.vector.queryrelationships",
        display: "db.index.vector.queryRelationships",
        args: &[
            a("indexName", ProcType::Str),
            a("numberOfNearestNeighbours", ProcType::Int),
            a("query", ProcType::List),
        ],
        outputs: &[c("relationship", ProcType::Rel), c("score", ProcType::Float)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Nearest-neighbour search over a declared RELATIONSHIP vector index \
                      (`FOR ()-[r:T]-()`), scored on Neo4j's [0, 1] scale.",
    },
    ProcedureSignature {
        name: "db.info",
        display: "db.info",
        args: &[],
        outputs: &[
            c("id", ProcType::Str),
            c("name", ProcType::Str),
            c("creationDate", ProcType::Str),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "The database the statement runs on: its name, and its id and when it was made, which are \
                      null for a namespace's own, since nobody noted them.",
    },
    ProcedureSignature {
        name: "db.labels",
        display: "db.labels",
        args: &[],
        outputs: &[c("label", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Every node label in use.",
    },
    ProcedureSignature {
        name: "db.propertykeys",
        display: "db.propertyKeys",
        args: &[],
        outputs: &[c("propertyKey", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::PropertyNames,
        description: "Every property key in use.",
    },
    ProcedureSignature {
        name: "db.relationshiptypes",
        display: "db.relationshipTypes",
        args: &[],
        outputs: &[c("relationshipType", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Every relationship type in use.",
    },
    ProcedureSignature {
        name: "db.schema.nodetypeproperties",
        display: "db.schema.nodeTypeProperties",
        args: &[],
        outputs: &[
            c("nodeType", ProcType::Str),
            c("nodeLabels", ProcType::List),
            c("propertyName", ProcType::Str),
            c("propertyTypes", ProcType::List),
            c("mandatory", ProcType::Bool),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::AsReturned,
        description: "The properties the nodes of each set of labels hold, the types each is stored as, and \
                      whether every one of the nodes holds it. Reads every node.",
    },
    ProcedureSignature {
        name: "db.schema.reltypeproperties",
        display: "db.schema.relTypeProperties",
        args: &[],
        outputs: &[
            c("relType", ProcType::Str),
            c("propertyName", ProcType::Str),
            c("propertyTypes", ProcType::List),
            c("mandatory", ProcType::Bool),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::AsReturned,
        description: "The properties the relationships of each type hold, the types each is stored as, and \
                      whether every one of the relationships holds it. Reads every relationship.",
    },
    ProcedureSignature {
        name: "db.schema.visualization",
        display: "db.schema.visualization",
        args: &[],
        outputs: &[c("nodes", ProcType::List), c("relationships", ProcType::List)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::AsReturned,
        description: "The schema as a graph of its own: a node for each label in use, with its indexes and \
                      constraints, and a relationship for each way a type runs between two labels. None of them is \
                      stored. Reads every relationship.",
    },
    ProcedureSignature {
        name: "dbms.components",
        display: "dbms.components",
        args: &[],
        outputs: &[
            c("name", ProcType::Str),
            c("versions", ProcType::List),
            c("edition", ProcType::Str),
        ],
        mode: ProcMode::Dbms,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "The server's name, version and edition, as a driver expects it on connect.",
    },
    ProcedureSignature {
        name: "engram.algo.articlerank.mutate",
        display: "engram.algo.articleRank.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "ArticleRank over a projection: PageRank with the mean out-degree added under each share, so a node with few relationships lends less weight to each. Weighted when a relationship weight property is given. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.articlerank.stats",
        display: "engram.algo.articleRank.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "ArticleRank over a projection: PageRank with the mean out-degree added under each share, so a node with few relationships lends less weight to each. Weighted when a relationship weight property is given. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.articlerank.stream",
        display: "engram.algo.articleRank.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("score", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "ArticleRank over a projection: PageRank with the mean out-degree added under each share, so a node with few relationships lends less weight to each. Weighted when a relationship weight property is given. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.articlerank.write",
        display: "engram.algo.articleRank.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "ArticleRank over a projection: PageRank with the mean out-degree added under each share, so a node with few relationships lends less weight to each. Weighted when a relationship weight property is given. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.astar.stream",
        display: "engram.algo.astar.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("index", ProcType::Int), c("sourceNode", ProcType::Int), c("targetNode", ProcType::Int), c("totalCost", ProcType::Float), c("nodeIds", ProcType::List), c("costs", ProcType::List), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The cheapest route between two nodes that lie somewhere, by A*. Needs `sourceNode` and `targetNode`, and where the nodes are: `latitudeProperty` and `longitudeProperty`, or a `pointProperty`. The places only shorten the search, whatever unit the weights are in. Stream only; one row, or none where there is no route.",
    },
    ProcedureSignature {
        name: "engram.algo.betweenness.mutate",
        display: "engram.algo.betweenness.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Exact betweenness centrality by Brandes' algorithm: how many shortest paths run through each node. Cost is O(V x E), so a projection well inside the node and edge ceilings can still be refused against the all-pairs work ceiling. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.betweenness.stats",
        display: "engram.algo.betweenness.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Exact betweenness centrality by Brandes' algorithm: how many shortest paths run through each node. Cost is O(V x E), so a projection well inside the node and edge ceilings can still be refused against the all-pairs work ceiling. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.betweenness.stream",
        display: "engram.algo.betweenness.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("score", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Exact betweenness centrality by Brandes' algorithm: how many shortest paths run through each node. Cost is O(V x E), so a projection well inside the node and edge ceilings can still be refused against the all-pairs work ceiling. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.betweenness.write",
        display: "engram.algo.betweenness.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Exact betweenness centrality by Brandes' algorithm: how many shortest paths run through each node. Cost is O(V x E), so a projection well inside the node and edge ceilings can still be refused against the all-pairs work ceiling. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.bfs.mutate",
        display: "engram.algo.bfs.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Unweighted hop distance from a source node. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.bfs.stats",
        display: "engram.algo.bfs.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Unweighted hop distance from a source node. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.bfs.stream",
        display: "engram.algo.bfs.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("depth", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Unweighted hop distance from a source node. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.bfs.write",
        display: "engram.algo.bfs.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Unweighted hop distance from a source node. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.closeness.mutate",
        display: "engram.algo.closeness.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Closeness centrality in the Wasserman-Faust form: how near a node is to every node it can reach, scaled by the fraction of the graph it reaches so a small tight cluster does not outrank the whole graph. Cost is O(V x E), priced against the all-pairs work ceiling. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.closeness.stats",
        display: "engram.algo.closeness.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Closeness centrality in the Wasserman-Faust form: how near a node is to every node it can reach, scaled by the fraction of the graph it reaches so a small tight cluster does not outrank the whole graph. Cost is O(V x E), priced against the all-pairs work ceiling. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.closeness.stream",
        display: "engram.algo.closeness.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("score", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Closeness centrality in the Wasserman-Faust form: how near a node is to every node it can reach, scaled by the fraction of the graph it reaches so a small tight cluster does not outrank the whole graph. Cost is O(V x E), priced against the all-pairs work ceiling. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.closeness.write",
        display: "engram.algo.closeness.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Closeness centrality in the Wasserman-Faust form: how near a node is to every node it can reach, scaled by the fraction of the graph it reaches so a small tight cluster does not outrank the whole graph. Cost is O(V x E), priced against the all-pairs work ceiling. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.degree.mutate",
        display: "engram.algo.degree.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Degree centrality, weighted when a relationship weight property is given. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.degree.stats",
        display: "engram.algo.degree.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Degree centrality, weighted when a relationship weight property is given. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.degree.stream",
        display: "engram.algo.degree.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("degree", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Degree centrality, weighted when a relationship weight property is given. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.degree.write",
        display: "engram.algo.degree.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Degree centrality, weighted when a relationship weight property is given. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.eigenvector.mutate",
        display: "engram.algo.eigenvector.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Eigenvector centrality by power iteration: a node scores by the scores of those that point to it, all of them together a vector of length 1. Weighted when a relationship weight property is given. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.eigenvector.stats",
        display: "engram.algo.eigenvector.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Eigenvector centrality by power iteration: a node scores by the scores of those that point to it, all of them together a vector of length 1. Weighted when a relationship weight property is given. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.eigenvector.stream",
        display: "engram.algo.eigenvector.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("score", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Eigenvector centrality by power iteration: a node scores by the scores of those that point to it, all of them together a vector of length 1. Weighted when a relationship weight property is given. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.eigenvector.write",
        display: "engram.algo.eigenvector.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Eigenvector centrality by power iteration: a node scores by the scores of those that point to it, all of them together a vector of length 1. Weighted when a relationship weight property is given. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.knn.mutate",
        display: "engram.algo.knn.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("nodesCompared", ProcType::Int), c("nodesLeftOut", ProcType::Int), c("similarityPairs", ProcType::Int), c("exact", ProcType::Bool), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The nodes nearest to each by the values of `nodeProperties`: numbers, lists of whole numbers as sets, and lists of numbers or vectors. Every pair is looked at, unless `sampleRate` or `deltaThreshold` asks for an approximate search, and past the work ceiling the call is refused. Publishes into the result cache under a key, read by engram.algo.result.pairs; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.knn.stats",
        display: "engram.algo.knn.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("nodesCompared", ProcType::Int), c("nodesLeftOut", ProcType::Int), c("similarityPairs", ProcType::Int), c("exact", ProcType::Bool), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("similarityDistribution", ProcType::Map), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The nodes nearest to each by the values of `nodeProperties`: numbers, lists of whole numbers as sets, and lists of numbers or vectors. Every pair is looked at, unless `sampleRate` or `deltaThreshold` asks for an approximate search, and past the work ceiling the call is refused. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.knn.stream",
        display: "engram.algo.knn.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("node1", ProcType::Int), c("node2", ProcType::Int), c("similarity", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The nodes nearest to each by the values of `nodeProperties`: numbers, lists of whole numbers as sets, and lists of numbers or vectors. Every pair is looked at, unless `sampleRate` or `deltaThreshold` asks for an approximate search, and past the work ceiling the call is refused. One row a pair, each node's best first.",
    },
    ProcedureSignature {
        name: "engram.algo.knn.write",
        display: "engram.algo.knn.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeRelationshipType", ProcType::Str), c("writeProperty", ProcType::Str), c("nodesCompared", ProcType::Int), c("nodesLeftOut", ProcType::Int), c("relationshipsWritten", ProcType::Int), c("exact", ProcType::Bool), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The nodes nearest to each by the values of `nodeProperties`: numbers, lists of whole numbers as sets, and lists of numbers or vectors. Every pair is looked at, unless `sampleRate` or `deltaThreshold` asks for an approximate search, and past the work ceiling the call is refused. Makes a relationship of `writeRelationshipType` for each pair, with the similarity under `writeProperty`: all of them or none, and again each time it is called.",
    },
    ProcedureSignature {
        name: "engram.algo.kshortestpaths.stream",
        display: "engram.algo.kShortestPaths.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("index", ProcType::Int), c("sourceNode", ProcType::Int), c("targetNode", ProcType::Int), c("totalCost", ProcType::Float), c("nodeIds", ProcType::List), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The k shortest LOOPLESS routes between two nodes, by Yen's algorithm. Needs `sourceNode` and `targetNode`; `k` defaults to 1. Stream only — a route is not a per-node value, so there is nothing for the other three modes to write or summarise. Returns fewer than k rows when the graph holds fewer distinct routes.",
    },
    ProcedureSignature {
        name: "engram.algo.labelpropagation.mutate",
        display: "engram.algo.labelPropagation.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by synchronous label propagation. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.labelpropagation.stats",
        display: "engram.algo.labelPropagation.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by synchronous label propagation. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.labelpropagation.stream",
        display: "engram.algo.labelPropagation.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("communityId", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by synchronous label propagation. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.labelpropagation.write",
        display: "engram.algo.labelPropagation.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by synchronous label propagation. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.localclusteringcoefficient.mutate",
        display: "engram.algo.localClusteringCoefficient.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The local clustering coefficient of each node. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.localclusteringcoefficient.stats",
        display: "engram.algo.localClusteringCoefficient.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The local clustering coefficient of each node. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.localclusteringcoefficient.stream",
        display: "engram.algo.localClusteringCoefficient.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("coefficient", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The local clustering coefficient of each node. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.localclusteringcoefficient.write",
        display: "engram.algo.localClusteringCoefficient.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "The local clustering coefficient of each node. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.louvain.mutate",
        display: "engram.algo.louvain.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by Louvain modularity optimisation. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.louvain.stats",
        display: "engram.algo.louvain.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by Louvain modularity optimisation. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.louvain.stream",
        display: "engram.algo.louvain.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("communityId", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by Louvain modularity optimisation. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.louvain.write",
        display: "engram.algo.louvain.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Communities by Louvain modularity optimisation. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.nodesimilarity.mutate",
        display: "engram.algo.nodeSimilarity.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("nodesCompared", ProcType::Int), c("nodesLeftOut", ProcType::Int), c("similarityPairs", ProcType::Int), c("exact", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How alike two nodes are by the neighbours they share: JACCARD, OVERLAP or COSINE of the two sets, weighted when a relationship weight property is given. Exact. What it costs is counted before it runs, and past the work ceiling it is refused. Publishes into the result cache under a key, read by engram.algo.result.pairs; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.nodesimilarity.stats",
        display: "engram.algo.nodeSimilarity.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("nodesCompared", ProcType::Int), c("nodesLeftOut", ProcType::Int), c("similarityPairs", ProcType::Int), c("exact", ProcType::Bool), c("similarityDistribution", ProcType::Map), c("asOf", ProcType::Int), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How alike two nodes are by the neighbours they share: JACCARD, OVERLAP or COSINE of the two sets, weighted when a relationship weight property is given. Exact. What it costs is counted before it runs, and past the work ceiling it is refused. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.nodesimilarity.stream",
        display: "engram.algo.nodeSimilarity.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("node1", ProcType::Int), c("node2", ProcType::Int), c("similarity", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How alike two nodes are by the neighbours they share: JACCARD, OVERLAP or COSINE of the two sets, weighted when a relationship weight property is given. Exact. What it costs is counted before it runs, and past the work ceiling it is refused. One row a pair, each node's best first.",
    },
    ProcedureSignature {
        name: "engram.algo.nodesimilarity.write",
        display: "engram.algo.nodeSimilarity.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeRelationshipType", ProcType::Str), c("writeProperty", ProcType::Str), c("nodesCompared", ProcType::Int), c("nodesLeftOut", ProcType::Int), c("relationshipsWritten", ProcType::Int), c("exact", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How alike two nodes are by the neighbours they share: JACCARD, OVERLAP or COSINE of the two sets, weighted when a relationship weight property is given. Exact. What it costs is counted before it runs, and past the work ceiling it is refused. Makes a relationship of `writeRelationshipType` for each pair, with the similarity under `writeProperty`: all of them or none, and again each time it is called.",
    },
    ProcedureSignature {
        name: "engram.algo.pagerank.mutate",
        display: "engram.algo.pageRank.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "PageRank over a projection, by the power method. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.pagerank.stats",
        display: "engram.algo.pageRank.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "PageRank over a projection, by the power method. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.pagerank.stream",
        display: "engram.algo.pageRank.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("score", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "PageRank over a projection, by the power method. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.pagerank.write",
        display: "engram.algo.pageRank.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "PageRank over a projection, by the power method. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.project",
        display: "engram.algo.project",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("projection", ProcType::Str), c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("outsideProjection", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Build an in-memory projection from ROWS: `{name, nodeLabels, edges, orientation}`, where `edges` is a list of `{source, target, weight}`. Writes nothing. Lives until its statement ends; pass the YIELDed `projection` handle to an algorithm as `projection:`. Vertices come from `nodeLabels`, so an isolated node is still in the graph; a missing or non-numeric weight is refused, never defaulted.",
    },
    ProcedureSignature {
        name: "engram.algo.result.drop",
        display: "engram.algo.result.drop",
        args: &[a("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("dropped", ProcType::Bool)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Remove a cached algorithm result, and its file where it was kept.",
    },
    ProcedureSignature {
        name: "engram.algo.result.list",
        display: "engram.algo.result.list",
        args: &[],
        outputs: &[c("mutateKey", ProcType::Str), c("algorithm", ProcType::Str), c("asOf", ProcType::Int), c("nodeCount", ProcType::Int), c("bytes", ProcType::Int), c("stale", ProcType::Bool), c("kept", ProcType::Bool)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        // It lists each result by what that result was computed from, only
        // the ones `result.stream` would serve the session.
        properties: PropertyReads::CachedResult,
        description: "Every cached algorithm result, with the snapshot it describes, and whether it stays over a restart (`mutate` with `keep: true`): one of an earlier run has no `asOf` and is stale.",
    },
    ProcedureSignature {
        name: "engram.algo.result.pairs",
        display: "engram.algo.result.pairs",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("node1", ProcType::Int), c("node2", ProcType::Int), c("similarity", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::CachedResult,
        description: "Stream a cached result that is pairs of nodes by its key.",
    },
    ProcedureSignature {
        name: "engram.algo.result.stream",
        display: "engram.algo.result.stream",
        args: &[a("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("value", ProcType::Any), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::CachedResult,
        description: "Stream a cached algorithm result by its key.",
    },
    ProcedureSignature {
        name: "engram.algo.scc.mutate",
        display: "engram.algo.scc.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Strongly connected components by Kosaraju's two-pass algorithm: which nodes can reach each other FOLLOWING the arrows, where weakly connected components ignores direction. Components are labelled by their smallest node id, as WCC labels them, so the two are comparable. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.scc.stats",
        display: "engram.algo.scc.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Strongly connected components by Kosaraju's two-pass algorithm: which nodes can reach each other FOLLOWING the arrows, where weakly connected components ignores direction. Components are labelled by their smallest node id, as WCC labels them, so the two are comparable. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.scc.stream",
        display: "engram.algo.scc.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("componentId", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Strongly connected components by Kosaraju's two-pass algorithm: which nodes can reach each other FOLLOWING the arrows, where weakly connected components ignores direction. Components are labelled by their smallest node id, as WCC labels them, so the two are comparable. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.scc.write",
        display: "engram.algo.scc.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Strongly connected components by Kosaraju's two-pass algorithm: which nodes can reach each other FOLLOWING the arrows, where weakly connected components ignores direction. Components are labelled by their smallest node id, as WCC labels them, so the two are comparable. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.sssp.mutate",
        display: "engram.algo.sssp.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weighted shortest distance from a source node, by Dijkstra. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.sssp.stats",
        display: "engram.algo.sssp.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weighted shortest distance from a source node, by Dijkstra. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.sssp.stream",
        display: "engram.algo.sssp.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("distance", ProcType::Float), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weighted shortest distance from a source node, by Dijkstra. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.sssp.write",
        display: "engram.algo.sssp.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weighted shortest distance from a source node, by Dijkstra. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.trianglecount.mutate",
        display: "engram.algo.triangleCount.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How many triangles each node takes part in. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.trianglecount.stats",
        display: "engram.algo.triangleCount.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How many triangles each node takes part in. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.trianglecount.stream",
        display: "engram.algo.triangleCount.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("triangleCount", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How many triangles each node takes part in. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.trianglecount.write",
        display: "engram.algo.triangleCount.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "How many triangles each node takes part in. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.algo.wcc.mutate",
        display: "engram.algo.wcc.mutate",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("mutateKey", ProcType::Str), c("nodeCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weakly connected components, labelled by each component's smallest node id. Publishes into the result cache under a key; touches no keyspace row.",
    },
    ProcedureSignature {
        name: "engram.algo.wcc.stats",
        display: "engram.algo.wcc.stats",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeCount", ProcType::Int), c("relationshipCount", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("distribution", ProcType::Map), c("outsideProjection", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weakly connected components, labelled by each component's smallest node id. One summary row.",
    },
    ProcedureSignature {
        name: "engram.algo.wcc.stream",
        display: "engram.algo.wcc.stream",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("nodeId", ProcType::Int), c("node", ProcType::Node), c("componentId", ProcType::Int), c("asOf", ProcType::Int)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weakly connected components, labelled by each component's smallest node id. One row per node, ascending by node id.",
    },
    ProcedureSignature {
        name: "engram.algo.wcc.write",
        display: "engram.algo.wcc.write",
        args: &[opt("config", ProcType::Map)],
        outputs: &[c("writeProperty", ProcType::Str), c("nodesWritten", ProcType::Int), c("iterations", ProcType::Int), c("converged", ProcType::Bool), c("asOf", ProcType::Int), c("committedAt", ProcType::Int)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: ALGO,
        description: "Weakly connected components, labelled by each component's smallest node id. Persists as a node property, after the computation. The whole write-back is ONE atomic statement — `writeBatchSize` bounds the chunk the write loop works in, not a transaction boundary — so a failure leaves nothing behind rather than half a graph annotated.",
    },
    ProcedureSignature {
        name: "engram.checkpoint",
        display: "engram.checkpoint",
        args: &[],
        outputs: &[
            c("spilled", ProcType::Int),
            c("segments", ProcType::Int),
            c("resident", ProcType::Int),
            c("tail", ProcType::Int),
        ],
        mode: ProcMode::Write,
        scope: Scope::Server,
        properties: PropertyReads::NoProperty,
        description: "Forces a checkpoint of the whole store and reports what it moved. Acts on every tenant's data at once, so only a server administrator may call it.",
    },
    ProcedureSignature {
        name: "engram.constraints.check",
        display: "engram.constraints.check",
        args: &[],
        outputs: &[
            c("constraint", ProcType::Str),
            c("state", ProcType::Str),
            c("members", ProcType::Int),
            c("noMarkerOwed", ProcType::Int),
            c("unmarked", ProcType::Int),
            c("shared", ProcType::Int),
            c("mismatched", ProcType::Int),
            c("sample", ProcType::List),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::WholeGraph,
        description: "Checks the markers of every uniqueness and key constraint of the graph, member by member: \
                      by constraint, the members with no marker, those whose tuple another member's marker \
                      holds, and those whose marker names another owner.",
    },
    ProcedureSignature {
        name: "engram.export.file",
        display: "engram.export.file",
        args: &[
            a("label", ProcType::Str),
            a("file", ProcType::Str),
            opt("options", ProcType::Map),
        ],
        outputs: &[
            c("file", ProcType::Str),
            c("rows", ProcType::Int),
            c("sealed", ProcType::Bool),
            c("keyId", ProcType::Str),
            c("decrypted", ProcType::List),
            c("withheld", ProcType::List),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::AsReturned,
        description: "Writes the nodes of a label — every property, or `{properties: [...]}` — to the file of that name in the server's export directory ([export] dir), one JSON object per node or, with `{format: 'parquet'}`, a Parquet file of one row per node; with `{relationships: true}` the first argument names a relationship type, and the file holds its relationships as JSON lines. Reports what it wrote. Each is read as `RETURN n` reads it, under the session's scope. Sealed under the graph's own key by default; `{cleartext: true}` writes it in the clear, and needs DECRYPT on every encrypted property it holds. Needs the EXPORT grant on the graph, and is on the audit trail with the encrypted properties that left decrypted.",
    },
    ProcedureSignature {
        name: "engram.export.nodes",
        display: "engram.export.nodes",
        args: &[a("label", ProcType::Str), opt("options", ProcType::Map)],
        outputs: &[
            c("id", ProcType::Int),
            c("elementId", ProcType::Str),
            c("labels", ProcType::List),
            c("properties", ProcType::Map),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::AsReturned,
        description: "Streams the nodes of a label to the client, one row per node — every property, or `{properties: [...]}` — in the clear, as any result is: each read as `RETURN n` reads it, an encrypted property only to a session holding DECRYPT on it, and what the session's scope hides left out. On the audit trail with the encrypted properties that left decrypted.",
    },
    ProcedureSignature {
        name: "engram.export.relationships",
        display: "engram.export.relationships",
        args: &[a("type", ProcType::Str), opt("options", ProcType::Map)],
        outputs: &[
            c("id", ProcType::Int),
            c("elementId", ProcType::Str),
            c("type", ProcType::Str),
            c("startId", ProcType::Int),
            c("endId", ProcType::Int),
            c("properties", ProcType::Map),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::AsReturned,
        description: "Streams the relationships of a type to the client, one row per relationship — its ends, and every property or `{properties: [...]}` — in the clear, as any result is: each read as `RETURN r` reads it, an encrypted property only to a session holding DECRYPT on it, and what the session's scope hides left out. On the audit trail with the encrypted properties that left decrypted.",
    },
    ProcedureSignature {
        name: "engram.follower.advance",
        display: "engram.follower.advance",
        args: &[a("stream", ProcType::Str), a("appliedThrough", ProcType::Int)],
        outputs: &[
            c("below", ProcType::Int),
            c("moved", ProcType::Bool),
            c("cleared", ProcType::Int),
            c("unapplied", ProcType::Int),
        ],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Raise the caller's follower stream's mark so every seq at or under appliedThrough \
                      reads as applied, and clear the seq rows under it; never lowers it. Yields the mark \
                      (every seq below `below` applied), whether it moved, the rows cleared, and the seqs \
                      passed with no row (never applied: a gap in the follower's log). The follower role of \
                      the graph's realm.",
    },
    ProcedureSignature {
        name: "engram.follower.streams",
        display: "engram.follower.streams",
        args: &[],
        outputs: &[
            c("stream", ProcType::Str),
            c("below", ProcType::Int),
            c("first", ProcType::Int),
            c("pending", ProcType::Int),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "The caller's follower streams in this graph, where each stands: every seq below \
                      `below` applied, the lowest seq it applied, and the seqs applied at or above the mark. \
                      The follower role of the graph's realm.",
    },
    ProcedureSignature {
        name: "engram.fulltext.search",
        display: "engram.fulltext.search",
        args: &[
            a("indexName", ProcType::Str),
            a("query", ProcType::Str),
            opt("options", ProcType::Map),
        ],
        outputs: &[
            c("node", ProcType::Node),
            c("id", ProcType::Int),
            c("elementId", ProcType::Str),
            c("score", ProcType::Float),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Fulltext search over the nodes of a declared fulltext index, its query read as \
                      plain words: `{skip, limit, analyzer}` options, and a null query yields no rows.",
    },
    ProcedureSignature {
        name: "engram.identity.adopt",
        display: "engram.identity.adopt",
        args: &[a("node", ProcType::Node), a("elementId", ProcType::Str)],
        outputs: &[c("node", ProcType::Node)],
        mode: ProcMode::Write,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Give a node an imported identity: the element id it had elsewhere (a Neo4j \
                      elementId), which elementId() then answers and a seek by element id finds. Set \
                      once, unique in the graph, never engram's own n:/r: form; over Bolt, the \
                      tenant_admin role of the graph's realm. Yields the node.",
    },
    ProcedureSignature {
        name: "engram.load.csv",
        display: "engram.load.csv",
        args: &[a("url", ProcType::Str), opt("options", ProcType::Map)],
        outputs: &[c("row", ProcType::Any), c("line", ProcType::Int), c("leftOut", ProcType::Int), c("file", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NoProperty,
        description: "Reads a CSV file of the graph's folder in the server's CSV directory ([load_csv] dir), one row per record: what `LOAD CSV` calls. `url` is `file:///NAME`. `row` is a list of the record's fields or, with `{headers: true}`, a map of them by the first record's; `{fieldTerminator: ';'}` parts them by another character than a comma. `line` is the record's number, the headers counted, and `leftOut` how many of its fields had no header. `file` is `url` as it was given. Needs the IMPORT grant on the graph, and each file opened is on the audit trail.",
    },
    ProcedureSignature {
        name: "engram.rerank.maxsim",
        display: "engram.rerank.maxsim",
        args: &[
            a("query", ProcType::Any),
            a("candidates", ProcType::List),
            opt("options", ProcType::Map),
        ],
        outputs: &[c("node", ProcType::Node), c("score", ProcType::Float)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::ConfigKeys(&["property"]),
        description: "Late interaction's rerank next to the data: each candidate's token \
                      matrix (the `property` option) scored against the query's by MaxSim, \
                      the best `k` returned best first. No matrix leaves the engine.",
    },
    ProcedureSignature {
        name: "engram.search.hybrid",
        display: "engram.search.hybrid",
        args: &[a("spec", ProcType::Map)],
        outputs: &[
            c("node", ProcType::Node),
            c("score", ProcType::Float),
            c("rrf", ProcType::Float),
            c("sources", ProcType::List),
            c("ranks", ProcType::Map),
            c("overlap", ProcType::Float),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::NamedIndexes,
        description: "Several searches of one query — vector (several indexes of one space \
                      merged by score) and fulltext — fused by reciprocal rank, as the \
                      application's seed stage fuses them.",
    },
    ProcedureSignature {
        name: "engram.snapshot.list",
        display: "engram.snapshot.list",
        args: &[],
        outputs: &[
            c("name", ProcType::Str),
            c("bookmark", ProcType::Str),
            c("expiresInSeconds", ProcType::Int),
        ],
        mode: ProcMode::Read,
        scope: Scope::Server,
        properties: PropertyReads::NoProperty,
        description: "Every pinned point-in-time snapshot, by name.",
    },
    ProcedureSignature {
        name: "engram.snapshot.pin",
        display: "engram.snapshot.pin",
        args: &[a("name", ProcType::Str), a("ttlSeconds", ProcType::Int)],
        outputs: &[c("name", ProcType::Str), c("bookmark", ProcType::Str)],
        mode: ProcMode::Read,
        scope: Scope::Server,
        properties: PropertyReads::NoProperty,
        description: "Pin the graph as it stands now under a name, for ttlSeconds, and return \
                      the bookmark to read it at: compaction keeps every version it can read.",
    },
    ProcedureSignature {
        name: "engram.snapshot.release",
        display: "engram.snapshot.release",
        args: &[a("name", ProcType::Str)],
        outputs: &[c("released", ProcType::Bool)],
        mode: ProcMode::Read,
        scope: Scope::Server,
        properties: PropertyReads::NoProperty,
        description: "Release a pinned snapshot.",
    },
    ProcedureSignature {
        name: "engram.snapshot.run",
        display: "engram.snapshot.run",
        args: &[
            a("bookmark", ProcType::Str),
            a("statement", ProcType::Str),
            opt("params", ProcType::Map),
        ],
        outputs: &[c("value", ProcType::Map)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::InnerStatement(1),
        description: "Run a read statement against the graph as it stood at a bookmark's \
                      point, yielding each row as a map.",
    },
    ProcedureSignature {
        name: "engram.sparse.search",
        display: "engram.sparse.search",
        args: &[
            a("indexName", ProcType::Str),
            a("query", ProcType::Any),
            a("k", ProcType::Int),
            opt("options", ProcType::Map),
        ],
        outputs: &[c("node", ProcType::Node), c("score", ProcType::Float)],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "The best `k` nodes of a SPARSE index by dot product with the query \
                      (a SPARSE, or its {term: weight} map), best first; `{idf: true}` \
                      weighs each query term by its inverse document frequency.",
    },
    ProcedureSignature {
        name: "engram.stats.property",
        display: "engram.stats.property",
        args: &[a("label", ProcType::Str), a("property", ProcType::Str)],
        outputs: &[
            c("rows", ProcType::Int),
            c("nonNull", ProcType::Int),
            c("distinct", ProcType::Float),
            c("nullFraction", ProcType::Float),
            c("mostCommon", ProcType::List),
            c("histogram", ProcType::List),
            c("types", ProcType::Map),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::PropertyArg(1),
        description: "The planner's sketch of one property over one label: its rows, \
                      distinct values (HyperLogLog), most common values with their \
                      shares, and equi-depth histogram bounds.",
    },
    ProcedureSignature {
        name: "engram.vector.search",
        display: "engram.vector.search",
        args: &[
            a("indexName", ProcType::Str),
            a("k", ProcType::Int),
            a("query", ProcType::List),
            opt("options", ProcType::Map),
        ],
        outputs: &[
            c("node", ProcType::Node),
            c("id", ProcType::Int),
            c("elementId", ProcType::Str),
            c("score", ProcType::Float),
        ],
        mode: ProcMode::Read,
        scope: Scope::Graph,
        properties: PropertyReads::IndexArg(0),
        description: "Vector search filtered INSIDE the index: `{filter: [[prop, op, value], …] or \
                      {prop: value}, space, exact, efSearch}`, over the properties the index declared with WITH. \
                      Returns min(k, matching) rows. A null query yields no rows.",
    },
];

/// The signature of `name`, if the engine implements it.
///
/// `name` must be the lower-cased, dot-joined spelling the parser produces.
#[must_use]
pub fn lookup(name: &str) -> Option<&'static ProcedureSignature> {
    match CATALOG.binary_search_by(|s| s.name.cmp(name)) {
        Ok(i) => Some(&CATALOG[i]),
        Err(_) => None,
    }
}

/// Whether calling `name` leaves the graph unchanged.
///
/// **AN UNKNOWN NAME IS NOT READ-ONLY.** This fails closed: a procedure the
/// catalogue has never heard of is refused at run time anyway, and classifying
/// it as read-only in the meantime would admit it to a read transaction on the
/// strength of nothing at all.
#[must_use]
pub fn is_read_only(name: &str) -> bool {
    match lookup(name) {
        Some(s) => s.mode.is_read_only(),
        None => false,
    }
}

/// Every implemented procedure name, in catalogue order.
pub fn names() -> impl Iterator<Item = &'static str> {
    CATALOG.iter().map(|s| s.name)
}
