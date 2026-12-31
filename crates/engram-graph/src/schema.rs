//! Schema: indexes, constraints, and the two procedures the corpus calls.
//!
//! The census is blunt: exactly two `db.*` procedures are ever called —
//! `db.index.vector.queryNodes` and `db.index.fulltext.queryNodes` — and
//! `CREATE CONSTRAINT` appears at 294 sites. This module gives all three a
//! real implementation over the facade.
//!
//! Uniqueness is enforced AT THE WRITE, and the single-shard synchronous
//! interpreter makes each statement atomic by construction — the property
//! the incumbent's `MERGE` sites assume and Neo4j provides with locks.
//! Creating a constraint validates the EXISTING population too, which is the
//! half that can silently lie, and does it ONLINE: enforced from its first
//! transaction, the population checked in short batches, then declared built
//! (see `Graph::create_constraint`).

use std::collections::BTreeMap;

use engram_cypher::stmt::{ConstraintKind, SchemaCmd};
use engram_cypher::{Value, json};
use engram_observe::{counted, crash_point, sometimes};
use engram_store::StoredValue;
use engram_store::fulltext::analyzers::Analyzer;

use crate::{Graph, GraphError};

/// One hit of a vector search: the node id, its exact score, and the node
/// itself when the caller asked for it built.
pub type VectorHit = (u64, f64, Option<Value>);

/// A vector index's similarity function — Neo4j's `vector.similarity_function`.
///
/// It decides the SCORE a query returns as well as the ranking, and the score
/// is on Neo4j's scale for both: `(1 + cos) / 2` for cosine and
/// `1 / (1 + d²)` for euclidean, each in `[0, 1]` with 1 the best match. An
/// application that merges an index query with `vector.similarity.cosine` (as
/// an exact arm beside an approximate one) needs the two on one scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Similarity {
    /// Cosine — the default, as in Neo4j.
    #[default]
    Cosine,
    /// Euclidean distance.
    Euclidean,
    /// The raw inner product — an Engram extension (`'dot'`), for vectors
    /// whose magnitude carries meaning, such as MUVERA's fixed-dimensional
    /// encodings of a late-interaction model's token vectors. Vectors are held
    /// as given, not normalised; the score is the inner product itself,
    /// unbounded, higher better. Answered by the exact scan: the HNSW here
    /// measures cosine.
    Dot,
}

impl Similarity {
    /// The name `SHOW INDEXES` and the stored row use.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Similarity::Cosine => "COSINE",
            Similarity::Euclidean => "EUCLIDEAN",
            Similarity::Dot => "DOT",
        }
    }
}

/// A vector index's configuration, from `OPTIONS {indexConfig: {…}}`.
///
/// Every field is `None` (or the default) when the statement did not set it,
/// and only a set field is written to the stored row, so an index created
/// without OPTIONS stores exactly the row it always did — the same vintage
/// rule the fulltext `scoring` field follows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VectorConfig {
    /// `vector.dimensions`: when set, a query of another length is refused and
    /// a stored vector of another length is never indexed.
    pub dimensions: Option<usize>,
    /// `vector.similarity_function`.
    pub similarity: Similarity,
    /// `vector.quantization.enabled`. When `true` the index holds `int8`
    /// codes with a per-vector scale instead of `f32` — a quarter of the
    /// vector bytes — and still rescores every candidate exactly from the
    /// stored property. Off unless declared.
    pub quantization: Option<bool>,
    /// `vector.quantization.type`: which codes, when declared — see
    /// [`VectorConfig::codes`] for how it combines with `enabled`.
    pub quantization_type: Option<Quantization>,
    /// `vector.default_search_expansion_factor`, in hundredths: candidates
    /// fetched per result asked for, all rescored exactly. See
    /// [`VectorConfig::expansion`] for the default.
    pub expansion_pct: Option<u32>,
    /// `vector.hnsw.m`: connections per node above level 0 (level 0 gets
    /// twice as many).
    pub hnsw_m: Option<usize>,
    /// `vector.hnsw.ef_construction`: the build-time beam width.
    pub hnsw_ef_construction: Option<usize>,
    /// `engram.space`: the embedding space the vectors belong to, such as
    /// `'bgem3@1'`. Stored and reported for the pipeline to check against.
    pub space: Option<String>,
    /// The ADDITIONAL properties declared with `WITH [n.a, …]`: the only
    /// properties a filtered search may test inside the index. Held with the
    /// configuration so the index's identity (and its cache key) covers them.
    pub filter_props: Vec<String>,
    /// A RELATIONSHIP vector index (`FOR ()-[r:T]-()`): the index's `labels`
    /// are relationship types, and it is queried with
    /// `db.index.vector.queryRelationships`. Its definition row is written
    /// under its own kind, so a build that predates it skips the row rather
    /// than reading it as a node index.
    pub on_relationships: bool,
}

/// What a vector index holds its vectors as — Neo4j's
/// `vector.quantization.type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantization {
    /// `f32`.
    None,
    /// `int8` codes with a per-vector scale: a quarter of the bytes.
    Scalar,
    /// One sign bit per component: a thirty-second of the bytes. Cosine only.
    Binary,
}

impl Quantization {
    /// The name the option takes and `SHOW INDEXES` reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Quantization::None => "none",
            Quantization::Scalar => "scalar",
            Quantization::Binary => "binary",
        }
    }

    fn parse(s: &str) -> Option<Quantization> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Some(Quantization::None),
            "scalar" => Some(Quantization::Scalar),
            "binary" => Some(Quantization::Binary),
            _ => None,
        }
    }
}

impl VectorConfig {
    /// The codes the index holds: the declared type; else `int8` when
    /// `vector.quantization.enabled` is true; else `f32`. The default is
    /// `f32`, not Neo4j 2026's binary — an owner decision the plan records.
    #[must_use]
    pub fn codes(&self) -> Quantization {
        match (self.quantization_type, self.quantization) {
            (Some(t), _) => t,
            (None, Some(true)) => Quantization::Scalar,
            (None, _) => Quantization::None,
        }
    }

    /// Candidates fetched per result asked for, every one rescored exactly
    /// from the stored property: the declared factor, else 2 for `f32` and
    /// `int8` (the measured oversample, X2's recall of 1.0 at 1024
    /// dimensions) and 3 for sign bits (Neo4j's binary default: signs rank
    /// more coarsely, so more candidates are rescored).
    #[must_use]
    pub fn expansion(&self) -> f64 {
        match (self.expansion_pct, self.codes()) {
            (Some(p), _) => f64::from(p) / 100.0,
            (None, Quantization::Binary) => 3.0,
            (None, _) => crate::vector_index::VECTOR_OVERSAMPLE as f64,
        }
    }
}

/// A stored index definition.
#[derive(Debug, Clone, PartialEq)]
pub enum IndexDef {
    /// A vector index over one or more labels (a node with ANY of them) and
    /// one property.
    Vector {
        /// The labels, `FOR (n:A|B)`; one for the common case.
        labels: Vec<String>,
        /// The property carrying the embedding (a float list).
        prop: String,
        /// What `OPTIONS` declared.
        config: VectorConfig,
    },
    /// A fulltext index over labels × properties.
    Fulltext {
        /// The labels (OR), or the relationship TYPES when
        /// `on_relationships`.
        labels: Vec<String>,
        /// The properties.
        props: Vec<String>,
        /// How matches are scored.
        ///
        /// **STAMPED AT CREATE AND PERSISTED, never read from a lever at query
        /// time.** Two servers with different settings would otherwise score
        /// the same index differently, and a rolling upgrade would re-rank
        /// mid-query-set. Absent in the stored row means [`Scoring::Tf`], so
        /// every index created before this field existed keeps the scoring it
        /// has always had — the same vintage rule `on_rel` uses.
        scoring: Scoring,
        /// How its texts are taken apart into words, for as long as it stands.
        /// One other than the default is stored as a kind of its own,
        /// `fulltext_by` or `rel_fulltext_by`, which a build that knows none
        /// passes over: the kind `fulltext` with a further key it would answer
        /// by the default, and so with other documents.
        analyzer: Analyzer,
        /// Whether its documents are RELATIONSHIPS
        /// (`db.index.fulltext.queryRelationships`). Stored as a kind of its
        /// own, `rel_fulltext`, which a build that knows none passes over: the
        /// kind `fulltext` with a further key it would read as an index over
        /// nodes. Scored by [`Scoring::Bm25`] and by nothing else.
        on_relationships: bool,
    },
    /// A range index (accepted and stored; the scan planner consumes the
    /// node-scoped ones).
    Range {
        /// The label — or the relationship TYPE when `on_relationships`.
        label: String,
        /// The properties.
        props: Vec<String>,
        /// Whether this indexes RELATIONSHIPS. Stored as `on_rel` (absent =
        /// nodes, matching every row written before the field existed) so
        /// `SHOW INDEXES` reports the true scope and the node scan planner
        /// can skip rel indexes instead of applying them to the wrong
        /// population — CREATE used to discard this bit.
        on_relationships: bool,
    },
    /// A trigram index over one label + property — what makes `=~`,
    /// `CONTAINS` and `ENDS WITH` seekable instead of scans.
    Trigram {
        /// The label.
        label: String,
        /// The property, which must hold strings. Rows carrying a non-string
        /// value under it disable the index rather than shrinking its answer;
        /// see `engram_store::trigram`.
        prop: String,
    },
    /// A point index over one label + property: the nodes by where their points
    /// are (`point_index`), for a distance, a box and an equality.
    Point {
        /// The label.
        label: String,
        /// The property. A node that has another value than a point under it, of
        /// whatever label, keeps the index from being asked.
        prop: String,
    },
    /// A sparse index (D8) over one label + a SPARSE property: an inverted
    /// index of term ids, searched by `engram.sparse.search`.
    Sparse {
        /// The label.
        label: String,
        /// The property holding SPARSE values; a row holding anything else
        /// is not in the index.
        prop: String,
        /// Its settings: codes, expansion and filter properties.
        config: SparseConfig,
    },
}

/// A sparse index's settings, from its `OPTIONS` and `WITH` list. The default
/// is what an index declared without either holds: `f32` weights, answered
/// exactly, with no filter properties.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SparseConfig {
    /// `sparse.quantization.enabled`: the postings hold one byte a weight
    /// (a per-term affine code) instead of four. The search then ranks by
    /// the codes and RESCORES its candidates exactly from the stored values,
    /// so a score never changes; which candidates are found may.
    pub quantized: bool,
    /// `sparse.default_search_expansion_factor` in hundredths: candidates
    /// rescored per result asked for, over codes. `None` is 2.
    pub expansion_pct: Option<u32>,
    /// The `WITH [...]` additional properties a search may filter on inside
    /// the index. Empty without one.
    pub filter_props: Vec<String>,
}

impl SparseConfig {
    /// Candidates ranked by the codes and rescored, per result asked for.
    #[must_use]
    pub fn expansion(&self) -> f64 {
        match self.expansion_pct {
            Some(p) => f64::from(p) / 100.0,
            None => 2.0,
        }
    }
}

/// How a fulltext index scores a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scoring {
    /// Raw summed term frequency — what every index created before BM25
    /// existed uses, and what they keep.
    ///
    /// A term appearing in every document counts as much as one appearing in
    /// three, and a long document outranks a short one for being long. Both
    /// are why `Bm25` is the default for anything new.
    #[default]
    Tf,
    /// Okapi BM25 with Lucene's parameters and idf.
    Bm25,
}

/// A DECLARED range index, as the catalogue holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RangeIndexDef {
    /// The index's name, as `CREATE INDEX <name> ...` gave it.
    pub(crate) name: String,
    /// The label the index is scoped to.
    pub(crate) label: String,
    /// The indexed properties, in declaration order.
    pub(crate) props: Vec<String>,
}

/// The declared indexes a planner hint may name, as
/// [`Graph::index_hint_unserved`] looks them up (ledger L-2124): read from the
/// catalogue once and cached as the range catalogue is, cleared by every
/// index DDL, so a hinted statement looks its hints up in a set and does not
/// scan and decode the catalogue, about 900 definitions on the production
/// mirror.
#[derive(Debug, Default)]
pub(crate) struct HintCatalogue {
    /// Every declared range index, as `(on_relationships, label or type,
    /// properties in order)`.
    range: std::collections::BTreeSet<(bool, String, Vec<String>)>,
    /// Every declared text (trigram) index, a node's, as `(label,
    /// property)`.
    text: std::collections::BTreeSet<(String, String)>,
    /// Every declared point index, as `(label, property)`.
    point: std::collections::BTreeSet<(String, String)>,
}

impl HintCatalogue {
    /// The label and the property of each declared point index.
    pub(crate) fn points(&self) -> impl Iterator<Item = (&str, &str)> {
        self.point.iter().map(|(label, prop)| (label.as_str(), prop.as_str()))
    }

    /// Whether a point index over `label`'s `prop` is declared.
    pub(crate) fn is_point(&self, label: &str, prop: &str) -> bool {
        self.points().any(|(of, at)| of == label && at == prop)
    }

    /// The type and the first property of each declared range index over
    /// relationships.
    pub(crate) fn over_relationships(&self) -> impl Iterator<Item = (&str, &str)> {
        let from = (true, String::new(), Vec::new());
        self.range.range(from..).filter_map(|(_, ty, props)| Some((ty.as_str(), props.first()?.as_str())))
    }

    /// Whether a range index over the relationships of type `ty` has `prop` first.
    pub(crate) fn is_over_relationships(&self, ty: &str, prop: &str) -> bool {
        self.over_relationships().any(|(of, first)| of == ty && first == prop)
    }
}

/// A catalogue of declared indexes a graph keeps, read from its `idx:` rows,
/// and the generation of its index DDL it was read in: the planner's range
/// catalogue, its trigram catalogue, and the one planner hints are looked
/// up in ([`HintCatalogue`]).
///
/// A statement that found nothing kept scans the rows and keeps what it
/// read; a `CREATE` or `DROP INDEX` on another worker that commits and
/// clears the cache between that scan and its keeping would otherwise be
/// undone by it, the catalogue from before the change kept until the next
/// index DDL (L-2124's re-review, for hints; ledger L-2145, for the range
/// and trigram catalogues): an index just declared refused to every hint
/// naming it and planned by no statement, or a dropped index's definition
/// still consulted. Each clear moves the generation, under the cell's lock,
/// and a scan keeps what it read only if the generation it began in is
/// still the cache's, compared under the same lock.
#[derive(Debug)]
pub(crate) struct CatalogueCache<T> {
    /// How many times index DDL has cleared the cache.
    generation: u64,
    /// The catalogue kept, read in `generation`.
    kept: Option<T>,
}

impl<T> Default for CatalogueCache<T> {
    fn default() -> Self {
        CatalogueCache {
            generation: 0,
            kept: None,
        }
    }
}

impl<T> CatalogueCache<T> {
    /// Let go of the catalogue kept, after an index's declaration or drop
    /// has committed: a scan begun before this keeps nothing.
    pub(crate) fn forget(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.kept = None;
    }

    /// The catalogue kept, if one is.
    pub(crate) fn kept(&self) -> Option<&T> {
        self.kept.as_ref()
    }

    /// The generation a scan begun now is read in.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Keep `read`, a catalogue scanned in `generation`, unless index DDL has
    /// cleared the cache since: whether it was kept.
    pub(crate) fn keep_if_unmoved(&mut self, generation: u64, read: T) -> bool {
        if self.generation != generation {
            return false;
        }
        self.kept = Some(read);
        true
    }

    /// Keep `lent`, a catalogue a point-in-time view is given by its graph
    /// ([`Graph::lend_declared_catalogue`]): the view's own cache, which no
    /// index DDL clears, the view declaring none.
    pub(crate) fn lend(&mut self, lent: T) {
        self.kept = Some(lent);
    }
}

/// The [`HintCatalogue`] a graph keeps ([`CatalogueCache`]).
pub(crate) type HintCatalogueCache = CatalogueCache<std::sync::Arc<HintCatalogue>>;

/// Which kept catalogue a test's race hook runs inside the read of
/// ([`CatalogueCache`]).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogueRead {
    /// The one planner hints are looked up in.
    Hint,
    /// The planner's range catalogue.
    Range,
    /// The planner's trigram catalogue.
    Trigram,
}

/// What a test runs inside a read of a kept catalogue of declared indexes,
/// between its scan and its keeping: where another worker's `CREATE` or
/// `DROP INDEX` lands in production.
#[cfg(test)]
type CatalogueRaceHook = Box<dyn FnOnce(&Graph)>;

#[cfg(test)]
std::thread_local! {
    static CATALOGUE_RACE_HOOK: std::cell::RefCell<Option<(CatalogueRead, CatalogueRaceHook)>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the armed race hook, once, if it is armed for the read of `which`.
#[cfg(test)]
pub(crate) fn catalogue_race_seam(which: CatalogueRead, g: &Graph) {
    let armed = CATALOGUE_RACE_HOOK.with(|h| {
        let mut h = h.borrow_mut();
        match h.take() {
            Some((at, hook)) if at == which => Some(hook),
            other => {
                *h = other;
                None
            }
        }
    });
    if let Some(hook) = armed {
        hook(g);
    }
}

/// Which arm answered a vector query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorArm {
    /// Exact brute-force cosine over the eligible population.
    Exact,
    /// The HNSW index.
    Ann {
        /// Whether this query (re)built the index (first use, a mutation
        /// since the last build, or a different query dimension).
        rebuilt: bool,
    },
    /// A FILTERED search the HNSW could not satisfy (too few of its
    /// candidates passed), answered by scoring every passing row exactly.
    AnnThenExact {
        /// As for [`VectorArm::Ann`].
        rebuilt: bool,
    },
}

/// The vector planner's account of one query — returned WITH the result, so
/// "which arm answered" is a fact the caller holds rather than a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorPlan {
    /// Dimension-matched vectors considered.
    pub eligible: usize,
    /// Rows skipped (no vector, wrong dimension, zero norm).
    pub skipped: usize,
    /// The arm that answered.
    pub arm: VectorArm,
    /// For a filtered search, how many indexed rows passed the filter;
    /// `None` for an unfiltered one.
    pub passing: Option<usize>,
}

/// A stored constraint.
#[derive(Debug, Clone, PartialEq)]
pub struct ConstraintDef {
    /// The label — or the relationship TYPE when `on_relationships`.
    pub label: String,
    /// The properties (one, or a composite tuple).
    pub props: Vec<String>,
    /// What is required.
    pub kind: ConstraintKind,
    /// The type a [`ConstraintKind::Typed`] requires, and no other kind.
    pub of_type: Option<engram_cypher::types::constraint::PropertyType>,
    /// Whether this constrains RELATIONSHIPS (of type `label`) rather than
    /// nodes. Enforced against the matching population — the node path never
    /// sees a rel constraint and vice versa, so neither silently no-ops.
    pub on_relationships: bool,
}

/// A constraint as ENFORCEMENT holds it: the definition plus its name (the
/// schema-row key), the name-derived marker-family digest, and whether the
/// marker family is built. `markers_built == false` (v1, written before the
/// marker protocol) keeps the O(population) walk until upgraded — a marker
/// MISS on an unbacked constraint must never read as "no duplicate".
#[derive(Clone)]
pub(crate) struct LoadedConstraint {
    pub(crate) name: String,
    pub(crate) def: ConstraintDef,
    pub(crate) digest: [u8; 8],
    pub(crate) markers_built: bool,
    /// Still being built online (see `Graph::create_constraint`): enforced
    /// and marked by every write, but its population not yet all checked, so
    /// a marker MISS proves nothing and the fsck does not hold it to one.
    pub(crate) building: bool,
}

/// Neo4j's code for a `CREATE CONSTRAINT` or `CREATE INDEX` refused because
/// its rule, an equivalent one or its name already stands (ledger L-2376), and
/// for a drop of none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaRefusalCode {
    /// The same rule under the same name, without `IF NOT EXISTS`.
    EquivalentSchemaRuleAlreadyExists,
    /// An equivalent constraint under another name; or, to a range index, a
    /// uniqueness or key constraint over its schema, whose own index it
    /// would be.
    ConstraintAlreadyExists,
    /// An equivalent index under another name; or, to a uniqueness or key
    /// constraint, a range index over its schema that is no constraint's.
    IndexAlreadyExists,
    /// The name is a constraint's.
    ConstraintWithNameAlreadyExists,
    /// The name is an index's.
    IndexWithNameAlreadyExists,
    /// A `DROP INDEX` of a name no index has, or none the session is shown.
    IndexDropFailed,
    /// A `DROP CONSTRAINT` of a name no constraint has, or none the session is
    /// shown.
    ConstraintDropFailed,
    /// A wait for an index of a name none has, or none the session is shown.
    IndexNotFound,
    /// A wait for an index whose time was up before the index was built.
    ProcedureTimedOut,
}

/// The refusal of a drop of `name`, which names no constraint, or no index, the
/// session is shown: the same for one that is hidden and one there is none of.
fn nothing_to_drop(constraint: bool, name: &str) -> GraphError {
    GraphError::SchemaRefused(SchemaRefusal {
        code: if constraint { SchemaRefusalCode::ConstraintDropFailed } else { SchemaRefusalCode::IndexDropFailed },
        message: format!("`{name}` does not exist"),
    })
}

impl SchemaRefusalCode {
    /// The status a server answers with: Neo4j's.
    pub fn status(self) -> &'static str {
        match self {
            SchemaRefusalCode::EquivalentSchemaRuleAlreadyExists => {
                "Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists"
            }
            SchemaRefusalCode::ConstraintAlreadyExists => "Neo.ClientError.Schema.ConstraintAlreadyExists",
            SchemaRefusalCode::IndexAlreadyExists => "Neo.ClientError.Schema.IndexAlreadyExists",
            SchemaRefusalCode::ConstraintWithNameAlreadyExists => {
                "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists"
            }
            SchemaRefusalCode::IndexWithNameAlreadyExists => "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
            // Neo4j's, a database error: no driver runs one again.
            SchemaRefusalCode::IndexDropFailed => "Neo.DatabaseError.Schema.IndexDropFailed",
            SchemaRefusalCode::ConstraintDropFailed => "Neo.DatabaseError.Schema.ConstraintDropFailed",
            SchemaRefusalCode::IndexNotFound => "Neo.ClientError.Schema.IndexNotFound",
            SchemaRefusalCode::ProcedureTimedOut => "Neo.ClientError.Procedure.ProcedureTimedOut",
        }
    }
}

/// A refused schema create ([`GraphError::SchemaRefused`]): Neo4j's code,
/// and its message with the rule written as engram holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaRefusal {
    /// Which refusal.
    pub code: SchemaRefusalCode,
    /// What a client is told.
    pub message: String,
}

/// A rule a schema create declares, decided by [`RuleCatalogue::decide`].
#[derive(Clone, Copy)]
pub(crate) enum NewRule<'a> {
    Constraint(&'a ConstraintDef),
    Index(&'a IndexDef),
}

/// What a schema create does (ledger L-2376).
#[derive(Debug)]
pub(crate) enum Decision {
    /// Its rule is declared.
    Make,
    /// Nothing, under `IF NOT EXISTS`: its rule, an equivalent one or its name
    /// stands. Neo4j sends `Neo.ClientNotification.Schema.IndexOrConstraintAlreadyExists`
    /// beside its empty counters; engram sends no notifications yet (ledger
    /// L-2375).
    NoOp,
    /// Refused, with Neo4j's code.
    Refuse(SchemaRefusal),
}

/// The rules a schema create is decided against (ledger L-2376): the
/// constraint and index rows as committed, and in an explicit transaction
/// the transaction's own earlier schema statements applied over them in
/// order, as Neo4j's transaction state shows its own statements to the
/// next.
#[derive(Clone, Default)]
pub(crate) struct RuleCatalogue {
    constraints: Vec<(String, ConstraintDef)>,
    /// Each index row, and whether no constraint of its name may be declared
    /// over it: a row an earlier statement of the transaction wrote, or one
    /// written since the RUN of the COMMIT's create.
    indexes: Vec<(String, IndexDef, bool)>,
}

/// Whether a constraint of this kind holds an index of its own over its
/// schema: uniqueness and key constraints do.
fn owns_an_index(c: &ConstraintDef) -> bool {
    matches!(c.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
}

/// The range index a uniqueness or key constraint owns.
fn own_index_of(c: &ConstraintDef) -> IndexDef {
    IndexDef::Range {
        label: c.label.clone(),
        props: c.props.clone(),
        on_relationships: c.on_relationships,
    }
}

/// Whether two indexes are equivalent as Neo4j decides it: of one type, over
/// one label or relationship type and the same properties in the same
/// order. Neo4j 5.26.27 makes a TEXT index beside a RANGE index on one schema
/// (lschema E9): another type is never equivalent. The types whose OPTIONS
/// shape them (vector, fulltext, sparse) are not compared beyond their name.
fn same_index(a: &IndexDef, b: &IndexDef) -> bool {
    match (a, b) {
        (IndexDef::Range { .. }, IndexDef::Range { .. })
        | (IndexDef::Trigram { .. }, IndexDef::Trigram { .. })
        | (IndexDef::Point { .. }, IndexDef::Point { .. }) => a == b,
        _ => false,
    }
}

/// A schema as Neo4j writes it in a message: `(:L {p, q})` for nodes,
/// `()-[:T {p}]-()` for relationships.
fn schema_text(label: &str, props: &[String], on_relationships: bool) -> String {
    if on_relationships {
        format!("()-[:{label} {{{}}}]-()", props.join(", "))
    } else {
        format!("(:{label} {{{}}})", props.join(", "))
    }
}

/// An index's schema as [`schema_text`] writes it, its labels joined as a
/// `FOR` clause joins them.
fn index_schema_text(def: &IndexDef) -> String {
    match def {
        IndexDef::Range { label, props, on_relationships } => schema_text(label, props, *on_relationships),
        IndexDef::Trigram { label, prop } | IndexDef::Point { label, prop } | IndexDef::Sparse { label, prop, .. } => {
            schema_text(label, std::slice::from_ref(prop), false)
        }
        IndexDef::Vector { labels, prop, config } => {
            schema_text(&labels.join("|"), std::slice::from_ref(prop), config.on_relationships)
        }
        IndexDef::Fulltext { labels, props, on_relationships, .. } => {
            schema_text(&labels.join("|"), props, *on_relationships)
        }
    }
}

/// The type `SHOW CONSTRAINTS` lists a constraint under.
fn constraint_type_name(kind: ConstraintKind, on_relationships: bool) -> &'static str {
    match (kind, on_relationships) {
        (ConstraintKind::Unique, false) => "UNIQUENESS",
        (ConstraintKind::Unique, true) => "RELATIONSHIP_UNIQUENESS",
        (ConstraintKind::NotNull, false) => "NODE_PROPERTY_EXISTENCE",
        (ConstraintKind::NotNull, true) => "RELATIONSHIP_PROPERTY_EXISTENCE",
        (ConstraintKind::NodeKey, false) => "NODE_KEY",
        (ConstraintKind::NodeKey, true) => "RELATIONSHIP_KEY",
        (ConstraintKind::Typed, false) => "NODE_PROPERTY_TYPE",
        (ConstraintKind::Typed, true) => "RELATIONSHIP_PROPERTY_TYPE",
    }
}

/// The type `SHOW INDEXES` lists an index under.
fn index_type_name(def: &IndexDef) -> &'static str {
    match def {
        IndexDef::Vector { .. } => "VECTOR",
        IndexDef::Fulltext { .. } => "FULLTEXT",
        IndexDef::Range { .. } => "RANGE",
        IndexDef::Trigram { .. } => "TEXT",
        IndexDef::Point { .. } => "POINT",
        IndexDef::Sparse { .. } => "SPARSE",
    }
}

/// A constraint as Neo4j writes one in a message, without the ids engram
/// does not have. Its type is as the message writes it, in words
/// (`RELATIONSHIP UNIQUENESS`, lschema E15b), not as `SHOW CONSTRAINTS`
/// lists it.
fn constraint_text(name: &str, c: &ConstraintDef) -> String {
    format!(
        "Constraint( name='{name}', type='{}', schema={}{} )",
        constraint_type_name(c.kind, c.on_relationships).replace('_', " "),
        schema_text(&c.label, &c.props, c.on_relationships),
        crate::property_types::in_message(c)
    )
}

/// An index as Neo4j writes one in a message, without the ids engram does
/// not have.
fn index_text(name: &str, def: &IndexDef) -> String {
    format!("Index( name='{name}', type='{}', schema={} )", index_type_name(def), index_schema_text(def))
}

fn refusal(code: SchemaRefusalCode, message: String) -> Decision {
    Decision::Refuse(SchemaRefusal { code, message })
}

impl RuleCatalogue {
    fn constraint(&self, name: &str) -> Option<&ConstraintDef> {
        self.constraints.iter().find(|(n, _)| n == name).map(|(_, c)| c)
    }

    fn index(&self, name: &str) -> Option<(&IndexDef, bool)> {
        self.indexes.iter().find(|(n, ..)| n == name).map(|(_, d, own)| (d, *own))
    }

    /// Whether the index row `name` is a uniqueness or key constraint's own:
    /// a constraint of its name over its schema, as a catalogue restored from
    /// Neo4j's `SHOW INDEXES` and `SHOW CONSTRAINTS` holds one (ledger
    /// L-2167). It counts as the constraint, never as a plain index.
    fn owned(&self, name: &str, def: &IndexDef) -> bool {
        self.constraint(name).is_some_and(|c| owns_an_index(c) && own_index_of(c) == *def)
    }

    /// Hold the index row `name` as one no constraint of its name is
    /// declared over: a COMMIT's create whose RUN did not find it, so it was
    /// written since (ledger L-2376).
    fn refuse_adoption(&mut self, name: &str) {
        for (n, _, unadoptable) in &mut self.indexes {
            if n == name {
                *unadoptable = true;
            }
        }
    }

    /// Apply a statement this transaction ran before the one decided: what it
    /// made stands, and what it dropped is gone (a constraint with the index
    /// row it owned). `made` is whether the statement took effect: a create
    /// made its rule, a drop removed one. A drop that removed nothing — of a
    /// rule its scope hides, which it leaves in place — removes nothing here
    /// either: a create after it must not take that rule's name, or its row.
    fn apply(&mut self, planned: &Planned, made: bool) {
        match planned {
            Planned::Index { name, def, .. } if made => self.indexes.push((name.clone(), def.clone(), true)),
            Planned::Constraint { name, def, .. } if made => self.constraints.push((name.clone(), def.clone())),
            Planned::Index { .. } | Planned::Constraint { .. } | Planned::Drop { .. } if !made => {}
            Planned::Index { .. } | Planned::Constraint { .. } => {}
            Planned::Drop { constraint: false, name, .. } => self.indexes.retain(|(n, ..)| n != name),
            Planned::Drop { constraint: true, name, .. } => {
                let owned: Vec<String> = self
                    .indexes
                    .iter()
                    .filter(|(n, d, _)| n == name && self.owned(n, d))
                    .map(|(n, ..)| n.clone())
                    .collect();
                self.indexes.retain(|(n, ..)| !owned.contains(n));
                self.constraints.retain(|(n, _)| n != name);
            }
        }
    }

    /// Apply a statement queued earlier in the transaction, as its COMMIT will
    /// apply it: a create as made, and a drop as removing the rule only where
    /// the drop's own scope sees it — the COMMIT leaves a rule its scope hides
    /// in place, answered as missing ([`Graph::drop_index_now`],
    /// [`Graph::drop_constraint_rows`]).
    fn apply_queued(&mut self, p: &PendingSchema) {
        let made = match &p.planned {
            Planned::Drop { constraint, name, .. } => crate::access::with_access(p.scope.clone(), || {
                if *constraint {
                    self.constraint(name).is_some_and(crate::access::sees_constraint)
                } else {
                    self.index(name).is_some_and(|(d, _)| crate::access::sees_index(d))
                }
            }),
            Planned::Index { .. } | Planned::Constraint { .. } => true,
        };
        self.apply(&p.planned, made);
    }

    /// Decide a create of `rule` named `name` as Neo4j 5.26.27 decides it,
    /// in Neo4j's order (lschema/schemaeq.out and schemaeq-cross.out). Names
    /// are one namespace across constraints and indexes.
    pub(crate) fn decide(&self, name: &str, rule: NewRule<'_>, if_not_exists: bool) -> Decision {
        self.decide_by_name(name, rule, if_not_exists)
            .unwrap_or_else(|| self.decide_by_rule(name, rule, if_not_exists))
    }

    /// [`RuleCatalogue::decide`]'s first steps, which read only the rules
    /// named `name`: what they decide, or `None` past them. A catalogue
    /// holding only the rules of that name answers them as the whole does.
    pub(crate) fn decide_by_name(&self, name: &str, rule: NewRule<'_>, if_not_exists: bool) -> Option<Decision> {
        let (constraint, index) = (self.constraint(name), self.index(name));
        match rule {
            NewRule::Constraint(def) => {
                // The name is a constraint's: nothing under IF NOT EXISTS,
                // whatever that constraint is (E7, X4), where the statement
                // wrote the name; under one made up for it, only where that
                // constraint is this one.
                if let Some(c) = constraint {
                    if if_not_exists && (c == def || !crate::rule_names::is_made_up(name, rule)) {
                        return Some(Decision::NoOp);
                    }
                    if c == def {
                        return Some(refusal(
                            SchemaRefusalCode::EquivalentSchemaRuleAlreadyExists,
                            format!("An equivalent constraint already exists, '{}'.", constraint_text(name, c)),
                        ));
                    }
                    return Some(refusal(
                        SchemaRefusalCode::ConstraintWithNameAlreadyExists,
                        format!("There already exists a constraint called '{name}'."),
                    ));
                }
                // The name is an index's: refused, IF NOT EXISTS too (X1).
                // Unless the row is the index this constraint will own, its
                // name and schema already written, as a catalogue restored
                // from SHOW INDEXES and SHOW CONSTRAINTS writes it (ledger
                // L-2167); a row this transaction wrote, or one written since
                // the RUN a COMMIT decides again, is no such row.
                if let Some((d, unadoptable)) = index {
                    let adopted = !unadoptable && owns_an_index(def) && *d == own_index_of(def);
                    if !adopted {
                        return Some(refusal(
                            SchemaRefusalCode::IndexWithNameAlreadyExists,
                            format!("There already exists an index called '{name}'."),
                        ));
                    }
                }
                None
            }
            NewRule::Index(def) => {
                // The name is a constraint's, the one namespace (X2). A made-up
                // one is nothing only where the constraint's own index is this
                // one.
                if let Some(c) = constraint {
                    let its_own = owns_an_index(c) && own_index_of(c) == *def;
                    if if_not_exists && (its_own || !crate::rule_names::is_made_up(name, rule)) {
                        return Some(Decision::NoOp);
                    }
                    return Some(refusal(
                        SchemaRefusalCode::ConstraintWithNameAlreadyExists,
                        format!("There already exists a constraint called '{name}'."),
                    ));
                }
                // The name is an index's (E8, X3); a made-up one, as above.
                let (d, _) = index?;
                if if_not_exists && (same_index(d, def) || !crate::rule_names::is_made_up(name, rule)) {
                    return Some(Decision::NoOp);
                }
                if same_index(d, def) {
                    return Some(refusal(
                        SchemaRefusalCode::EquivalentSchemaRuleAlreadyExists,
                        format!("An equivalent index already exists, '{}'.", index_text(name, d)),
                    ));
                }
                Some(refusal(
                    SchemaRefusalCode::IndexWithNameAlreadyExists,
                    format!("There already exists an index called '{name}'."),
                ))
            }
        }
    }

    /// [`RuleCatalogue::decide`]'s last steps, past the name: an equivalent
    /// rule under another name, and a range index over a uniqueness or key
    /// constraint's schema. These read every rule.
    fn decide_by_rule(&self, name: &str, rule: NewRule<'_>, if_not_exists: bool) -> Decision {
        match rule {
            NewRule::Constraint(def) => {
                // An equivalent constraint under another name: nothing under
                // IF NOT EXISTS (E1, E11, an application's boot over a loaded server's
                // restored names), else refused (E2).
                if let Some((other, c)) = self.constraints.iter().find(|(_, c)| c == def) {
                    if if_not_exists {
                        return Decision::NoOp;
                    }
                    return refusal(
                        SchemaRefusalCode::ConstraintAlreadyExists,
                        format!("Constraint already exists: {}", constraint_text(other, c)),
                    );
                }
                // Another type asked of the same property: no value would meet
                // both. Refused, IF NOT EXISTS too, as a conflicting rule is
                // (E5).
                let other_type = self.constraints.iter().find(|(_, c)| crate::property_types::conflict(c, def));
                if let Some((other, c)) = other_type {
                    return refusal(
                        SchemaRefusalCode::ConstraintAlreadyExists,
                        format!("Conflicting constraint already exists: {}", constraint_text(other, c)),
                    );
                }
                if owns_an_index(def) {
                    let schema = own_index_of(def);
                    // Another uniqueness or key constraint over the same schema
                    // (a key beside a uniqueness constraint, or the other way
                    // round): the schema is constrained already, and its index
                    // is that one's. Refused, IF NOT EXISTS too, as a
                    // conflicting rule is (E5). From Neo4j's manual, not
                    // measured: production's Community edition declares no key
                    // constraint, and no platform statement makes one.
                    let constrained =
                        self.constraints.iter().find(|(_, c)| owns_an_index(c) && own_index_of(c) == schema);
                    if let Some((other, c)) = constrained {
                        return refusal(
                            SchemaRefusalCode::ConstraintAlreadyExists,
                            format!("Constraint already exists: {}", constraint_text(other, c)),
                        );
                    }
                    // A uniqueness or key constraint over a schema a plain
                    // range index already covers: refused, IF NOT EXISTS too
                    // (E5). A constraint's own index row is no plain index.
                    if self.indexes.iter().any(|(n, d, _)| n != name && *d == schema && !self.owned(n, d)) {
                        return refusal(
                            SchemaRefusalCode::IndexAlreadyExists,
                            format!(
                                "There already exists an index {}. A constraint cannot be created until the index \
                                 has been dropped.",
                                schema_text(&def.label, &def.props, def.on_relationships)
                            ),
                        );
                    }
                }
                Decision::Make
            }
            NewRule::Index(def) => {
                // An equivalent index under another name (E3, E4, E10). A
                // constraint's own index row is answered as its constraint,
                // below.
                if self.indexes.iter().any(|(n, d, _)| same_index(d, def) && !self.owned(n, d)) {
                    if if_not_exists {
                        return Decision::NoOp;
                    }
                    return refusal(
                        SchemaRefusalCode::IndexAlreadyExists,
                        format!("There already exists an index {}.", index_schema_text(def)),
                    );
                }
                // A range index over a uniqueness or key constraint's schema
                // is that constraint's own (ledger L-2167; E6, E6b).
                let covering = self.constraints.iter().find(|(_, c)| owns_an_index(c) && own_index_of(c) == *def);
                if let Some((_, c)) = covering {
                    if if_not_exists {
                        return Decision::NoOp;
                    }
                    let kind = if matches!(c.kind, ConstraintKind::NodeKey) { "key" } else { "uniqueness" };
                    return refusal(
                        SchemaRefusalCode::ConstraintAlreadyExists,
                        format!(
                            "There is a {kind} constraint on {}, so an index is already created that matches this.",
                            schema_text(&c.label, &c.props, c.on_relationships)
                        ),
                    );
                }
                Decision::Make
            }
        }
    }
}

/// A node uniqueness or key constraint whose markers answer a full-key
/// equality seek on its properties ([`Graph::marker_constraint_for`],
/// ledger L-2167).
#[derive(Debug, Clone)]
pub(crate) struct MarkerConstraint {
    /// Its name, which its unkeyed marker digest is of.
    pub(crate) name: String,
    /// The label it holds the nodes of.
    pub(crate) label: String,
    /// Its properties, in its order: the order a seek's values are given in.
    pub(crate) props: Vec<String>,
    /// Its identity in its markers' keys ([`Graph::con_digest`]).
    digest: [u8; 8],
}

/// Population rows a constraint build checks and marks per transaction, at
/// most: small enough that a concurrent write conflicts with little work,
/// large enough that the per-transaction cost is amortised. Halved on each
/// conflict and doubled back on each commit.
pub(crate) const CONSTRAINT_BUILD_BATCH: usize = 1_024;

/// A transaction's bump of its graph's schema epoch, carried by the
/// transaction from the bump to its end (ledger L-2239). While one exists
/// its graph keeps no constraint list (`Graph::constraints_snapshot`): the
/// bump cleared the cached one, and a list read before the transaction
/// commits is the list from before the declaration or drop it makes. Its
/// commit hands it to `Graph::constraint_bump_committed`; dropped, committed
/// or rolled back or abandoned with its session, it uncounts itself.
pub(crate) struct ConstraintBump {
    /// The epoch its transaction's commit installs.
    pub(crate) next: u64,
    /// Its graph's count of such transactions.
    pub(crate) in_flight: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl Drop for ConstraintBump {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// How many graphs of the process note a constraint that may stand BUILDING
/// with no build at it ([`ConstraintBuilds`]): what a server's maintenance
/// tick reads before it lists a graph ([`constraints_may_be_left_building`]).
static GRAPHS_WITH_CONSTRAINTS_LEFT_BUILDING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Whether any graph of the process notes a constraint that may stand
/// BUILDING with no build at it — one a failed build's refused drop left, or
/// one its graph's catalogue held when it opened (ledger L-2029). One atomic
/// load: a server's maintenance tick asks it before it lists any graph, so a
/// tick with nothing left building takes no lock and resolves no key view.
pub fn constraints_may_be_left_building() -> bool {
    GRAPHS_WITH_CONSTRAINTS_LEFT_BUILDING.load(std::sync::atomic::Ordering::Acquire) > 0
}

/// The constraint builds a graph runs in this process, and whether one of
/// its constraints may stand BUILDING with no build at it (ledger L-2029).
///
/// # One build of a name at a time
///
/// A declaration's build, a start's resume and the maintenance's retry each
/// claim the constraint's name before they build it, and a name claimed is
/// built by no one else. Two builds of one name ran at once, and whichever
/// finished second dropped what the first had declared built: the retry
/// picked a name up by its row standing `building` — which a `DROP
/// CONSTRAINT` and a `CREATE CONSTRAINT` of the name, landing between two
/// ticks, made the new declaration's — and the build that then found the
/// row built under it failed as if it had been dropped, and dropped it. A
/// declaration whose name another build has claimed, its row gone — a build
/// of a constraint dropped under it, which ends at its next batch — waits
/// for that build to end before it declares; one whose row stands is
/// answered as it would be without the wait.
///
/// # Left building
///
/// A note, kept in memory and set from the catalogue: by a failed build
/// whose drop was refused, and by the graph's opening when its catalogue
/// holds a constraint building, whatever left it so — a process stopped
/// mid-build, or a graph let go of, or a process restarted, before its
/// retry. Cleared as a retry reads the catalogue, and set again by what that
/// retry leaves building, and by each name it finds another build has
/// claimed: a failed build notes its constraint before it lets go of its
/// claim, so a retry between the two would otherwise forget it.
#[derive(Default)]
pub(crate) struct ConstraintBuilds {
    /// The names claimed, and how many times a build has woken those
    /// waiting for one.
    state: std::sync::Mutex<BuildsInFlight>,
    /// Signalled as a claim is let go of and as a build commits a batch.
    woken: std::sync::Condvar,
    /// Whether a constraint of the graph's may stand BUILDING with no build
    /// at it.
    left: std::sync::atomic::AtomicBool,
}

/// [`ConstraintBuilds`]'s names claimed, and its wakes.
#[derive(Default)]
struct BuildsInFlight {
    names: std::collections::BTreeSet<String>,
    wakes: u64,
    /// The constraints an explicit transaction's COMMIT has built and not
    /// yet decided (ledger L-2370): another session's `SHOW` leaves them
    /// out, as Neo4j shows nothing of a transaction before its commit.
    prepared: std::collections::BTreeSet<String>,
    /// The intent rows of this process's COMMITs in flight: an opening of
    /// another instance of the coordinate meanwhile leaves them to their
    /// COMMIT ([`Graph::recover_schema_intents`]).
    intents: std::collections::BTreeSet<Vec<u8>>,
    /// The graph's opening could not read the intent rows a stop left: until
    /// the maintenance has, no COMMIT builds a constraint, since a row it
    /// has not read may name one and drop it later.
    intents_unread: bool,
}

/// A schema command an explicit transaction ran, checked as it ran and
/// applied at its COMMIT (ledger L-2370).
pub(crate) struct PendingSchema {
    planned: Planned,
    /// A create found its name absent as it ran, so it makes it (or the
    /// transaction dropped it first): a later DROP of the name in the same
    /// transaction cancels it. One queued undecided — another transaction's
    /// COMMIT holding the name — is not cancelled, as that COMMIT may yet
    /// make it.
    makes: bool,
    /// A constraint's create found a committed index row of its name as it
    /// ran, which, of its own schema, it is declared over (ledger L-2376):
    /// its COMMIT adopts that row and no other, never one written since.
    adopts: bool,
    /// The statement's read and write scopes, installed again when its
    /// COMMIT applies it: a COMMIT runs under none of its own, and a drop
    /// decides what it sees by them.
    scope: Option<std::sync::Arc<crate::access::AccessScope>>,
    write: Option<std::sync::Arc<crate::access::WriteScope>>,
}

/// What a schema command does, named and defined as it ran.
pub(crate) enum Planned {
    Index {
        name: String,
        if_not_exists: bool,
        def: IndexDef,
    },
    Constraint {
        name: String,
        if_not_exists: bool,
        def: ConstraintDef,
    },
    Drop {
        constraint: bool,
        name: String,
        if_exists: bool,
    },
}

/// A dropped range index's label and properties, read before its row went:
/// what its sidecars on disk are named by ([`Graph::index_dropped`]).
pub(crate) struct DroppedIndex {
    range_label: Option<String>,
    range_props: Vec<String>,
}

/// What a COMMIT's fold leaves for after its commit has landed.
enum Folded {
    IndexMade(String),
    IndexDropped(String, DroppedIndex),
}

/// The intent rows of explicit transactions' COMMITs not yet decided (ledger
/// L-2370), in the catalogue's key space: a family no catalogue row is
/// named under. Each lists the constraints its COMMIT built.
const SCHEMA_INTENT_PREFIX: &[u8] = b"sxi:";

/// How long a schema statement waits for another transaction's COMMIT to
/// decide a constraint it names (ledger L-2370) before it is answered as a
/// conflict, in quarter-second looks nothing woke: about 30 seconds.
const PREPARED_WAIT_ROUNDS: u32 = 120;

/// How a wait for a COMMIT's undecided constraint ended
/// ([`ConstraintBuilds::wait_unprepared`]).
enum WaitEnd {
    /// The COMMIT decided, or was undone.
    Free,
    /// The waiting statement's stop.
    Stopped,
    /// Waited its longest.
    Long,
}

/// The constraint a schema command declares or drops, by the name it is
/// stored under: a `CREATE CONSTRAINT` without one is named as
/// [`Graph::apply_schema`] names it.
fn constraint_name_of(cmd: &SchemaCmd) -> Option<String> {
    match cmd {
        SchemaCmd::CreateConstraint { name, label, props, kind, on_relationships, .. } => Some(
            name.clone().unwrap_or_else(|| crate::rule_names::of_constraint(*kind, *on_relationships, label, props)),
        ),
        SchemaCmd::DropConstraint { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// The properties an index reads: what an encrypted one must not be among
/// ([`crate::columns::check_schema`]).
fn index_props(def: &IndexDef) -> Vec<String> {
    match def {
        IndexDef::Vector { prop, config, .. } => std::iter::once(prop.clone()).chain(config.filter_props.iter().cloned()).collect(),
        IndexDef::Sparse { prop, config, .. } => std::iter::once(prop.clone()).chain(config.filter_props.iter().cloned()).collect(),
        IndexDef::Trigram { prop, .. } | IndexDef::Point { prop, .. } => vec![prop.clone()],
        IndexDef::Fulltext { props, .. } | IndexDef::Range { props, .. } => props.clone(),
    }
}

/// A key for a new intent row: sixteen bytes of the system's generator and
/// the process's count, so two COMMITs never share one, in one process or
/// across a restart. The engine reads no clock for it.
fn schema_intent_key() -> Vec<u8> {
    use engram_crypto::KeyRng as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut random = [0u8; 16];
    // A generator that cannot answer leaves the count alone to name it,
    // which is unique within the process; recovery runs before a restarted
    // process makes any.
    let _ = engram_crypto::SystemKeyRng::new().fill(&mut random);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut key = SCHEMA_INTENT_PREFIX.to_vec();
    key.extend_from_slice(&random);
    key.extend_from_slice(&n.to_be_bytes());
    key
}

/// A build's claim on a constraint's name ([`ConstraintBuilds`]), let go of
/// when dropped.
pub(crate) struct ConstraintBuildClaim<'a> {
    builds: &'a ConstraintBuilds,
    name: String,
}

impl Drop for ConstraintBuildClaim<'_> {
    fn drop(&mut self) {
        let mut s = self.builds.state.lock().unwrap_or_else(|e| e.into_inner());
        s.names.remove(&self.name);
        s.wakes += 1;
        drop(s);
        self.builds.woken.notify_all();
    }
}

/// Every live graph's constraint builds, by its store's instance, realm and
/// namespace ([`ConstraintBuilds::of_coordinate`]).
type BuildsByCoordinate = std::collections::BTreeMap<(u64, u32, u32), std::sync::Weak<ConstraintBuilds>>;
static BUILDS_BY_COORDINATE: std::sync::Mutex<BuildsByCoordinate> = std::sync::Mutex::new(std::collections::BTreeMap::new());

impl ConstraintBuilds {
    /// The constraint builds of the graph at `realm`/`ns` over `store`: ONE
    /// for every live instance of that coordinate in this process (ledger
    /// L-2150). A graph the holder lets go of while a pass still holds it
    /// (a maintenance retry's backfill runs for as long as its population)
    /// has another instance of its coordinate opened beside it, over the same
    /// catalogue; with a registry each, the two retried, built and dropped one
    /// constraint at once, which is what one build of a name at a time is
    /// for. Held weakly here: made when the coordinate's first instance opens
    /// and gone with its last, the map swept as an entry is made, so it is
    /// bounded by the coordinates with a graph open, as
    /// [`crate::interp::realm_statements`]' is.
    pub(crate) fn of_coordinate(
        store: &engram_store::Store,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
    ) -> std::sync::Arc<ConstraintBuilds> {
        let key = (store.instance(), realm.0, ns.0);
        let mut live = BUILDS_BY_COORDINATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(builds) = live.get(&key).and_then(std::sync::Weak::upgrade) {
            return builds;
        }
        live.retain(|_, w| w.strong_count() > 0);
        let builds = std::sync::Arc::new(ConstraintBuilds::default());
        live.insert(key, std::sync::Arc::downgrade(&builds));
        builds
    }

    /// A claim on `name`, or `None` while another build holds one.
    fn claim(&self, name: &str) -> Option<ConstraintBuildClaim<'_>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.names.insert(name.to_string()).then(|| ConstraintBuildClaim {
            builds: self,
            name: name.to_string(),
        })
    }

    /// How many times a build has woken those waiting: read before a look
    /// whose answer a wait then depends on ([`ConstraintBuilds::wait_past`]).
    fn wakes(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).wakes
    }

    /// Wait while another build holds `name` and has woken no one since
    /// `seen` ([`ConstraintBuilds::wakes`]), unless `stopped` answers
    /// `true` — asked before the wait and each time this waiter is woken —
    /// and then `false`. The engine keeps no clock, so what wakes it is the
    /// holder: as it lets its claim go, and at each batch it commits.
    fn wait_past(&self, name: &str, seen: u64, stopped: &dyn Fn() -> bool) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while s.names.contains(name) && s.wakes == seen {
            if stopped() {
                return false;
            }
            s = self.woken.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        !stopped()
    }

    /// Wake every declaration waiting on a build of this graph's, to look
    /// again at its name and at its stop: one lock when none waits.
    fn wake(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).wakes += 1;
        self.woken.notify_all();
    }

    /// Note that a constraint of the graph's may stand BUILDING with no
    /// build at it.
    fn note_left(&self) {
        if !self.left.swap(true, std::sync::atomic::Ordering::AcqRel) {
            GRAPHS_WITH_CONSTRAINTS_LEFT_BUILDING.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    /// Note, or forget, a constraint a COMMIT's prepare has built and not yet
    /// decided (ledger L-2370).
    fn set_prepared(&self, name: &str, prepared: bool) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if prepared {
            s.prepared.insert(name.to_string());
            return;
        }
        if s.prepared.remove(name) {
            // Decided or reverted: whoever waits on the name looks again.
            s.wakes += 1;
            drop(s);
            self.woken.notify_all();
        }
    }

    /// Whether a COMMIT has built the constraint `name` and not yet decided
    /// it, or reverted it ([`ConstraintBuilds::set_prepared`]).
    pub(crate) fn is_prepared(&self, name: &str) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).prepared.contains(name)
    }

    /// Wait while a COMMIT holds `name` built and undecided, unless `stopped`
    /// answers `true` — asked before the wait and each time this waiter is
    /// woken — and then `false`. What wakes it is the COMMIT, as it decides or
    /// reverts. It also looks at its stop four times a second: a COMMIT whose
    /// revert was refused holds the name until the maintenance finishes it,
    /// and a statement stopped meanwhile must not wait that out.
    /// Waited out past `quiet_rounds` looks that nothing woke, it gives up
    /// ([`WaitEnd::Long`]): the engine reads no clock of its own, so its bound
    /// is counted in those quarter-second looks.
    fn wait_unprepared(&self, name: &str, stopped: &dyn Fn() -> bool, quiet_rounds: u32) -> WaitEnd {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut quiet = 0u32;
        while s.prepared.contains(name) {
            if stopped() {
                return WaitEnd::Stopped;
            }
            if quiet >= quiet_rounds {
                return WaitEnd::Long;
            }
            let (next, woke) = self
                .woken
                .wait_timeout(s, std::time::Duration::from_millis(250))
                .unwrap_or_else(|e| e.into_inner());
            s = next;
            if woke.timed_out() {
                quiet += 1;
            }
        }
        if stopped() { WaitEnd::Stopped } else { WaitEnd::Free }
    }

    /// Note, or forget, the intent row of a COMMIT in flight in this process.
    fn set_intent(&self, key: &[u8], in_flight: bool) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if in_flight {
            s.intents.insert(key.to_vec());
        } else {
            s.intents.remove(key);
        }
    }

    /// Note, or clear, that the intent rows a stop left are not read yet.
    pub(crate) fn set_intents_unread(&self, unread: bool) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).intents_unread = unread;
    }

    /// Whether the intent rows a stop left are not read yet.
    fn intents_unread(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).intents_unread
    }

    /// Whether the intent row `key` is a COMMIT's in flight in this process.
    fn intent_in_flight(&self, key: &[u8]) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).intents.contains(key)
    }

    /// The constraints a COMMIT's prepare has built and not yet decided, for
    /// a `SHOW` to leave out: empty, and one lock, almost always.
    pub(crate) fn prepared(&self) -> std::collections::BTreeSet<String> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).prepared.clone()
    }

    /// Forget that note: a retry is about to read the catalogue.
    fn clear_left(&self) {
        if self.left.swap(false, std::sync::atomic::Ordering::AcqRel) {
            GRAPHS_WITH_CONSTRAINTS_LEFT_BUILDING.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    /// Whether the note is set.
    fn left(&self) -> bool {
        self.left.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// A graph let go of takes its note out of the process's count.
impl Drop for ConstraintBuilds {
    fn drop(&mut self) {
        self.clear_left();
    }
}

/// What a declaration's existence check found ([`Graph::create_constraint`]).
enum Declared {
    /// Its row written, under its claim on the name.
    Made,
    /// The constraint stands, and `IF NOT EXISTS` was asked.
    Exists,
    /// No row stands, and another build holds the name.
    Busy,
}

/// How a build of a constraint left building ended
/// ([`Graph::build_constraints_left_building`]): its line, and whether it
/// built or dropped the constraint.
struct LeftBuildEnded {
    line: String,
    ended: bool,
}

/// The line a resumed or retried build of constraint `name` ends with:
/// built, dropped, or left building, its drop refused.
fn constraint_build_ended(name: &str, built: &Result<(), GraphError>, dropped: bool) -> String {
    match built {
        Ok(()) => format!("`{name}` finished building"),
        Err(e) if dropped => format!("`{name}` could not be built and was dropped: {e}"),
        Err(e) => format!("`{name}` could not be built and is left building, to be built again once its keys are back: {e}"),
    }
}

/// Members of a constraint's population walked between two looks at the
/// statement's stop ([`Graph::for_each_in_population`], ledger L-2112).
const POPULATION_LOOK_EVERY: usize = 1_024;

/// What a walk of a constraint's population hands each member to
/// (`Graph::for_each_in_population`): its id and its properties.
type PopulationVisit<'a> = dyn FnMut(u64, &BTreeMap<String, Value>) -> Result<(), GraphError> + 'a;

/// How one member of a constraint's population stands with the marker its
/// tuple owes (`Graph::marker_standing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerStanding {
    /// Its tuple is incomplete or cannot be encoded: enforced by a walk,
    /// and no marker is owed.
    NoneOwed,
    /// The marker names it.
    Held,
    /// The marker names another member, live and holding an equal tuple.
    HeldByATwin,
    /// There is no marker.
    Missing,
    /// The marker names an owner that is gone or holds another tuple.
    Mismatched,
}

/// The most members a constraint's check names by id
/// ([`ConstraintMarkersCheck::sample`]).
pub const MARKERS_CHECK_SAMPLE: usize = 10;

/// Whether a constraint's markers were checked, and why not
/// ([`ConstraintMarkersCheck::state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkersState {
    /// Every member was read and held to its marker.
    Checked,
    /// The constraint is still being built: a missing marker proves nothing.
    Building,
    /// The constraint is of a form enforced by a walk, with no markers.
    EnforcedByAWalk,
}

impl MarkersState {
    /// The state as an administrator reads it.
    pub fn as_str(self) -> &'static str {
        match self {
            MarkersState::Checked => "checked",
            MarkersState::Building => "building",
            MarkersState::EnforcedByAWalk => "enforced by a walk",
        }
    }
}

/// What a check of one uniqueness or key constraint's markers found
/// ([`Graph::check_constraint_markers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstraintMarkersCheck {
    /// The constraint's name.
    pub constraint: String,
    /// Whether its members were checked.
    pub state: MarkersState,
    /// The members of its population read.
    pub members: u64,
    /// Members whose tuple is incomplete or cannot be encoded: no marker is
    /// owed for them.
    pub no_marker_owed: u64,
    /// Members with no marker for their tuple: a seek by the constraint's
    /// key does not find them, and nothing stops a second member with the
    /// same tuple.
    pub unmarked: u64,
    /// Members whose tuple's marker names another live member with an equal
    /// tuple: the constraint is broken between the two.
    pub shared: u64,
    /// Members whose tuple's marker names an owner that is gone or holds
    /// another tuple.
    pub mismatched: u64,
    /// The ids of the first members counted in the three figures above, at
    /// most [`MARKERS_CHECK_SAMPLE`].
    pub sample: Vec<u64>,
}

/// Markers the keying step ([`Graph::key_constraint_markers`]) moves per
/// transaction, at most: the build's reasoning, with half its batch, since
/// each marker moved is a delete, a put and its owner's record read.
const MARKER_KEYING_BATCH: usize = 512;

/// What the keying of a graph's unique-constraint markers did
/// ([`Graph::key_constraint_markers_reporting`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MarkersKeyed {
    /// Markers moved under keyed digests.
    pub moved: usize,
    /// Rows under unkeyed digests deleted: each marker moved, each found
    /// stale, and each of no constraint. What a delete leaves stays in the
    /// files until a history purge, which the step owed beside the log
    /// before the delete committed, and handed its caller to ask for
    /// ([`Graph::key_constraint_markers_reporting`]).
    pub deleted: usize,
}

/// `Graph::markers_state`: not yet asked.
pub(crate) const MARKERS_UNKNOWN: u8 = 0;
/// Markers may still be under the unkeyed digest a directory written in the
/// clear keyed them by, so enforcement reads both forms.
pub(crate) const MARKERS_UNKEYED_LEFT: u8 = 1;
/// Every marker is under the one form the graph writes.
pub(crate) const MARKERS_KEYED: u8 = 2;

/// The row a graph's keying step leaves when it is done, so later boots and
/// every enforcement after read one form only. Not under `con:`, so the
/// schema scan never sees it — the epoch row's reasoning.
pub(crate) const MARKERS_KEYED_BODY: &[u8] = b"con\x00markers-keyed-v1";

/// The owner a marker row's value names.
fn marker_owner(value: Option<Vec<u8>>) -> Option<u64> {
    value
        .as_deref()
        .and_then(|v| v.get(..8))
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_be_bytes)
}

/// The row a constraint is stored as. `building` is written only while it is
/// true, so a built constraint's row is byte-for-byte what it always was.
fn constraint_row_value(def: &ConstraintDef, markers: bool, building: bool) -> Value {
    let mut m = BTreeMap::new();
    m.insert("label".into(), Value::Str(def.label.clone()));
    m.insert(
        "props".into(),
        Value::List(
            crate::property_types::stored_props(def)
                .into_iter()
                .map(Value::Str)
                .collect::<Vec<_>>()
                .into(),
        ),
    );
    m.insert(
        "kind".into(),
        Value::Str(match def.kind {
            ConstraintKind::Unique => "unique".into(),
            // A type rule's is told by its second property (`property_types`).
            ConstraintKind::NotNull | ConstraintKind::Typed => "notnull".into(),
            ConstraintKind::NodeKey => "nodekey".into(),
        }),
    );
    // Scope is part of the constraint's identity — a rel constraint that
    // decoded as a node one would enforce over the wrong population.
    m.insert("on_rel".into(), Value::Bool(def.on_relationships));
    m.insert("markers".into(), Value::Bool(markers));
    if building {
        m.insert("building".into(), Value::Bool(true));
    }
    Value::Map(m)
}

/// A uniqueness refusal (remediation plan M9): a value already exists, and
/// nothing says which node or relationship holds it. The refusal named that
/// entity's id, which a session that may not see the entity could not
/// otherwise learn, and an id it learns is an id it can name. That the value
/// exists is still said — it is why the write is refused — as Neo4j says it.
/// A session that is not shown the constraint is told [`REFUSED`] alone.
fn already_exists(def: &ConstraintDef) -> GraphError {
    sometimes!("graph.constraint refused", true);
    GraphError::ConstraintViolation(if crate::access::sees_constraint(def) {
        format!("`{}`.(`{}`): a value already exists", def.label, def.props.join("`, `"))
    } else {
        REFUSED.into()
    })
}

/// A write refused for lacking a property a `NOT NULL` or `NODE KEY`
/// constraint requires. A session that is not shown the constraint is told
/// [`REFUSED`] alone.
pub(crate) fn required_missing(def: &ConstraintDef) -> GraphError {
    sometimes!("graph.constraint refused", true);
    GraphError::ConstraintViolation(if crate::access::sees_constraint(def) {
        format!("`{}`.`{}` is required", def.label, def.props.join("`, `"))
    } else {
        REFUSED.into()
    })
}

/// What a refused write says of a constraint `SHOW CONSTRAINTS` leaves out for
/// the statement's session ([`crate::access::sees_constraint`]): no label, no
/// property, and one sentence for every kind of constraint.
pub(crate) const REFUSED: &str = "a constraint refused the write";

/// Whether the planner hint `h` names an index `catalogue` or `constraints`,
/// one graph's, holds, and `access`, the session's scope on that graph, may
/// see ([`Graph::index_hint_unserved`]).
fn hint_held(
    h: &engram_cypher::IndexHint,
    catalogue: &HintCatalogue,
    constraints: &[LoadedConstraint],
    access: Option<&crate::AccessScope>,
) -> bool {
    use engram_cypher::IndexHintKind;
    let on_rel = h.on_relationships;
    // In the hinted variable's own dimension alone: a scope hiding a label
    // hides it from a node's hint, and the same name as a type is another
    // population (ledger L-2124).
    let seen = access.is_none_or(|a| {
        let shown = if on_rel { &a.types } else { &a.labels };
        shown.sees(std::slice::from_ref(&h.label)) && !h.props.iter().any(|p| a.denied_props.contains(p))
    });
    let range = || {
        catalogue.range.contains(&(on_rel, h.label.clone(), h.props.clone()))
            || constraints.iter().any(|c| {
                matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                    && c.def.on_relationships == on_rel
                    && c.def.label == h.label
                    && c.def.props == h.props
            })
    };
    // A text index is a node's.
    let text = || match h.props.as_slice() {
        [prop] if !on_rel => catalogue.text.contains(&(h.label.clone(), prop.clone())),
        _ => false,
    };
    let point = || matches!(h.props.as_slice(), [prop] if !on_rel && catalogue.is_point(&h.label, prop));
    seen && match h.kind {
        IndexHintKind::Any => range() || text() || point(),
        IndexHintKind::Range => range(),
        IndexHintKind::Text => text(),
        IndexHintKind::Point => point(),
    }
}

/// `f`, reading the graph as the store holds it rather than as the running
/// statement may see it: no scope is installed while it runs, and the
/// statement's is back when it returns. A constraint holds over every entity
/// and every value, including one the statement's scope hides or strips, so
/// its checks compare against what is stored — through the scope, a denied
/// property read as absent, and a duplicate of it went in unrefused.
pub(crate) fn unscoped<R>(f: impl FnOnce() -> R) -> R {
    crate::access::with_access(None, f)
}

fn def_to_value(def: &IndexDef) -> Value {
    let mut m = BTreeMap::new();
    match def {
        IndexDef::Vector {
            labels,
            prop,
            config,
        } => {
            m.insert(
                "kind".into(),
                Value::Str(if config.on_relationships { "rel_vector" } else { "vector" }.into()),
            );
            // ONE LABEL WRITES THE ROW AN OLDER BUILD WROTE, and an older
            // build reading a multi-label row finds no `label` and skips it
            // rather than index one of the labels.
            match labels.as_slice() {
                [one] => {
                    m.insert("label".into(), Value::Str(one.clone()));
                }
                many => {
                    m.insert(
                        "labels".into(),
                        Value::List(many.iter().cloned().map(Value::Str).collect::<Vec<_>>().into()),
                    );
                }
            }
            m.insert("prop".into(), Value::Str(prop.clone()));
            // ONLY WHAT WAS SET, so an index created without OPTIONS writes
            // the row an older build wrote.
            if let Some(d) = config.dimensions {
                m.insert("dims".into(), Value::Int(d as i64));
            }
            if config.similarity != Similarity::Cosine {
                m.insert(
                    "similarity".into(),
                    Value::Str(config.similarity.as_str().to_ascii_lowercase()),
                );
            }
            if let Some(q) = config.quantization {
                m.insert("quantization".into(), Value::Bool(q));
            }
            if let Some(t) = config.quantization_type {
                m.insert("quantization_type".into(), Value::Str(t.as_str().into()));
            }
            if let Some(p) = config.expansion_pct {
                m.insert("expansion_pct".into(), Value::Int(i64::from(p)));
            }
            if let Some(n) = config.hnsw_m {
                m.insert("hnsw_m".into(), Value::Int(n as i64));
            }
            if let Some(n) = config.hnsw_ef_construction {
                m.insert("hnsw_efc".into(), Value::Int(n as i64));
            }
            if let Some(s) = &config.space {
                m.insert("space".into(), Value::Str(s.clone()));
            }
            if !config.filter_props.is_empty() {
                m.insert(
                    "filter_props".into(),
                    Value::List(
                        config
                            .filter_props
                            .iter()
                            .cloned()
                            .map(Value::Str)
                            .collect::<Vec<_>>()
                            .into(),
                    ),
                );
            }
        }
        IndexDef::Fulltext {
            labels,
            props,
            scoring,
            analyzer,
            on_relationships,
        } => {
            let by_default = *analyzer == Analyzer::default();
            let kind = match (*on_relationships, by_default) {
                (false, true) => "fulltext",
                (false, false) => "fulltext_by",
                (true, true) => "rel_fulltext",
                (true, false) => "rel_fulltext_by",
            };
            m.insert("kind".into(), Value::Str(kind.into()));
            if !by_default {
                m.insert("analyzer".into(), Value::Str(analyzer.name().into()));
            }
            // WRITTEN ONLY WHEN BM25, so a row this build writes for a
            // Tf index is byte-identical to one an older build wrote.
            if *scoring == Scoring::Bm25 {
                m.insert("scoring".into(), Value::Str("bm25".into()));
            }
            m.insert(
                "labels".into(),
                Value::List(
                    labels
                        .iter()
                        .cloned()
                        .map(Value::Str)
                        .collect::<Vec<_>>()
                        .into(),
                ),
            );
            m.insert(
                "props".into(),
                Value::List(
                    props
                        .iter()
                        .cloned()
                        .map(Value::Str)
                        .collect::<Vec<_>>()
                        .into(),
                ),
            );
        }
        IndexDef::Range {
            label,
            props,
            on_relationships,
        } => {
            m.insert("kind".into(), Value::Str("range".into()));
            m.insert("label".into(), Value::Str(label.clone()));
            m.insert(
                "props".into(),
                Value::List(
                    props
                        .iter()
                        .cloned()
                        .map(Value::Str)
                        .collect::<Vec<_>>()
                        .into(),
                ),
            );
            if *on_relationships {
                m.insert("on_rel".into(), Value::Bool(true));
            }
        }
        IndexDef::Trigram { label, prop } => {
            m.insert("kind".into(), Value::Str("trigram".into()));
            m.insert("label".into(), Value::Str(label.clone()));
            m.insert("prop".into(), Value::Str(prop.clone()));
        }
        IndexDef::Point { label, prop } => {
            m.insert("kind".into(), Value::Str("point".into()));
            m.insert("label".into(), Value::Str(label.clone()));
            m.insert("prop".into(), Value::Str(prop.clone()));
        }
        IndexDef::Sparse {
            label,
            prop,
            config,
        } => {
            m.insert("kind".into(), Value::Str("sparse".into()));
            m.insert("label".into(), Value::Str(label.clone()));
            m.insert("prop".into(), Value::Str(prop.clone()));
            // ONLY WHAT WAS SET, so an index declared without OPTIONS or WITH
            // writes the row the first build wrote.
            if config.quantized {
                m.insert("quantized".into(), Value::Bool(true));
            }
            if let Some(p) = config.expansion_pct {
                m.insert("expansion_pct".into(), Value::Int(i64::from(p)));
            }
            if !config.filter_props.is_empty() {
                m.insert(
                    "filter_props".into(),
                    Value::List(
                        config
                            .filter_props
                            .iter()
                            .cloned()
                            .map(Value::Str)
                            .collect::<Vec<_>>()
                            .into(),
                    ),
                );
            }
        }
    }
    Value::Map(m)
}

fn value_to_def(v: &Value) -> Option<IndexDef> {
    let Value::Map(m) = v else { return None };
    let s = |k: &str| match m.get(k) {
        Some(Value::Str(s)) => Some(s.clone()),
        _ => None,
    };
    let list = |k: &str| match m.get(k) {
        Some(Value::List(items)) => {
            let mut out = Vec::new();
            for i in (items).iter() {
                match i {
                    Value::Str(s) => out.push(s.clone()),
                    _ => return None,
                }
            }
            Some(out)
        }
        _ => None,
    };
    // An analyzer this build does not know, from a newer one: the row is
    // skipped, as for an unknown scoring. Another would find other documents.
    let analyzer = |kind: &str| {
        if kind.ends_with("_by") { Analyzer::named(&s("analyzer")?) } else { Some(Analyzer::default()) }
    };
    match s("kind")?.as_str() {
        kind @ ("vector" | "rel_vector") => {
            let count = |k: &str| match m.get(k) {
                None => Some(None),
                Some(Value::Int(n)) if *n > 0 => Some(Some(*n as usize)),
                Some(_) => None,
            };
            Some(IndexDef::Vector {
                labels: match s("label") {
                    Some(one) => vec![one],
                    None => list("labels")?,
                },
                prop: s("prop")?,
                config: VectorConfig {
                    dimensions: count("dims")?,
                    // A similarity this build does not know, from a newer
                    // one: the row is skipped, as for an unknown fulltext
                    // scoring. Guessing a metric would silently re-rank.
                    similarity: match s("similarity").as_deref() {
                        None | Some("cosine") => Similarity::Cosine,
                        Some("euclidean") => Similarity::Euclidean,
                        Some("dot") => Similarity::Dot,
                        Some(_) => return None,
                    },
                    quantization: match m.get("quantization") {
                        None => None,
                        Some(Value::Bool(b)) => Some(*b),
                        Some(_) => return None,
                    },
                    // Codes this build does not know, from a newer one: the
                    // row is skipped, as for an unknown similarity.
                    quantization_type: match s("quantization_type") {
                        None => None,
                        Some(t) => Some(Quantization::parse(&t)?),
                    },
                    expansion_pct: match m.get("expansion_pct") {
                        None => None,
                        Some(Value::Int(n)) if *n > 0 => Some(u32::try_from(*n).ok()?),
                        Some(_) => return None,
                    },
                    hnsw_m: count("hnsw_m")?,
                    hnsw_ef_construction: count("hnsw_efc")?,
                    space: s("space"),
                    filter_props: if m.contains_key("filter_props") {
                        list("filter_props")?
                    } else {
                        Vec::new()
                    },
                    on_relationships: kind == "rel_vector",
                },
            })
        }
        // An index over relationships is scored by BM25 alone. A row that
        // names another scoring is a newer build's, and is skipped.
        kind @ ("rel_fulltext" | "rel_fulltext_by") => Some(IndexDef::Fulltext {
            labels: list("labels")?,
            props: list("props")?,
            analyzer: analyzer(kind)?,
            scoring: s("scoring").filter(|s| s == "bm25").map(|_| Scoring::Bm25)?,
            on_relationships: true,
        }),
        kind @ ("fulltext" | "fulltext_by") => Some(IndexDef::Fulltext {
            on_relationships: false,
            analyzer: analyzer(kind)?,
            labels: list("labels")?,
            props: list("props")?,
            // ABSENT MEANS `Tf`. An index written before this field existed
            // keeps term-frequency scoring for ever, which is what makes
            // adding BM25 a change no existing deployment can notice.
            scoring: match s("scoring").as_deref() {
                None | Some("tf") => Scoring::Tf,
                Some("bm25") => Scoring::Bm25,
                // A scoring this build has never heard of, from a newer one.
                // Refusing the ROW (skipping the index) is the conservative
                // direction: guessing a formula would silently re-rank.
                Some(_) => return None,
            },
        }),
        "range" => Some(IndexDef::Range {
            label: s("label")?,
            props: list("props")?,
            on_relationships: matches!(m.get("on_rel"), Some(Value::Bool(true))),
        }),
        "trigram" => Some(IndexDef::Trigram {
            label: s("label")?,
            prop: s("prop")?,
        }),
        "point" => Some(IndexDef::Point {
            label: s("label")?,
            prop: s("prop")?,
        }),
        "sparse" => Some(IndexDef::Sparse {
            label: s("label")?,
            prop: s("prop")?,
            config: SparseConfig {
                quantized: matches!(m.get("quantized"), Some(Value::Bool(true))),
                expansion_pct: match m.get("expansion_pct") {
                    Some(Value::Int(p)) => Some(u32::try_from(*p).ok()?),
                    _ => None,
                },
                filter_props: if m.contains_key("filter_props") {
                    list("filter_props")?
                } else {
                    Vec::new()
                },
            },
        }),
        // AN UNKNOWN KIND IS SKIPPED, NOT AN ERROR. A catalogue written by a
        // newer build can name an index this one has never heard of, and the
        // right answer is to carry on without it rather than to refuse to open
        // the database. Every caller treats `None` as "not an index I can use".
        _ => None,
    }
}

/// An `OPTIONS` value, which must be a literal: Neo4j reads the map at create
/// time, so an expression or a parameter is refused rather than guessed at.
fn option_literal(e: &engram_cypher::ast::Expr) -> Result<Value, GraphError> {
    use engram_cypher::ast::Expr;
    Ok(match e {
        Expr::Null => Value::Null,
        Expr::Bool(b) => Value::Bool(*b),
        Expr::Int(i) => Value::Int(*i),
        Expr::Float(f) => Value::Float(*f),
        Expr::Str(s) => Value::Str(s.clone()),
        Expr::Neg(inner) => match option_literal(inner)? {
            Value::Int(i) => Value::Int(-i),
            Value::Float(f) => Value::Float(-f),
            other => {
                return Err(GraphError::SchemaConflict(format!(
                    "OPTIONS: cannot negate {}",
                    other.type_name()
                )));
            }
        },
        Expr::List(items) => Value::List(
            items
                .iter()
                .map(option_literal)
                .collect::<Result<Vec<_>, _>>()?
                .into(),
        ),
        Expr::Map(entries) => {
            let mut m = BTreeMap::new();
            for (k, v) in entries {
                m.insert(k.clone(), option_literal(v)?);
            }
            Value::Map(m)
        }
        _ => {
            return Err(GraphError::SchemaConflict(
                "OPTIONS must be a literal map: expressions and parameters are not read".into(),
            ));
        }
    })
}

/// A vector index's `OPTIONS`, read and validated the way Neo4j does:
/// `{indexProvider: 'vector-2.0', indexConfig: {`vector.dimensions`: 1024,
/// `vector.similarity_function`: 'cosine', `vector.quantization.enabled`: true,
/// `vector.hnsw.m`: 16, `vector.hnsw.ef_construction`: 100}}`, plus Engram's
/// `engram.space`.
///
/// An unknown key or an out-of-range value is REFUSED, as Neo4j refuses it.
/// The OPTIONS map used to be discarded whole, so a misspelled
/// `vector.dimension` created an index that answered any dimension and said
/// nothing.
pub(crate) fn vector_config(
    options: Option<&engram_cypher::ast::Expr>,
) -> Result<VectorConfig, GraphError> {
    let refuse = |why: String| GraphError::SchemaConflict(format!("vector index OPTIONS: {why}"));
    let mut config = VectorConfig::default();
    let Some(options) = options else {
        return Ok(config);
    };
    let Value::Map(top) = option_literal(options)? else {
        return Err(refuse("must be a map".into()));
    };
    for (key, value) in &top {
        match key.as_str() {
            "indexProvider" => match value {
                Value::Str(p) if matches!(p.as_str(), "vector-1.0" | "vector-2.0" | "vector-3.0") => {}
                other => {
                    return Err(refuse(format!(
                        "indexProvider must be 'vector-1.0', 'vector-2.0' or 'vector-3.0', got {other:?}"
                    )));
                }
            },
            "indexConfig" => {
                let Value::Map(cfg) = value else {
                    return Err(refuse("indexConfig must be a map".into()));
                };
                for (k, v) in cfg {
                    let int_in = |lo: i64, hi: i64| match v {
                        Value::Int(n) if (lo..=hi).contains(n) => Ok(*n as usize),
                        other => Err(refuse(format!(
                            "`{k}` must be an integer from {lo} to {hi}, got {other:?}"
                        ))),
                    };
                    match k.as_str() {
                        "vector.dimensions" => config.dimensions = Some(int_in(1, 4096)?),
                        "vector.similarity_function" => {
                            config.similarity = match v {
                                Value::Str(s) if s.eq_ignore_ascii_case("cosine") => Similarity::Cosine,
                                Value::Str(s) if s.eq_ignore_ascii_case("euclidean") => {
                                    Similarity::Euclidean
                                }
                                Value::Str(s) if s.eq_ignore_ascii_case("dot") => Similarity::Dot,
                                other => {
                                    return Err(refuse(format!(
                                        "`{k}` must be 'cosine', 'euclidean' or 'dot', got {other:?}"
                                    )));
                                }
                            };
                        }
                        "vector.quantization.enabled" => match v {
                            Value::Bool(b) => config.quantization = Some(*b),
                            other => {
                                return Err(refuse(format!("`{k}` must be a boolean, got {other:?}")));
                            }
                        },
                        "vector.quantization.type" => match v {
                            Value::Str(s) if Quantization::parse(s).is_some() => {
                                config.quantization_type = Quantization::parse(s);
                            }
                            other => {
                                return Err(refuse(format!(
                                    "`{k}` must be 'none', 'scalar' or 'binary', got {other:?}"
                                )));
                            }
                        },
                        "vector.default_search_expansion_factor" => {
                            let f = match v {
                                Value::Int(n) => *n as f64,
                                Value::Float(f) => *f,
                                other => {
                                    return Err(refuse(format!(
                                        "`{k}` must be a number from 1 to 100, got {other:?}"
                                    )));
                                }
                            };
                            if !(1.0..=100.0).contains(&f) {
                                return Err(refuse(format!(
                                    "`{k}` must be a number from 1 to 100, got {f}"
                                )));
                            }
                            config.expansion_pct = Some((f * 100.0).round() as u32);
                        }
                        "vector.hnsw.m" => config.hnsw_m = Some(int_in(1, 512)?),
                        "vector.hnsw.ef_construction" => {
                            config.hnsw_ef_construction = Some(int_in(1, 3200)?);
                        }
                        "engram.space" => match v {
                            Value::Str(s) if !s.is_empty() => config.space = Some(s.clone()),
                            other => {
                                return Err(refuse(format!(
                                    "`{k}` must be a non-empty string, got {other:?}"
                                )));
                            }
                        },
                        _ => return Err(refuse(format!("`{k}` is not a vector index setting"))),
                    }
                }
            }
            _ => {
                return Err(refuse(format!(
                    "`{key}` is not an index option (expected indexProvider or indexConfig)"
                )));
            }
        }
    }
    // The two quantization settings must agree when both are given.
    match (config.quantization, config.quantization_type) {
        (Some(false), Some(t)) if t != Quantization::None => {
            return Err(refuse(format!(
                "`vector.quantization.enabled` is false but `vector.quantization.type` is '{}'",
                t.as_str()
            )));
        }
        (Some(true), Some(Quantization::None)) => {
            return Err(refuse(
                "`vector.quantization.enabled` is true but `vector.quantization.type` is 'none'".into(),
            ));
        }
        _ => {}
    }
    // Signs keep no magnitude, so neither a distance nor a raw inner product
    // can be estimated from them.
    if config.codes() == Quantization::Binary && config.similarity != Similarity::Cosine {
        return Err(refuse(format!(
            "binary quantization keeps only each component's sign, which cannot estimate a \
             {} score: use 'scalar' or 'none'",
            config.similarity.as_str().to_ascii_lowercase()
        )));
    }
    Ok(config)
}

/// The analyzer of a fulltext index that names none, as `SHOW INDEXES`
/// names it: split on anything that is not alphanumeric, lowercase,
/// nothing else (`engram_store::text`). It is close to Lucene's
/// `standard-no-stop-words`, Neo4j's default, and not identical to it: an
/// apostrophe or a dotted acronym splits here and stays whole there.
pub const FULLTEXT_ANALYZER: &str = "engram-alnum-lowercase";

/// A fulltext index's `OPTIONS`: `{indexProvider: 'fulltext-1.0', indexConfig:
/// {`fulltext.analyzer`: …, `fulltext.eventually_consistent`: …}}`.
///
/// Answers with the analyzer they name, one of
/// [`engram_store::fulltext::analyzers::NAMES`], or the default. A name that is
/// none of them is refused: another analyzer finds other documents.
/// `eventually_consistent` is accepted either way: an index here is caught up
/// before every query answers, which is the stronger of the two promises.
pub(crate) fn check_fulltext_options(
    options: Option<&engram_cypher::ast::Expr>,
) -> Result<Analyzer, GraphError> {
    let refuse = |why: String| GraphError::SchemaConflict(format!("fulltext index OPTIONS: {why}"));
    let mut analyzer = Analyzer::default();
    let Some(options) = options else {
        return Ok(analyzer);
    };
    let Value::Map(top) = option_literal(options)? else {
        return Err(refuse("must be a map".into()));
    };
    for (key, value) in &top {
        match key.as_str() {
            "indexProvider" => match value {
                Value::Str(p) if p == "fulltext-1.0" => {}
                other => {
                    return Err(refuse(format!(
                        "indexProvider must be 'fulltext-1.0', got {other:?}"
                    )));
                }
            },
            "indexConfig" => {
                let Value::Map(cfg) = value else {
                    return Err(refuse("indexConfig must be a map".into()));
                };
                for (k, v) in cfg {
                    match (k.as_str(), v) {
                        ("fulltext.analyzer", Value::Str(name)) => {
                            analyzer = Analyzer::named(name).ok_or_else(|| {
                                refuse(format!(
                                    "`fulltext.analyzer` '{name}' is not available (the analyzers there are: {})",
                                    crate::fulltext_analyzers::names()
                                ))
                            })?;
                        }
                        ("fulltext.analyzer", other) => {
                            return Err(refuse(format!(
                                "`fulltext.analyzer` must be the name of an analyzer, got {other:?}"
                            )));
                        }
                        ("fulltext.eventually_consistent", Value::Bool(_)) => {}
                        ("fulltext.eventually_consistent", other) => {
                            return Err(refuse(format!(
                                "`fulltext.eventually_consistent` must be a boolean, got {other:?}"
                            )));
                        }
                        _ => return Err(refuse(format!("`{k}` is not a fulltext index setting"))),
                    }
                }
            }
            _ => {
                return Err(refuse(format!(
                    "`{key}` is not an index option (expected indexProvider or indexConfig)"
                )));
            }
        }
    }
    Ok(analyzer)
}

/// `skip`, `limit` and `analyzer` for a fulltext query — Neo4j's `options`
/// argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FulltextWindow {
    /// Hits dropped from the top of the ranking.
    pub skip: usize,
    /// Hits kept after the skip; `None` keeps every one.
    pub limit: Option<usize>,
    /// The analyzer the question's own text is read by; `None` is the
    /// index's.
    pub analyzer: Option<Analyzer>,
}

impl FulltextWindow {
    /// How many of the best hits the window reaches, when it is bounded.
    pub(crate) fn reach(self) -> Option<usize> {
        self.limit.map(|l| self.skip.saturating_add(l))
    }

    /// Apply the window to a ranking that is already best first.
    pub(crate) fn apply<T>(self, mut ranked: Vec<T>) -> Vec<T> {
        if self.skip >= ranked.len() {
            return Vec::new();
        }
        ranked.drain(..self.skip);
        if let Some(l) = self.limit {
            ranked.truncate(l);
        }
        ranked
    }
}

/// The `WITH [n.a, …]` list of a `kind` (vector or sparse) index, checked:
/// each property once, and never the indexed property itself (an index
/// holds one such property per node).
fn filter_props(kind: &str, prop: &str, with: &[String]) -> Result<Vec<String>, GraphError> {
    let mut seen = std::collections::BTreeSet::new();
    for p in with {
        if p == prop {
            return Err(GraphError::SchemaConflict(format!(
                "{kind} index WITH: `{p}` is the {kind} property itself, not an additional property"
            )));
        }
        if !seen.insert(p.as_str()) {
            return Err(GraphError::SchemaConflict(format!(
                "{kind} index WITH: `{p}` is listed twice"
            )));
        }
    }
    Ok(with.to_vec())
}

/// A point index's `OPTIONS`, as Neo4j gives them: `{indexProvider:
/// 'point-1.0', indexConfig: {`spatial.wgs-84.min`: [-180, -90], ..}}`, the
/// bounds of the space its index is laid over. Engram's has none to lay, so
/// they are read, held to what they may be, and set aside.
fn point_options(options: Option<&engram_cypher::ast::Expr>) -> Result<(), GraphError> {
    let refuse = |why: String| GraphError::SchemaConflict(format!("point index OPTIONS: {why}"));
    let Some(options) = options else {
        return Ok(());
    };
    let Value::Map(top) = option_literal(options)? else {
        return Err(refuse("must be a map".into()));
    };
    for (key, value) in &top {
        match (key.as_str(), value) {
            ("indexProvider", Value::Str(p)) if p == "point-1.0" => {}
            ("indexProvider", _) => return Err(refuse("indexProvider must be 'point-1.0'".into())),
            ("indexConfig", Value::Map(config)) => {
                for (k, v) in config {
                    let bound = k.strip_prefix("spatial.").and_then(|k| k.strip_suffix(".min").or_else(|| k.strip_suffix(".max")));
                    let of = match bound {
                        Some("cartesian" | "wgs-84") => 2,
                        Some("cartesian-3d" | "wgs-84-3d") => 3,
                        _ => return Err(refuse(format!("`{k}` is not a point index setting (`spatial.cartesian.min` and its kind)"))),
                    };
                    let is_number = |v: &Value| matches!(v, Value::Int(_)) || matches!(v, Value::Float(f) if f.is_finite());
                    if !matches!(v, Value::List(at) if at.len() == of && at.iter().all(is_number)) {
                        return Err(refuse(format!("`{k}` must be a list of {of} numbers")));
                    }
                }
            }
            ("indexConfig", _) => return Err(refuse("indexConfig must be a map".into())),
            (other, _) => return Err(refuse(format!("`{other}` is not an option (indexProvider, indexConfig)"))),
        }
    }
    Ok(())
}

/// A sparse index's `OPTIONS`: `{indexProvider: 'engram-sparse-1.0',
/// indexConfig: {`sparse.quantization.enabled`: true,
/// `sparse.default_search_expansion_factor`: 2}}`. An unknown key or an
/// out-of-range value is refused by name, as a vector index's are.
pub(crate) fn sparse_config(
    options: Option<&engram_cypher::ast::Expr>,
) -> Result<SparseConfig, GraphError> {
    let refuse = |why: String| GraphError::SchemaConflict(format!("sparse index OPTIONS: {why}"));
    let mut config = SparseConfig::default();
    let Some(options) = options else {
        return Ok(config);
    };
    let Value::Map(top) = option_literal(options)? else {
        return Err(refuse("must be a map".into()));
    };
    for (key, value) in &top {
        match key.as_str() {
            "indexProvider" => match value {
                Value::Str(p) if p == "engram-sparse-1.0" => {}
                other => {
                    return Err(refuse(format!(
                        "indexProvider must be 'engram-sparse-1.0', got {other:?}"
                    )));
                }
            },
            "indexConfig" => {
                let Value::Map(cfg) = value else {
                    return Err(refuse("indexConfig must be a map".into()));
                };
                for (k, v) in cfg {
                    match k.as_str() {
                        "sparse.quantization.enabled" => match v {
                            Value::Bool(b) => config.quantized = *b,
                            other => {
                                return Err(refuse(format!("`{k}` must be a boolean, got {other:?}")));
                            }
                        },
                        "sparse.default_search_expansion_factor" => {
                            let f = match v {
                                Value::Int(n) => *n as f64,
                                Value::Float(f) => *f,
                                other => {
                                    return Err(refuse(format!(
                                        "`{k}` must be a number from 1 to 100, got {other:?}"
                                    )));
                                }
                            };
                            if !(1.0..=100.0).contains(&f) {
                                return Err(refuse(format!(
                                    "`{k}` must be a number from 1 to 100, got {f}"
                                )));
                            }
                            config.expansion_pct = Some((f * 100.0).round() as u32);
                        }
                        other => {
                            return Err(refuse(format!(
                                "`{other}` is not a sparse index setting \
                                 (sparse.quantization.enabled, sparse.default_search_expansion_factor)"
                            )));
                        }
                    }
                }
            }
            other => {
                return Err(refuse(format!(
                    "`{other}` is not an OPTIONS key (indexProvider, indexConfig)"
                )));
            }
        }
    }
    Ok(config)
}

/// A filtered search's predicates as filter-column tests, checked against
/// what the index declared, with Neo4j's rules and messages:
///
/// * the property must be one of the index's additional properties;
/// * at most one predicate per property per direction (`>`/`>=` are one
///   direction, `<`/`<=` the other), and an equality (`=` or `IN`) is the
///   only predicate on its property;
/// * `IN` takes a list, and no other comparison takes a list or a map.
fn vector_filter_columns(
    index: &str,
    declared: &[String],
    filters: &[crate::vector_index::VectorFilter],
) -> Result<Vec<(usize, crate::vector_index::FilterOp, Value)>, GraphError> {
    filter_columns("vector", index, declared, filters)
}

/// [`vector_filter_columns`] for an index of `kind` (`vector`, `sparse`):
/// the same rules, the messages naming the kind.
pub(crate) fn filter_columns(
    kind: &str,
    index: &str,
    declared: &[String],
    filters: &[crate::vector_index::VectorFilter],
) -> Result<Vec<(usize, crate::vector_index::FilterOp, Value)>, GraphError> {
    use crate::vector_index::FilterOp;
    // Per column: (equality, lower bound, upper bound) already seen.
    let mut seen: BTreeMap<usize, (bool, bool, bool)> = BTreeMap::new();
    let mut out = Vec::with_capacity(filters.len());
    for f in filters {
        let Some(col) = declared.iter().position(|p| *p == f.prop) else {
            return Err(GraphError::BadPropertyValue(format!(
                "wrong property for {kind} search with filters. The property `{}` is not an \
                 additional property for {kind} search with filters on the {kind} index `{index}`.",
                f.prop
            )));
        };
        match (&f.op, &f.operand) {
            (FilterOp::In, Value::List(_) | Value::Null) => {}
            (FilterOp::In, other) => {
                return Err(GraphError::BadPropertyValue(format!(
                    "{kind} search filter `{} IN …` needs a list, got {}",
                    f.prop,
                    other.type_name()
                )));
            }
            (_, Value::List(_) | Value::Map(_)) => {
                return Err(GraphError::BadPropertyValue(format!(
                    "{kind} search filter on `{}` compares with a {}: only `IN` takes a list",
                    f.prop,
                    f.operand.type_name()
                )));
            }
            _ => {}
        }
        let e = seen.entry(col).or_default();
        let clash = match f.op {
            FilterOp::Eq | FilterOp::In => {
                let c = e.0 || e.1 || e.2;
                e.0 = true;
                c
            }
            FilterOp::Gt | FilterOp::Ge => {
                let c = e.0 || e.1;
                e.1 = true;
                c
            }
            FilterOp::Lt | FilterOp::Le => {
                let c = e.0 || e.2;
                e.2 = true;
                c
            }
        };
        if clash {
            return Err(GraphError::BadPropertyValue(format!(
                "{kind} search filters on `{}`: at most one predicate per direction, and an \
                 equality is the only predicate on its property",
                f.prop
            )));
        }
        out.push((col, f.op, f.operand.clone()));
    }
    Ok(out)
}

/// `SHOW INDEXES`' `options` for any index: `{indexProvider, indexConfig}`.
fn index_options(def: &IndexDef) -> Value {
    let (provider, config) = match def {
        IndexDef::Vector { config, .. } => return vector_options(config),
        IndexDef::Fulltext { scoring, analyzer, .. } => {
            let mut cfg = BTreeMap::new();
            cfg.insert(
                "engram.scoring".to_string(),
                Value::Str(
                    match scoring {
                        Scoring::Tf => "TF",
                        Scoring::Bm25 => "BM25",
                    }
                    .into(),
                ),
            );
            cfg.insert(
                "fulltext.analyzer".to_string(),
                Value::Str(if *analyzer == Analyzer::default() { FULLTEXT_ANALYZER } else { analyzer.name() }.into()),
            );
            cfg.insert(
                "fulltext.eventually_consistent".to_string(),
                Value::Bool(false),
            );
            ("fulltext-1.0", cfg)
        }
        IndexDef::Range { .. } => ("range-1.0", BTreeMap::new()),
        IndexDef::Trigram { .. } => ("engram-trigram-1.0", BTreeMap::new()),
        // The bounds a statement may give one are read and set aside
        // ([`point_options`]): nothing is shown for them.
        IndexDef::Point { .. } => ("point-1.0", BTreeMap::new()),
        IndexDef::Sparse { config, .. } => {
            let mut cfg = BTreeMap::new();
            cfg.insert(
                "sparse.quantization.enabled".to_string(),
                Value::Bool(config.quantized),
            );
            cfg.insert(
                "sparse.default_search_expansion_factor".to_string(),
                Value::Float(config.expansion()),
            );
            ("engram-sparse-1.0", cfg)
        }
    };
    let mut out = BTreeMap::new();
    out.insert("indexProvider".to_string(), Value::Str(provider.into()));
    out.insert("indexConfig".to_string(), Value::Map(config));
    Value::Map(out)
}

/// `SHOW INDEXES`' `options` for a vector index: what the index DOES, with
/// defaults filled in, so a reader sees the configuration that is applied
/// rather than the one that was typed.
fn vector_options(config: &VectorConfig) -> Value {
    let (m, _, efc) = crate::hnsw::default_params();
    let mut cfg = BTreeMap::new();
    cfg.insert(
        "vector.dimensions".to_string(),
        config.dimensions.map_or(Value::Null, |d| Value::Int(d as i64)),
    );
    cfg.insert(
        "vector.similarity_function".to_string(),
        Value::Str(config.similarity.as_str().into()),
    );
    // What is APPLIED, which is now what was declared: `int8` codes when
    // enabled, `f32` otherwise. The default stays off (an owner decision:
    // Neo4j 2026 enables quantization by default).
    cfg.insert(
        "vector.quantization.enabled".to_string(),
        Value::Bool(config.codes() != Quantization::None),
    );
    cfg.insert(
        "vector.quantization.type".to_string(),
        Value::Str(config.codes().as_str().into()),
    );
    cfg.insert(
        "vector.default_search_expansion_factor".to_string(),
        Value::Float(config.expansion()),
    );
    cfg.insert(
        "vector.hnsw.m".to_string(),
        Value::Int(config.hnsw_m.unwrap_or(m) as i64),
    );
    cfg.insert(
        "vector.hnsw.ef_construction".to_string(),
        Value::Int(config.hnsw_ef_construction.unwrap_or(efc) as i64),
    );
    if let Some(s) = &config.space {
        cfg.insert("engram.space".to_string(), Value::Str(s.clone()));
    }
    let mut out = BTreeMap::new();
    out.insert("indexProvider".to_string(), Value::Str("vector-2.0".into()));
    out.insert("indexConfig".to_string(), Value::Map(cfg));
    Value::Map(out)
}

/// What a test runs inside a `DROP INDEX`, between its check of the index's
/// definition and its delete: where another session's drop and declaration
/// of the same name would land in production.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type DropIndexRaceHook = RaceHook;

/// A test's step, run once where a race lands (none in a build that serves).
type RaceHook = Box<dyn FnOnce(&Graph)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static DROP_INDEX_RACE_HOOK: std::cell::RefCell<Option<DropIndexRaceHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, inside the next `DROP INDEX` that finds
/// its index, between its check of the definition and its delete. Only in a
/// build with the `race-hooks-for-test` feature — this crate's tests and the
/// simulation: a build that serves has no hook to set (the review of #29).
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_drop_index_race_hook_for_test(hook: Option<DropIndexRaceHook>) {
    DROP_INDEX_RACE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_drop_index_race_hook() -> Option<RaceHook> {
    DROP_INDEX_RACE_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_drop_index_race_hook() -> Option<RaceHook> {
    None
}

/// What a test runs at the start of the next walk of a constraint's
/// population on this thread, once its ids are listed and before its first
/// record is read: where a stop arrives in production once a large
/// population's walk is under way (ledger L-2112). The listing of the ids
/// looks at the stop as it walks, so a stop asked before the walk is met
/// there, before any record is read.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type PopulationWalkHook = RaceHook;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static POPULATION_WALK_HOOK: std::cell::RefCell<Option<PopulationWalkHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, at the start of the next walk of a
/// constraint's population, after its ids are listed and before its first
/// record is read. Only in a build with the `race-hooks-for-test` feature: a
/// build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_population_walk_hook_for_test(hook: Option<PopulationWalkHook>) {
    POPULATION_WALK_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_population_walk_hook() -> Option<RaceHook> {
    POPULATION_WALK_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a walk that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_population_walk_hook() -> Option<RaceHook> {
    None
}

/// What a test runs inside a constraint's online build, once its declaration
/// has committed and before its first batch: where another administrator's
/// declaration would land in production while a large label is backfilled.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ConstraintBuildHook = RaceHook;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static CONSTRAINT_BUILD_HOOK: std::cell::RefCell<Option<ConstraintBuildHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, inside the next constraint build, after
/// its declaration commits and before its backfill's first batch. Only in a
/// build with the `race-hooks-for-test` feature: a build that serves has no
/// hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_constraint_build_hook_for_test(hook: Option<ConstraintBuildHook>) {
    CONSTRAINT_BUILD_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_constraint_build_hook() -> Option<RaceHook> {
    CONSTRAINT_BUILD_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_constraint_build_hook() -> Option<RaceHook> {
    None
}

/// What a test runs between a constraint build's batches, told how many
/// have committed: where a statement's stop lands in production while a
/// large label is backfilled — its timeout, its client's RESET or going
/// away, a close.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ConstraintBatchHook = Box<dyn Fn(&Graph, u64)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static CONSTRAINT_BATCH_HOOK: std::cell::RefCell<Option<ConstraintBatchHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook`, on this thread, after every batch a constraint build commits
/// and before the build reads its statement's stop, until it is set to
/// `None`. Only in a build with the `race-hooks-for-test` feature: a build
/// that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_constraint_batch_hook_for_test(hook: Option<ConstraintBatchHook>) {
    CONSTRAINT_BATCH_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, run once more, told `committed`: taken while it
/// runs, and put back after.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn run_constraint_batch_hook(g: &Graph, committed: u64) {
    let Some(hook) = CONSTRAINT_BATCH_HOOK.with(|h| h.borrow_mut().take()) else {
        return;
    };
    hook(g, committed);
    CONSTRAINT_BATCH_HOOK.with(|h| {
        let mut h = h.borrow_mut();
        if h.is_none() {
            *h = Some(hook);
        }
    });
}

/// Nothing: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn run_constraint_batch_hook(_: &Graph, _: u64) {}

/// What a test runs where a failed constraint build whose drop was refused
/// has noted the constraint left building, while its declaration still
/// holds the name's claim: where the server's maintenance tick may land in
/// production (the re-review of ledger L-2029).
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ConstraintLeftBuildingHook = RaceHook;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static CONSTRAINT_LEFT_BUILDING_HOOK: std::cell::RefCell<Option<ConstraintLeftBuildingHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, where the next failed constraint build
/// whose drop is refused has noted its constraint left building, before its
/// declaration lets go of the name's claim. Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_constraint_left_building_hook_for_test(hook: Option<ConstraintLeftBuildingHook>) {
    CONSTRAINT_LEFT_BUILDING_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_constraint_left_building_hook() -> Option<RaceHook> {
    CONSTRAINT_LEFT_BUILDING_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_constraint_left_building_hook() -> Option<RaceHook> {
    None
}

/// What a test runs inside the transaction that declares a constraint
/// built, once it has written and before it commits, at every attempt while
/// it is set: where another administrator's declaration lands in production,
/// so the step conflicts.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ConstraintOnlineHook = Box<dyn Fn(&Graph)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static CONSTRAINT_ONLINE_HOOK: std::cell::RefCell<Option<ConstraintOnlineHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook`, on this thread, inside every attempt of the step that
/// declares a constraint built, before its commit, until it is set to
/// `None`. Only in a build with the `race-hooks-for-test` feature: a build
/// that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_constraint_online_hook_for_test(hook: Option<ConstraintOnlineHook>) {
    CONSTRAINT_ONLINE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, run once more: taken while it runs, so a hook that
/// sets another is not undone, and put back after.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn run_constraint_online_hook(g: &Graph) {
    let Some(hook) = CONSTRAINT_ONLINE_HOOK.with(|h| h.borrow_mut().take()) else {
        return;
    };
    hook(g);
    CONSTRAINT_ONLINE_HOOK.with(|h| {
        let mut h = h.borrow_mut();
        if h.is_none() {
            *h = Some(hook);
        }
    });
}

/// Nothing: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn run_constraint_online_hook(_: &Graph) {}

impl Graph {
    /// The catalogue row an index or constraint `name` lives under:
    /// `family:name`, or `family:` and a keyed hash of the name in a keyed
    /// dictionary — an index named `person_email` names a label and a
    /// property, and the dictionary exists to keep those off the disk.
    /// `mint`: a write about to create the row, which decides an empty
    /// dictionary's form; a read of an empty one finds nothing either way.
    fn schema_row(&self, family: &str, name: &str, mint: bool) -> Result<Vec<u8>, GraphError> {
        let mut body = format!("{family}:").into_bytes();
        match self.dict_mode(mint)?.flatten() {
            None => body.extend_from_slice(name.as_bytes()),
            Some(h) => body.extend_from_slice(&h.hash(family, name)),
        }
        Ok(body)
    }

    /// A catalogue row's VALUE: in a keyed dictionary the name rides in it —
    /// sealed with it — behind a `0xFF` tag no JSON text can begin with.
    fn named_value(&self, name: &str, encoded: Vec<u8>) -> Result<Vec<u8>, GraphError> {
        if self.dict_mode(false)?.flatten().is_none() {
            return Ok(encoded);
        }
        let n = name.as_bytes();
        let len = u16::try_from(n.len())
            .map_err(|_| GraphError::SchemaConflict("a schema name longer than 65535 bytes".into()))?;
        let mut out = Vec::with_capacity(3 + n.len() + encoded.len());
        out.push(0xFF);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(n);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// A catalogue row's name and definition bytes, from its body (plain) or
    /// from its value (keyed — see [`Graph::named_value`]).
    fn unnamed<'b>(body: &[u8], family: &[u8], bytes: &'b [u8]) -> Option<(String, &'b [u8])> {
        if bytes.first() == Some(&0xFF) {
            let len = u16::from_be_bytes([*bytes.get(1)?, *bytes.get(2)?]) as usize;
            let name = std::str::from_utf8(bytes.get(3..3 + len)?).ok()?.to_string();
            return Some((name, &bytes[3 + len..]));
        }
        let pos = body.windows(family.len()).position(|w| w == family)?;
        Some((String::from_utf8_lossy(&body[pos + family.len()..]).into_owned(), bytes))
    }

    /// The key a constraint's marker rows are keyed by (`constraint_key`):
    /// `None` on a store that does not seal at rest, where the values a
    /// marker digests sit in plaintext records beside it; on one that does,
    /// its namespace's own key (remediation plan NEW-3), the keyed
    /// dictionary's, whatever form this graph's dictionary took, so a graph
    /// whose names predate encryption keys its markers too (remediation plan
    /// M23). Refused, never answered unkeyed, when the key is not to be had:
    /// an unkeyed marker is a dictionary test on disk, and a lookup under the
    /// wrong digest misses the duplicate it is there to find.
    pub(crate) fn marker_hasher(&self) -> Result<Option<engram_store::at_rest::NameHasher>, GraphError> {
        if let Some(h) = self.marker_keys.get() {
            return Ok(h);
        }
        let h = match self.store.at_rest() {
            None => None,
            Some(ar) => Some(
                ar.name_hasher(self.realm(), self.namespace())
                    .map_err(crate::name_key_refused)?,
            ),
        };
        Ok(self.marker_keys.keep(h, self.mark()))
    }

    /// A constraint's 8-byte identity: keyed wherever the store seals.
    pub(crate) fn con_digest(&self, name: &str) -> Result<[u8; 8], GraphError> {
        Ok(match self.marker_hasher()? {
            None => crate::constraint_key::constraint_digest(name),
            Some(h) => {
                let full = h.hash_bytes("constraint", name.as_bytes());
                full[..8].try_into().expect("8")
            }
        })
    }

    /// A marker row's key for constraint `con` and one canonical tuple —
    /// keyed wherever the store seals, so the key does not digest the VALUES
    /// in a way anyone can recompute.
    pub(crate) fn marker_key(&self, con: &[u8; 8], canon: &[u8]) -> Result<Vec<u8>, GraphError> {
        Ok(match self.marker_hasher()? {
            None => crate::constraint_key::marker_body(con, canon),
            Some(h) => {
                let mut v = Vec::with_capacity(25);
                v.push(crate::constraint_key::MARKER_TAG);
                v.extend_from_slice(con);
                v.extend_from_slice(&h.hash_bytes("constraint-tuple", canon));
                v
            }
        })
    }

    /// Whether this graph's markers may still be under the unkeyed digest a
    /// directory written in the clear keyed them by: on a store that seals,
    /// until [`Graph::key_constraint_markers`] has run here or recorded that
    /// it ran. While they may be, enforcement reads both forms, so no
    /// duplicate gets past a marker the step has not reached yet.
    fn unkeyed_markers_left(&self) -> bool {
        use std::sync::atomic::Ordering;
        match self.markers_state.load(Ordering::Acquire) {
            MARKERS_KEYED => false,
            MARKERS_UNKEYED_LEFT => true,
            _ => {
                // Only a positive record is kept as done: a read refused by a
                // view reads as absent, and that must mean "both forms".
                let done = self.store.at_rest().is_none()
                    || self.store.get(&self.kv, MARKERS_KEYED_BODY).as_deref() == Some(&[1u8][..]);
                // Nor is an answer kept that a refused read gave: its work
                // fails, and the graph asks again with the key back, rather
                // than reading both forms for as long as it stays open.
                if done || crate::statement_view::view_refusal().is_none() {
                    let state = if done { MARKERS_KEYED } else { MARKERS_UNKEYED_LEFT };
                    self.markers_state.store(state, Ordering::Release);
                }
                !done
            }
        }
    }

    /// The key a directory written in the clear kept `c`'s marker for the
    /// tuple `canon` under, while such markers may be left
    /// ([`Graph::unkeyed_markers_left`]); `None` once none can be, and on a
    /// store that does not seal, whose one form this is.
    fn unkeyed_marker(&self, c: &LoadedConstraint, canon: &[u8]) -> Option<Vec<u8>> {
        if !self.unkeyed_markers_left() {
            return None;
        }
        let con = crate::constraint_key::constraint_digest(&c.name);
        Some(crate::constraint_key::marker_body(&con, canon))
    }

    /// Run `f` with no index or constraint declared on this graph meanwhile.
    /// `ENCRYPT` looks for what covers its property, records it encrypted
    /// and installs that inside one (the library review's #16): a
    /// declaration either wrote before the look — which then refuses the
    /// `ENCRYPT` — or makes its own look for an encrypted property after the
    /// install, and is refused. Nothing serialised the two before, and a
    /// uniqueness constraint declared across an `ENCRYPT` kept markers that
    /// answered an equality to whoever wrote a value.
    ///
    /// The fence is this graph's own, so it orders the declarations made
    /// through this graph. That is every declaration on its coordinate
    /// wherever one graph serves a coordinate for as long as anything holds
    /// it, as the server's resolver does; the caller holds the graph
    /// throughout.
    pub fn with_schema_fenced<R>(&self, f: impl FnOnce() -> R) -> R {
        let _fence = self.schema_fence.lock().unwrap_or_else(|e| e.into_inner());
        f()
    }

    /// Arm a one-shot hook that runs in the next declaration of an index or
    /// a constraint, after its look for an encrypted property and before its
    /// write, with the schema fence held ([`Graph::with_schema_fenced`]): as
    /// if another administrator's statement landed there. Consumed on first
    /// use. Only in a build with the `race-hooks-for-test` feature — this
    /// crate's tests, the server's and the simulation: a build that serves
    /// has no hook to set.
    #[doc(hidden)]
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    pub fn set_schema_declare_hook_for_test(&self, hook: Option<crate::ColumnRewriteHook>) {
        *self.schema_declare_hook.write().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Where a declaration stands between its look for an encrypted
    /// property and its write: an armed
    /// `Graph::set_schema_declare_hook_for_test` runs here, once.
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    fn schema_declare_seam(&self) {
        let hook = self.schema_declare_hook.write().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(hook) = hook {
            hook(self);
        }
    }

    /// None: a build that serves has no hook.
    #[cfg(not(any(test, feature = "race-hooks-for-test")))]
    fn schema_declare_seam(&self) {}

    /// Execute a schema command.
    pub fn apply_schema(&self, cmd: &SchemaCmd) -> Result<(), GraphError> {
        // Held to the statement's scope before anything — the fence, the
        // name's existence, the population — is looked at.
        crate::access::hold_schema(cmd)?;
        if let SchemaCmd::CreateConstraint { kind, props, of_type, .. } = cmd {
            crate::property_types::whole(*kind, props, of_type.as_ref())?;
        }
        // A declaration holds the fence from its look for an encrypted
        // property to its write (`Graph::with_schema_fenced`). A `DROP INDEX`
        // holds it from its read of the definition to its delete, so no
        // declaration of the name lands between the check its scope makes and
        // what it deletes (`drop_schema`).
        let fence = matches!(
            cmd,
            SchemaCmd::CreateVectorIndex { .. }
                | SchemaCmd::CreateSparseIndex { .. }
                | SchemaCmd::CreateTrigramIndex { .. }
                | SchemaCmd::CreatePointIndex { .. }
                | SchemaCmd::CreateFulltextIndex { .. }
                | SchemaCmd::CreateRangeIndex { .. }
                | SchemaCmd::CreateConstraint { .. }
                | SchemaCmd::DropIndex { .. }
        )
        .then(|| self.schema_fence.lock().unwrap_or_else(|e| e.into_inner()));
        // A constraint another transaction's COMMIT has built and not yet
        // decided is waited out first (ledger L-2370), fenced from there.
        // Inside an explicit transaction the statement is queued, and its own
        // COMMIT waits.
        let waits = self.prepared_names_for(cmd);
        let fence = if !waits.is_empty() && !self.in_explicit_txn() {
            drop(fence);
            Some(self.fence_past_prepared_of(|| self.prepared_names_for(cmd), &[])?)
        } else {
            fence
        };
        // No index or constraint over an encrypted property (`columns.rs`).
        match cmd {
            // The `WITH [...]` filter columns too: each holds its values.
            SchemaCmd::CreateVectorIndex { prop, with, .. } | SchemaCmd::CreateSparseIndex { prop, with, .. } => {
                crate::columns::check_schema(self, std::slice::from_ref(prop))?;
                crate::columns::check_schema(self, with)?
            }
            SchemaCmd::CreateTrigramIndex { prop, .. } | SchemaCmd::CreatePointIndex { prop, .. } => {
                crate::columns::check_schema(self, std::slice::from_ref(prop))?
            }
            SchemaCmd::CreateFulltextIndex { props, .. }
            | SchemaCmd::CreateRangeIndex { props, .. }
            | SchemaCmd::CreateConstraint { props, .. } => crate::columns::check_schema(self, props)?,
            _ => {}
        }
        // The declare hook is a declaration's: a `DROP INDEX` holds the
        // fence, and declares nothing.
        if fence.is_some() && !matches!(cmd, SchemaCmd::DropIndex { .. }) {
            self.schema_declare_seam();
        }
        match cmd {
            SchemaCmd::CreateVectorIndex {
                name,
                if_not_exists,
                labels,
                prop,
                with,
                options,
                on_relationships,
            } => {
                let mut config = vector_config(options.as_ref())?;
                config.filter_props = filter_props("vector", prop, with)?;
                config.on_relationships = *on_relationships;
                // A relationship index answers `queryRelationships` and a
                // SEARCH over relationships, neither of which takes a filter.
                if *on_relationships && !config.filter_props.is_empty() {
                    return Err(GraphError::SchemaConflict(
                        "a relationship vector index takes no WITH properties: it is queried \
                         with db.index.vector.queryRelationships, which has no filter"
                            .into(),
                    ));
                }
                self.create_index(
                    name,
                    *if_not_exists,
                    IndexDef::Vector {
                        labels: labels.clone(),
                        prop: prop.clone(),
                        config,
                    },
                )
            }
            SchemaCmd::CreateFulltextIndex {
                name,
                if_not_exists,
                labels,
                props,
                options,
                on_relationships,
            } => {
                let analyzer = check_fulltext_options(options.as_ref())?;
                self.create_index(
                    name,
                    *if_not_exists,
                    IndexDef::Fulltext {
                        labels: labels.clone(),
                        props: props.clone(),
                        // Read HERE, at create, and written into the row. An
                        // index over relationships has one scoring.
                        scoring: if *on_relationships { Scoring::Bm25 } else { self.fulltext_default_scoring() },
                        analyzer,
                        on_relationships: *on_relationships,
                    },
                )
            }
            SchemaCmd::CreateSparseIndex {
                name,
                if_not_exists,
                label,
                prop,
                with,
                options,
            } => {
                let mut config = sparse_config(options.as_ref())?;
                config.filter_props = filter_props("sparse", prop, with)?;
                self.create_index(
                    name,
                    *if_not_exists,
                    IndexDef::Sparse {
                        label: label.clone(),
                        prop: prop.clone(),
                        config,
                    },
                )
            }
            SchemaCmd::CreatePointIndex { name, if_not_exists, label, prop, options } => {
                point_options(options.as_ref())?;
                let name = name.clone().unwrap_or_else(|| crate::rule_names::of_point_index(label, prop));
                self.create_index(&name, *if_not_exists, IndexDef::Point { label: label.clone(), prop: prop.clone() })
            }
            SchemaCmd::CreateTrigramIndex {
                name,
                if_not_exists,
                label,
                prop,
            } => self.create_index(
                name,
                *if_not_exists,
                IndexDef::Trigram {
                    label: label.clone(),
                    prop: prop.clone(),
                },
            ),
            SchemaCmd::CreateRangeIndex {
                name,
                if_not_exists,
                label,
                props,
                on_relationships,
            } => {
                let name = name
                    .clone()
                    .unwrap_or_else(|| crate::rule_names::of_range_index(*on_relationships, label, props));
                self.create_index(
                    &name,
                    *if_not_exists,
                    IndexDef::Range {
                        label: label.clone(),
                        props: props.clone(),
                        on_relationships: *on_relationships,
                    },
                )
            }
            SchemaCmd::CreateConstraint {
                name,
                if_not_exists,
                label,
                props,
                kind,
                of_type,
                on_relationships,
            } => {
                let name = name
                    .clone()
                    .unwrap_or_else(|| crate::rule_names::of_constraint(*kind, *on_relationships, label, props));
                self.create_constraint(
                    &name,
                    *if_not_exists,
                    ConstraintDef {
                        label: label.clone(),
                        props: props.clone(),
                        kind: *kind,
                        of_type: of_type.clone(),
                        on_relationships: *on_relationships,
                    },
                    fence,
                )
            }
            // SHOW is the one schema command that ANSWERS rather than
            // mutates; `run_stmt` routes it to `show_schema` before this
            // point. Refusing here (rather than answering and dropping the
            // rows) keeps a direct `apply_schema` caller honest.
            SchemaCmd::Show { subject, .. } => Err(GraphError::SchemaConflict(format!(
                "SHOW {subject} produces rows — run it as a statement"
            ))),
            // A server answers these, and takes them out before its engine.
            SchemaCmd::Transactions(_) => Err(GraphError::SchemaConflict(
                "SHOW and TERMINATE TRANSACTIONS are asked of a server's session, as a statement of its own".into(),
            )),
            // Refused by name as a statement (`unsupported_index`); here too,
            // for a direct caller.
            SchemaCmd::CreateUnsupportedIndex {
                kind,
                on_relationships,
                ..
            } => Err(GraphError::SchemaConflict(unsupported_index(kind, *on_relationships))),
            SchemaCmd::DropIndex { name, if_exists } => self.drop_schema("idx", name, *if_exists),
            SchemaCmd::DropConstraint { name, if_exists } => {
                self.drop_schema("con", name, *if_exists)
            }
        }
    }

    fn create_index(
        &self,
        name: &str,
        if_not_exists: bool,
        def: IndexDef,
    ) -> Result<(), GraphError> {
        // In an explicit transaction: checked now, applied at its COMMIT
        // (ledger L-2370).
        if self.in_explicit_txn() {
            return self.queue_schema(Planned::Index {
                name: name.to_string(),
                if_not_exists,
                def,
            });
        }
        if self.create_index_now(name, if_not_exists, def, false, &|_| {})? {
            self.index_created(name);
            crate::counts::add(crate::counts::Count::IndexesAdded, 1);
        }
        Ok(())
    }

    /// [`Graph::create_index`]'s decision and its row: written at once, or,
    /// `in_txn`, into the transaction installed on this thread, its name's
    /// row read recorded so a declaration of the name another session
    /// commits first conflicts it (a COMMIT's fold, ledger L-2370). Decided
    /// under the schema fence against the catalogue as committed, `over`
    /// applied: in a COMMIT's fold, the statements folded before it (ledger
    /// L-2376). Whether it made the index: `false` for one `IF NOT EXISTS`
    /// found made.
    fn create_index_now(
        &self,
        name: &str,
        if_not_exists: bool,
        def: IndexDef,
        in_txn: bool,
        over: &dyn Fn(&mut RuleCatalogue),
    ) -> Result<bool, GraphError> {
        let row = self.schema_row("idx", name, true)?;
        // In a COMMIT's fold, a RECORDED read, which sees the transaction's own
        // deletes: a declaration of the name another session commits first
        // conflicts it.
        let standing =
            if in_txn { self.store_get_w(&self.kv, &row).is_some() } else { self.store.get(&self.kv, &row).is_some() };
        match self.schema_rule_decision(name, NewRule::Index(&def), if_not_exists, over)? {
            Decision::Make => {}
            Decision::NoOp => return Ok(false),
            Decision::Refuse(r) => return Err(GraphError::SchemaRefused(r)),
        }
        // NEVER OVER A ROW THAT STANDS (ledger L-2376): a made index writes a
        // row of its name the transaction has not deleted only where the
        // decision was handed a catalogue that dropped it, and the row could
        // be one the statement's scope hides; written, it took that index's
        // place and left its sidecars. Refused saying only that the name is
        // taken.
        if standing {
            // A COMMIT's fold reads at the snapshot its transaction was opened
            // at, before the fence: a row another session deleted since is
            // gone from the catalogue the decision read, and the commit's
            // recorded read would conflict. Answered so, retryable.
            if in_txn && self.store.get(&self.kv, &row).is_none() {
                counted!("graph.an index create met a row of its name deleted since its transaction's snapshot");
                return Err(GraphError::TxnConflict);
            }
            counted!("graph.an index create met a row of its name its decision had not");
            return Err(GraphError::SchemaRefused(SchemaRefusal {
                code: SchemaRefusalCode::IndexWithNameAlreadyExists,
                message: format!("There already exists an index or a constraint called '{name}'."),
            }));
        }
        let encoded = self.named_value(name, json::to_json(&def_to_value(&def)).into_bytes())?;
        if in_txn {
            self.store_put(&self.kv, &row, StoredValue::Plain(encoded)).map_err(GraphError::Store)?;
        } else {
            self.autocommit(|allocated| self.store.put_noting(&self.kv, &row, StoredValue::Plain(encoded), allocated))
                .map_err(GraphError::Store)?;
        }
        Ok(true)
    }

    /// What a made index obliges once its row is committed: the caches that
    /// would answer without it let go of.
    fn index_created(&self, name: &str) {
        self.forget_index_caches(name);
        // The DECLARED-index catalogue is cached against the schema epoch, and
        // index DDL does NOT bump that epoch (only constraint DDL does). So the
        // cache has to be cleared HERE, or a planner keeps consulting a
        // catalogue taken before this index existed — which is exactly what a
        // test caught: `CREATE INDEX` after a first read left the planner
        // seeing an empty catalogue for the rest of the process.
        self.range_index_cache.borrow_mut().forget();
        self.trigram_index_cache.borrow_mut().forget();
        self.hint_catalogue_cache.borrow_mut().forget();
        counted!("graph.indexes created");
    }

    /// `CREATE CONSTRAINT`, built ONLINE — the remediation plan's A8.
    ///
    /// No step holds the population in one transaction. The constraint is
    /// enforced from a first, short transaction; the existing population is
    /// checked and marked in short batches of its own; a last short
    /// transaction declares it built. A concurrent write therefore conflicts
    /// with at most one batch, which re-runs, and the build finishes under
    /// any write load a batch can outrun. (It used to be ONE transaction over
    /// the whole population, re-run up to 64 times: on a large label under
    /// steady writes it could conflict every time and never finish.)
    ///
    /// 1. **Building.** The row is written with `building: true` and its
    ///    marker family declared. From its commit every write to the label
    ///    is enforced and marked as under a built constraint, except that a
    ///    marker MISS proves nothing yet: the row it would collide with may
    ///    not have been reached.
    /// 2. **Backfill.** The population as it stood after step 1, in ascending
    ///    id order, [`CONSTRAINT_BUILD_BATCH`] rows at most per transaction,
    ///    each through the write path's own `enforce_one`: checked against
    ///    every row marked so far, and then marked itself. A row written after
    ///    step 1 was marked by its own write. A violation FAILS the build: the
    ///    constraint and its markers are dropped and the violation is the
    ///    statement's error, so the constraint never existed.
    /// 3. **Online.** `building` is cleared in a transaction that re-reads the
    ///    row, so a build whose constraint was dropped under it cannot
    ///    resurrect it.
    ///
    /// While it builds, a write that would duplicate a row the build has
    /// already reached is refused, and one that duplicates a row it has not
    /// reached yet is let through and then fails the build — either way the
    /// constraint only ever exists over data that satisfies it. A server that
    /// stops mid-build resumes it at boot for its default graph
    /// ([`Graph::resume_constraint_builds`]), and its maintenance builds it
    /// for any other graph from that graph's opening
    /// ([`Graph::note_constraints_left_building`]): step 2 is idempotent,
    /// since a row's own marker is a hit on itself. One name is built by one
    /// build at a time (`ConstraintBuilds`, ledger L-2029).
    ///
    /// `fence` is the schema fence the declaration holds
    /// ([`Graph::with_schema_fenced`]), let go once its row has committed:
    /// from then an `ENCRYPT` finds the constraint and refuses, so the
    /// backfill, which on a large label runs long, holds back no other
    /// declaration on the graph, nor a `DROP INDEX` on a worker thread that
    /// serves other sessions.
    fn create_constraint(
        &self,
        name: &str,
        if_not_exists: bool,
        def: ConstraintDef,
        fence: Option<std::sync::MutexGuard<'_, ()>>,
    ) -> Result<(), GraphError> {
        // In an explicit transaction: checked now, and built at its COMMIT,
        // before the commit that decides it (ledger L-2370). Neo4j types a
        // transaction by its statements, so one holding this holds no data
        // writes ([`Graph::note_txn_kind`]).
        if self.in_explicit_txn() {
            // Decided under the fence, held through the queue (ledger L-2376):
            // a COMMIT prepares a constraint only under it, so none this RUN
            // would be decided by becomes undecided between its look and its
            // decision. The RUN only reads.
            let queued = self.queue_schema(Planned::Constraint {
                name: name.to_string(),
                if_not_exists,
                def,
            });
            drop(fence);
            return queued;
        }
        // Every step runs in a transaction of its OWN, and opening one over
        // another would destroy its buffered writes: inside the wrapper a
        // server puts around one statement, which no schema statement takes
        // (`Stmt::may_write`), it is refused.
        if self.in_txn() {
            return Err(GraphError::SchemaConflict(
                "constraint DDL cannot run inside an open transaction".into(),
            ));
        }
        // DECIDED AS NEO4J DECIDES IT (ledger L-2376), under the schema fence
        // the statement holds: the name in the one namespace of constraints
        // and indexes, an equivalent constraint under another name, another
        // uniqueness or key constraint over its schema, and a range index
        // already over a uniqueness or key constraint's schema (ledger
        // L-2185). An index row of the constraint's own name and schema is the
        // index it owns (ledger L-2167), so a catalogue restored from `SHOW
        // INDEXES` and `SHOW CONSTRAINTS` still declares.
        match self.schema_rule_decision(name, NewRule::Constraint(&def), if_not_exists, &|_| {})? {
            Decision::Make => {}
            Decision::NoOp => return Ok(()),
            Decision::Refuse(r) => return Err(GraphError::SchemaRefused(r)),
        }
        self.create_constraint_decided(name, if_not_exists, def, fence)
    }

    /// [`Graph::create_constraint`] once its create is decided to make the
    /// rule: by the statement, or by a COMMIT's prepare, which decides it over
    /// its transaction's own earlier statements (ledger L-2376) and so must
    /// not decide it again over the catalogue alone.
    pub(crate) fn create_constraint_decided(
        &self,
        name: &str,
        if_not_exists: bool,
        def: ConstraintDef,
        fence: Option<std::sync::MutexGuard<'_, ()>>,
    ) -> Result<(), GraphError> {
        // WHAT IT PUBLISHED TOOK EFFECT ONLY IF IT STILL STANDS (ledger
        // L-1950). The declaration commits before the backfill, so a refusal
        // after it is answered as one whose schema change was made — unless
        // the build failed and dropped what it declared, its markers with it:
        // then nothing of the statement stands, and it is one to run again,
        // as it was before anything was declared. Told otherwise, a client
        // was answered that the constraint existed when it did not, and its
        // driver did not run it again, which would have made it.
        let dropped = std::cell::Cell::new(false);
        crate::publishing_unless_undone(|| {
            let r = self.declare_and_build_constraint(name, if_not_exists, def, fence, &dropped);
            if dropped.get() {
                counted!("graph.statements whose schema change was undone before they were answered");
            }
            (r, dropped.get())
        })
    }

    /// Whether the constraint that stands under `name`, met by a create of
    /// `def` once it was decided, makes it nothing under `IF NOT EXISTS`: any
    /// where the statement wrote the name, and under a made-up one only `def`
    /// itself, as [`RuleCatalogue::decide_by_name`] answers it.
    fn standing_name_is_nothing(&self, name: &str, def: &ConstraintDef) -> Result<bool, GraphError> {
        Ok(!crate::rule_names::is_made_up(name, NewRule::Constraint(def))
            || self.rules_named(name)?.constraint(name) == Some(def))
    }

    /// [`Graph::create_constraint`]'s steps, `dropped` set when a build that
    /// failed dropped the constraint it declared.
    fn declare_and_build_constraint(
        &self,
        name: &str,
        if_not_exists: bool,
        def: ConstraintDef,
        fence: Option<std::sync::MutexGuard<'_, ()>>,
        dropped: &std::cell::Cell<bool>,
    ) -> Result<(), GraphError> {
        // ONE BUILD OF A NAME AT A TIME (ledger L-2029): claimed before the
        // row is written, so neither a start's resume nor the maintenance's
        // retry builds it beside this build ([`ConstraintBuilds`]).
        let mut claim = self.constraint_builds.claim(name);
        let _claim = loop {
            let seen = self.constraint_builds.wakes();
            let declared = self.in_own_txn(|| {
                let row = self.schema_row("con", name, true)?;
                // A RECORDED existence read: a racing create of the same name
                // conflicts at validation instead of both writing the row.
                if self.store_get_w(&self.kv, &row).is_some() {
                    if if_not_exists && self.standing_name_is_nothing(name, &def)? {
                        return Ok(Declared::Exists);
                    }
                    return Err(GraphError::SchemaRefused(SchemaRefusal {
                        code: SchemaRefusalCode::ConstraintWithNameAlreadyExists,
                        message: format!("There already exists a constraint called '{name}'."),
                    }));
                }
                // Another build holds the name, and its row is gone: a build
                // of a constraint dropped under it, which ends at its next
                // batch. Declared beside it, the row it then found was this
                // one, which it dropped as it failed.
                if claim.is_none() {
                    return Ok(Declared::Busy);
                }
                let encoded = self.named_value(
                    name,
                    json::to_json(&constraint_row_value(&def, true, true)).into_bytes(),
                )?;
                self.store_put(&self.kv, &row, StoredValue::Plain(encoded))
                    .map_err(GraphError::Store)?;
                // The epoch bump commits atomically with the row: in-flight
                // writers that enforced against the old list read this key and
                // abort, and re-run enforcing the building constraint.
                self.bump_constraint_epoch()?;
                Ok(Declared::Made)
            })?;
            match declared {
                Declared::Made => break claim,
                Declared::Exists => return Ok(()),
                Declared::Busy => {
                    counted!("graph.constraint declarations that waited for an earlier build of their name");
                    if !self.constraint_builds.wait_past(name, seen, &crate::cancel::cancel_requested) {
                        return Err(GraphError::Cancelled);
                    }
                    claim = self.constraint_builds.claim(name);
                }
            }
        };
        drop(fence);
        if let Some(hook) = take_constraint_build_hook() {
            hook(self);
        }
        // Over what is STORED, not what the statement's scope shows: through a
        // scope that denies the property every value reads as absent, and a
        // population already holding a duplicate would be certified.
        let built = unscoped(|| self.build_constraint(name, &def, dropped));
        // Counted as made once it is (ledger L-2371): its own index is not.
        if built.is_ok() {
            crate::counts::add(crate::counts::Count::ConstraintsAdded, 1);
        }
        built
    }

    /// Run `f` in a transaction of its own: re-run on an OCC conflict (up to
    /// 64 times), rolled back on its error — and on a read the thread's key
    /// view refused, whose refusal is the error.
    fn in_own_txn<R>(&self, mut f: impl FnMut() -> Result<R, GraphError>) -> Result<R, GraphError> {
        let mut attempt = 0u32;
        loop {
            let txn = self.open_txn();
            let (txn, r) = self.with_txn(txn, &mut f);
            // NOTHING DECIDED ACROSS A REFUSED READ IS COMMITTED. A read the
            // view refused answered as absent, and `f` went on: the keying
            // step's batch read a marker's owner as gone, deleted the marker
            // as a stale one and keyed none in its place, and committed that,
            // so once the key was back nothing was left to move and the
            // owner's value took a duplicate. A commit does not look at the
            // view, so each batch is held to it here, before its commit.
            let r = match (r, crate::statement_view::view_refusal()) {
                (Ok(_), Some(e)) => {
                    counted!("graph.schema batch rolled back: a read under its view was refused");
                    Err(GraphError::Store(e))
                }
                (r, _) => r,
            };
            match r {
                Ok(v) => match self.commit_owned(txn) {
                    Ok(()) => return Ok(v),
                    Err(GraphError::TxnConflict) if attempt < 64 => {
                        attempt += 1;
                        counted!("graph.constraint ddl re-run on conflict");
                        std::thread::yield_now();
                    }
                    Err(e) => return Err(e),
                },
                Err(e) => {
                    self.rollback_owned(txn);
                    return Err(e);
                }
            }
        }
    }

    /// Steps 2 and 3 of [`Graph::create_constraint`] for the building
    /// constraint `name`: backfill, then declare it built. A violation, or a
    /// batch that cannot commit, drops the constraint and is returned, and
    /// `dropped` is set once the drop has committed.
    fn build_constraint(
        &self,
        name: &str,
        def: &ConstraintDef,
        dropped: &std::cell::Cell<bool>,
    ) -> Result<(), GraphError> {
        // The digest a loaded constraint recomputes (`con_digest`): keyed on a
        // store that seals, so the markers written here are the ones every
        // later write, and a restart, looks for.
        let c = LoadedConstraint {
            name: name.to_string(),
            def: def.clone(),
            digest: self.con_digest(name)?,
            markers_built: true,
            building: true,
        };
        // The population as it stood once the constraint was enforced: every
        // row written since was checked and marked by its own write. Held on
        // the statement's meter for the build's life, 8 bytes a member
        // (ledger L-2115): a schema statement's meter counts and never
        // refuses (L-1950), so the ids are what the memory line and the
        // reclaim's choice see, and the declaration goes on. Uncharged, a
        // declaration over 50,000 members peaked at 0 bytes.
        //
        // A walk the statement's stop ended is a failed build too: returned
        // past the drop, it left the constraint BUILDING, enforced on every
        // write until the next start, under a statement its client was told
        // had stopped (ledger L-2115).
        let listed = if def.on_relationships {
            self.rel_ids_of_type_resolved(&def.label).and_then(|mut ids| {
                ids.sort_unstable();
                ids.dedup();
                crate::HeldIds::of_statement(std::sync::Arc::new(ids))
            })
        } else {
            self.label_ids_held(&def.label)
        };
        let ids: crate::HeldIds = match listed {
            Ok(ids) => ids,
            Err(e) => return Err(self.fail_constraint_build(name, e, dropped)),
        };
        let mut all_encodable = true;
        let mut at = 0usize;
        let mut size = CONSTRAINT_BUILD_BATCH;
        let mut conflicts = 0u32;
        let mut committed = 0u64;
        while at < ids.len() {
            let chunk = &ids[at..(at + size).min(ids.len())];
            let txn = self.open_txn();
            let (txn, r) = self.with_txn(txn, || self.backfill_constraint_batch(&c, chunk));
            let r = match r {
                Ok(encodable) => self.commit_owned(txn).map(|()| encodable),
                Err(e) => {
                    self.rollback_owned(txn);
                    Err(e)
                }
            };
            match r {
                Ok(encodable) => {
                    all_encodable &= encodable;
                    at += chunk.len();
                    conflicts = 0;
                    size = (size * 2).min(CONSTRAINT_BUILD_BATCH);
                    counted!("graph.constraint build batches committed");
                    committed += 1;
                    // A server stopped here leaves the constraint BUILDING:
                    // enforced, part-marked, and resumed at the next boot.
                    crash_point("graph.constraint build between batches");
                    // A declaration waiting on this build's name looks again
                    // at its row and its stop ([`ConstraintBuilds::wait_past`]).
                    self.constraint_builds.wake();
                    run_constraint_batch_hook(self, committed);
                    // THE STATEMENT'S STOP, between batches (ledger L-2115):
                    // a timeout, its client's RESET or its going away, or a
                    // close. Read nowhere before, a stopped declaration over
                    // a large label ran its whole backfill. Ended as a build
                    // whose population fails ends, the constraint dropped:
                    // its client is told the statement was stopped, and a
                    // constraint left BUILDING — enforced on every write and
                    // finished only at the next start — would be a
                    // declaration it was told did not happen, as Neo4j rolls
                    // a stopped schema transaction back. The markers its
                    // batches wrote are the dropped constraint's, which the
                    // drop's own path removes. A boot's resume runs under no
                    // statement, and is never stopped here.
                    if crate::cancel::cancel_requested() && at < ids.len() {
                        counted!("graph.constraint builds stopped between batches");
                        return Err(self.fail_constraint_build(name, GraphError::Cancelled, dropped));
                    }
                }
                // A write raced this batch: re-run it smaller, on fresh state.
                Err(GraphError::TxnConflict) if conflicts < 64 => {
                    conflicts += 1;
                    size = (size / 2).max(1);
                    counted!("graph.constraint build batch re-run on conflict");
                    std::thread::yield_now();
                }
                Err(e) => return Err(self.fail_constraint_build(name, e, dropped)),
            }
        }
        // EVERY VALUE THAT HAS A MARKER HAS IT NOW, and every write of one keeps it, so a
        // miss says there is none of the value. A member whose value has no marker, a NaN
        // or a vector, equals none that has one: it is looked for by a walk as it is
        // written ([`Self::enforce_one`]), and says nothing of the others.
        if !all_encodable {
            counted!("graph.constraint built over members whose value has no marker");
        }
        let online = self.in_own_txn(|| {
            let row = self.schema_row("con", name, false)?;
            match self.store_get_w(&self.kv, &row) {
                Some(bytes) => {
                    let (_, def_bytes) = Self::unnamed(&row, b"con:", &bytes)
                        .ok_or_else(|| GraphError::Corrupt("constraint name utf8".into()))?;
                    let (stored, _, building) = Self::decode_constraint(def_bytes)?;
                    if stored != *def {
                        return Ok(false);
                    }
                    if building {
                        let encoded = self.named_value(
                            name,
                            json::to_json(&constraint_row_value(def, true, false)).into_bytes(),
                        )?;
                        self.store_put(&self.kv, &row, StoredValue::Plain(encoded))
                            .map_err(GraphError::Store)?;
                        self.bump_constraint_epoch()?;
                        run_constraint_online_hook(self);
                    }
                    Ok(true)
                }
                None => Ok(false),
            }
        });
        match online {
            Ok(true) => {
                counted!("graph.constraints created");
                Ok(())
            }
            Ok(false) => Err(GraphError::SchemaConflict(format!(
                "constraint `{name}` was dropped while it was being built"
            ))),
            Err(e) => Err(self.fail_constraint_build(name, e, dropped)),
        }
    }

    /// One backfill batch of a building constraint: every row of `chunk`
    /// still in the population checked and marked through `enforce_one`.
    /// Returns whether every complete tuple it met was canonically
    /// encodable (a marker could be written for it).
    ///
    /// The constraint's row is re-read, RECORDED, first: a `DROP CONSTRAINT`
    /// that commits meanwhile conflicts this batch, whose re-run then finds
    /// the row gone and stops, rather than marking for a constraint that no
    /// longer exists.
    fn backfill_constraint_batch(
        &self,
        c: &LoadedConstraint,
        chunk: &[u64],
    ) -> Result<bool, GraphError> {
        let row = self.schema_row("con", &c.name, false)?;
        let still_building = match self.store_get_w(&self.kv, &row) {
            Some(bytes) => {
                let (_, def_bytes) = Self::unnamed(&row, b"con:", &bytes)
                    .ok_or_else(|| GraphError::Corrupt("constraint name utf8".into()))?;
                let (stored, _, building) = Self::decode_constraint(def_bytes)?;
                building && stored == c.def
            }
            None => false,
        };
        if !still_building {
            return Err(GraphError::SchemaConflict(format!(
                "constraint `{}` was dropped while it was being built",
                c.name
            )));
        }
        let what = if c.def.on_relationships {
            "relationship"
        } else {
            "node"
        };
        let mut encodable = true;
        for &id in chunk {
            // A row deleted, or moved out of the population, since the id
            // list was read: its markers went with it.
            let props = if c.def.on_relationships {
                match self.rel(id)? {
                    Some(r) if r.rel_type == c.def.label => r.props,
                    _ => continue,
                }
            } else {
                match self.node(id)? {
                    Some(Value::Node { labels, props, .. }) if labels.contains(&c.def.label) => {
                        props
                    }
                    _ => continue,
                }
            };
            let complete = c
                .def
                .props
                .iter()
                .all(|p| props.get(p).is_some_and(|v| !matches!(v, Value::Null)));
            if complete
                && matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                && Self::marker_canon(c, &props).is_none()
            {
                encodable = false;
            }
            self.enforce_one(c, id, c.def.on_relationships, &props)
                .map_err(|e| match e {
                    GraphError::ConstraintViolation(_) if c.def.kind == ConstraintKind::Typed => {
                        crate::property_types::misfit(what, &c.name, &c.def)
                    }
                    GraphError::ConstraintViolation(why) if !complete => {
                        GraphError::ConstraintViolation(format!(
                            "an existing {what} lacks `{}` required by `{}` ({why})",
                            c.def.props.join("`, `"),
                            c.name
                        ))
                    }
                    GraphError::ConstraintViolation(why) => {
                        GraphError::ConstraintViolation(format!(
                            "an existing duplicate `{}` blocks `{}`: {why}",
                            c.def.props.join("`, `"),
                            c.name
                        ))
                    }
                    e => e,
                })?;
        }
        Ok(encodable)
    }

    /// A build that cannot finish: drop what it declared, so the constraint
    /// never existed, and hand back why; `dropped` is set once the drop has
    /// committed.
    fn fail_constraint_build(&self, name: &str, why: GraphError, dropped: &std::cell::Cell<bool>) -> GraphError {
        sometimes!("graph.constraint refused", true);
        counted!("graph.constraint builds failed");
        // With the statement's stop set aside: a build its stop ended — at a
        // batch's commit, which a stopped statement's commit refuses, or
        // between batches — was dropped under that stop too, and the drop
        // refused, so a stopped declaration was left BUILDING, enforced on
        // every write until the next start (ledger L-2115).
        let set_aside = engram_cypher::cancel::install(None);
        let undone = self.drop_constraint(name, true, false);
        drop(set_aside);
        if let Err(e) = undone {
            // Left building: enforced, never declared built, and built again
            // — or failed and dropped — once its keys are back, by the
            // server's maintenance (ledger L-2029): noted on the graph for
            // its ticks, and noted again from the catalogue by the graph's
            // next opening when it is let go of, or the process stops, first.
            counted!("graph.constraint failed builds left to the next boot");
            self.constraint_builds.note_left();
            if let Some(hook) = take_constraint_left_building_hook() {
                hook(self);
            }
            return GraphError::SchemaConflict(format!(
                "{why}; the building constraint `{name}` could not be dropped ({e}): it stays enforced as \
                 building, and is built again, or dropped, once its keys are back — by the server's \
                 maintenance, while its graph is open or from its next opening"
            ));
        }
        dropped.set(true);
        why
    }

    /// Finish every constraint a stopped server left BUILDING — called at
    /// boot, before the server accepts connections. Each is backfilled
    /// again from the start (idempotent) and declared built, or, if its
    /// population violates it, dropped. Returns one line per constraint,
    /// telling the three outcomes apart (ledger L-2029): built, dropped —
    /// once the drop has committed — or left building, its drop refused, as
    /// a read its key could not answer refuses it, to be built again once
    /// the key is back ([`Graph::retry_constraint_builds_left_building`]).
    /// Said to be dropped whatever its drop did, a constraint left building
    /// and enforced was logged as gone. One a build of this process's has
    /// claimed is left to that build (`ConstraintBuilds`).
    pub fn resume_constraint_builds(&self) -> Result<Vec<String>, GraphError> {
        Ok(self
            .build_constraints_left_building(true)?
            .into_iter()
            .map(|e| e.line)
            .collect())
    }

    /// Build again, or drop, each constraint of this graph's that stands
    /// BUILDING with no build at it (ledger L-2029): one a build left so
    /// because its drop was refused — a key withdrawn while it backfilled
    /// refused the build's reads, and the drop's — and one the graph's
    /// catalogue held when it opened ([`Graph::note_constraints_left_building`]).
    /// Left so, it stayed enforced as building — a marker miss proving
    /// nothing — and listed, and `CREATE CONSTRAINT` was told it existed; a
    /// tenant's graph never had it built again, its note lost when the graph
    /// was let go of, and no start resuming any graph but the default one. A
    /// server asks as its maintenance ticks, on a thread of its own: each
    /// backfill runs on the thread that asks, for its whole length, 1,024
    /// rows a transaction. Each is backfilled again from
    /// the start, as at a start, once its catalogue can be read: declared
    /// built, or dropped if its population violates it. One whose keys are
    /// still out fails at its first read, is left building again, and is
    /// asked again at the next tick. One a build of this process's has
    /// claimed — a declaration's build in flight — is left to that build and
    /// noted again: that build may have noted it already, as it left it
    /// building, before letting go of its claim (`ConstraintBuilds`), so the
    /// next ask reads the catalogue again.
    /// Returns a line for each built or dropped; nothing while the graph
    /// notes none, at the cost of one atomic load
    /// ([`Graph::has_constraints_left_building`]).
    pub fn retry_constraint_builds_left_building(&self) -> Vec<String> {
        if !self.constraint_builds.left() {
            return Vec::new();
        }
        // First what a failed COMMIT's revert, or a start's recovery, could not
        // drop for want of its keys (ledger L-2370).
        let mut lines = self.recover_schema_intents();
        // A catalogue its keys cannot read yet: asked again at the next tick.
        lines.extend(
            self.build_constraints_left_building(false)
                .map(|ended| ended.into_iter().filter(|e| e.ended).map(|e| e.line).collect::<Vec<_>>())
                .unwrap_or_default(),
        );
        lines
    }

    /// Whether this graph notes a constraint that may stand BUILDING with no
    /// build at it, which [`Graph::retry_constraint_builds_left_building`]
    /// builds: one atomic load, which a server's maintenance tick asks before
    /// it takes any lock or key view for the graph (ledger L-2029).
    pub fn has_constraints_left_building(&self) -> bool {
        self.constraint_builds.left()
    }

    /// Note, from the catalogue, the constraints this graph holds BUILDING
    /// as it opens, for the maintenance to build
    /// ([`Graph::retry_constraint_builds_left_building`]), and say how many
    /// it found. Asked where a server makes a graph ready, before it serves,
    /// under its maintenance view: no build of this graph's is at any of
    /// them yet, so each was left building — by a process stopped mid-build,
    /// or by a build whose drop was refused in a life of the graph's that
    /// was let go of, or that a restart ended, before its keys came back
    /// (ledger L-2029). A catalogue that cannot be read, or that was read
    /// across a refused read, is noted too: the maintenance reads it once a
    /// tick finds its keys.
    pub fn note_constraints_left_building(&self) -> usize {
        match (self.load_constraints_named(), crate::statement_view::view_refusal()) {
            (Ok(cs), None) => {
                let n = cs.iter().filter(|c| c.building).count();
                if n > 0 {
                    counted!("graph.constraints found left building as their graph opened", n as u64);
                    self.constraint_builds.note_left();
                }
                n
            }
            _ => {
                self.constraint_builds.note_left();
                0
            }
        }
    }

    /// Note that this graph may hold a constraint BUILDING with no build at
    /// it, its catalogue unread: what a server's opening of the graph notes
    /// when the graph's maintenance view cannot be had, for a tick to read
    /// once it can ([`Graph::note_constraints_left_building`]).
    pub fn note_constraints_may_be_left_building(&self) {
        self.constraint_builds.note_left();
    }

    /// [`Graph::resume_constraint_builds`]'s and
    /// [`Graph::retry_constraint_builds_left_building`]'s pass, `resumed` at
    /// a start, each build it begins counted as either: every constraint the catalogue
    /// holds BUILDING that no build of this process's has claimed, claimed
    /// and read again — a declaration's build may have finished between the
    /// catalogue's read and the claim — then built, or dropped. The graph's
    /// note is forgotten as the catalogue is read, and noted again by what
    /// the pass leaves building, or cannot read.
    fn build_constraints_left_building(&self, resumed: bool) -> Result<Vec<LeftBuildEnded>, GraphError> {
        // No statement's to count (ledger L-2371), whoever calls.
        let _uncounted = crate::counts::Uncounted::enter();
        self.constraint_builds.clear_left();
        let constraints = match (self.load_constraints_named(), crate::statement_view::view_refusal()) {
            (Ok(cs), None) => cs,
            (Ok(_), Some(e)) => {
                self.constraint_builds.note_left();
                return Err(GraphError::Store(e));
            }
            (Err(e), _) => {
                self.constraint_builds.note_left();
                return Err(e);
            }
        };
        let mut out = Vec::new();
        for c in constraints.into_iter().filter(|c| c.building) {
            // An explicit transaction's COMMIT built it and has not decided
            // it, or its revert's drop was refused (ledger L-2370): the
            // COMMIT's to decide, or the intent's recovery's to drop, never a
            // build's to finish.
            if self.constraint_builds.is_prepared(&c.name) {
                counted!("graph.constraint left building passed over: a transaction's COMMIT has not decided it");
                self.constraint_builds.note_left();
                continue;
            }
            // Claimed by a declaration's build: left to it, and noted again
            // (the re-review of ledger L-2029). A failed build whose drop was
            // refused notes the constraint while it still holds the claim,
            // let go of only as its declaration returns, so a pass between
            // the two cleared that note above and, passing the name over,
            // left nothing noted: the constraint stayed building until the
            // graph's next opening. The next tick reads the catalogue again,
            // and finds it built, or building with no build at it.
            let Some(_claim) = self.constraint_builds.claim(&c.name) else {
                counted!("graph.constraint left building passed over: a build of this process's holds its name");
                self.constraint_builds.note_left();
                continue;
            };
            match self.load_constraints_named() {
                Ok(now) if now.iter().any(|n| n.name == c.name && n.building && n.def == c.def) => {}
                Ok(_) => continue,
                Err(_) => {
                    self.constraint_builds.note_left();
                    continue;
                }
            }
            if resumed {
                counted!("graph.constraint builds resumed");
            } else {
                counted!("graph.constraint builds left building retried");
            }
            let dropped = std::cell::Cell::new(false);
            let built = self.build_constraint(&c.name, &c.def, &dropped);
            out.push(LeftBuildEnded {
                ended: built.is_ok() || dropped.get(),
                line: constraint_build_ended(&c.name, &built, dropped.get()),
            });
        }
        Ok(out)
    }

    fn create_constraint_in_txn(
        &self,
        name: &str,
        if_not_exists: bool,
        def: &ConstraintDef,
    ) -> Result<(), GraphError> {
        let def = def.clone();
        let row = self.schema_row("con", name, true)?;
        // A RECORDED existence read: a racing create of the same name
        // conflicts at validation instead of both writing the row.
        if self.store_get_w(&self.kv, &row).is_some() {
            if if_not_exists {
                return Ok(());
            }
            return Err(GraphError::SchemaConflict(format!(
                "constraint `{name}` already exists"
            )));
        }
        // VALIDATE THE EXISTING POPULATION FIRST — a constraint created over
        // violating data and enforced only forward would certify an integrity
        // rule that does not hold. The walk's reads are RECORDED (this runs
        // inside the DDL's transaction), so a concurrent same-value create
        // aborts one side instead of slipping past the check. Read as the
        // store holds it ([`unscoped`]): through a scope that denies the
        // property, every value read as absent, so no duplicate was found and
        // no marker was built for the ones already there.
        let what = if def.on_relationships {
            "relationship"
        } else {
            "node"
        };
        let digest = self.con_digest(name)?;
        // Backfill the marker family while validating. A population member
        // whose tuple the canonical encoding does not cover has no marker, and
        // equals none that has one (`constraint_key::canonical_tuple`).
        let mut all_encodable = true;
        // The duplicate check (the re-review of ledger L-2112): an encodable
        // tuple by the digest its marker row is keyed by, which is how the
        // markers will hold it unique, in an ordered set; one the encoding
        // does not cover — never `eq3`-equal to an encodable one — against
        // the others like it, compared as before. Each tuple was compared
        // with every one before it: over a label of a million members, about
        // 5e11 comparisons inside the boot's transaction. Not read back from
        // the marker rows the walk writes: a walk-enforced constraint's
        // markers from an earlier declaration are not kept as its members
        // change, and would name duplicates its population no longer holds.
        // The set holds a member's 16-byte digest, where it held its whole
        // tuple; it is the boot's (`upgrade_constraint_markers` is this
        // function's one caller), which runs no statement whose meter it
        // could be charged to. A declaration a statement makes is built in
        // batches (`build_constraint`), its duplicates found by the markers.
        let mut seen: std::collections::BTreeSet<[u8; 16]> = std::collections::BTreeSet::new();
        let mut seen_unencodable: Vec<Vec<Value>> = Vec::new();
        // The population one member at a time (ledger L-2112), each record
        // let go of once its tuple is taken: read whole into one list, every
        // member of the label or relationship of the type held its record and
        // its properties at once, with no stop read and nothing charged.
        unscoped(|| {
            self.for_each_in_population(&def, &mut |who, props| {
            let who = &who;
            let tuple: Vec<Option<&Value>> = def.props.iter().map(|p| props.get(p)).collect();
            let missing = tuple.iter().any(|v| v.is_none());
            if missing && matches!(def.kind, ConstraintKind::NotNull | ConstraintKind::NodeKey) {
                sometimes!("graph.constraint refused", true);
                // Which one is not said (remediation plan M9): the session may
                // not be able to see it.
                return Err(GraphError::ConstraintViolation(format!(
                    "an existing {what} lacks `{}`, which `{name}` requires",
                    def.props.join("`, `")
                )));
            }
            if crate::property_types::broken_by(&def, props) {
                sometimes!("graph.constraint refused", true);
                return Err(crate::property_types::misfit(what, name, &def));
            }
            if !missing && matches!(def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey) {
                let refs: Vec<&Value> = tuple.into_iter().map(|v| v.expect("checked")).collect();
                let dup = match crate::constraint_key::canonical_tuple(&refs) {
                    Some(canon) => {
                        let dup = !seen.insert(crate::constraint_key::tuple_digest(&canon));
                        if !dup {
                            self.store_put(
                                &self.index,
                                &self.marker_key(&digest, &canon)?,
                                StoredValue::Plain(who.to_be_bytes().to_vec()),
                            )
                            .map_err(GraphError::Store)?;
                        }
                        dup
                    }
                    None => {
                        all_encodable = false;
                        let t: Vec<Value> = refs.into_iter().cloned().collect();
                        let dup = seen_unencodable.iter().any(|s| {
                            s.iter()
                                .zip(&t)
                                .all(|(a, b)| a.eq3(b) == engram_cypher::Truth::True)
                        });
                        seen_unencodable.push(t);
                        dup
                    }
                };
                if dup {
                    sometimes!("graph.constraint refused", true);
                    return Err(GraphError::ConstraintViolation(format!(
                        "existing duplicate `{}` blocks `{name}`",
                        def.props.join("`, `")
                    )));
                }
            }
            Ok(())
            })
        })?;
        // As a build ends ([`Self::build_constraint`]).
        if !all_encodable {
            counted!("graph.constraint built over members whose value has no marker");
        }
        let encoded = self.named_value(
            name,
            json::to_json(&constraint_row_value(&def, true, false)).into_bytes(),
        )?;
        self.store_put(&self.kv, &row, StoredValue::Plain(encoded))
            .map_err(GraphError::Store)?;
        // The epoch bump commits atomically with the constraint: in-flight
        // writers that enforced against the old list read this key and abort.
        self.bump_constraint_epoch()?;
        counted!("graph.constraints created");
        Ok(())
    }

    fn drop_schema(&self, family: &str, name: &str, if_exists: bool) -> Result<(), GraphError> {
        // In an explicit transaction: applied at its COMMIT, and decided only
        // there (ledger L-2370). Whether the name exists is not looked at now:
        // an answer here for one the statement's scope hides, and at the
        // COMMIT for one that is missing, would tell the session by when it
        // was answered that the hidden one is there.
        if self.in_explicit_txn() {
            return self.queue_schema(Planned::Drop {
                constraint: family == "con",
                name: name.to_string(),
                if_exists,
            });
        }
        if family == "con" {
            return self.drop_constraint(name, if_exists, true);
        }
        if let Some(dropped) = self.drop_index_now(name, if_exists, false)? {
            self.index_dropped(name, dropped);
            crate::counts::add(crate::counts::Count::IndexesRemoved, 1);
        }
        Ok(())
    }

    /// `DROP INDEX`'s checks and its row's delete: at once, or, `in_txn`,
    /// into the transaction installed on this thread (a COMMIT's fold, ledger
    /// L-2370). What it dropped, for [`Graph::index_dropped`] once the
    /// delete is committed: `None` for one `IF EXISTS` found missing.
    fn drop_index_now(&self, name: &str, if_exists: bool, in_txn: bool) -> Result<Option<DroppedIndex>, GraphError> {
        let family = "idx";
        // A UNIQUENESS OR KEY CONSTRAINT'S OWN INDEX IS DROPPED WITH ITS
        // CONSTRAINT, never alone, as Neo4j answers (ledger L-2185): `SHOW
        // INDEXES` lists it under its constraint's name (L-2167), so a DROP
        // INDEX of that name was answered as one that does not exist. Refused
        // under IF EXISTS too, since the index is there; an index row of the
        // name over another schema is an index of its own, and is dropped.
        if family == "idx" {
            let owner = self.load_constraints_named()?.into_iter().find(|c| {
                c.name == name
                    && matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                    && crate::access::sees_constraint(&c.def)
            });
            if let Some(owner) = owner {
                let its_own = match self.index_def(name) {
                    Ok(None) => true,
                    Ok(Some(IndexDef::Range {
                        label,
                        props,
                        on_relationships,
                    })) => {
                        label == owner.def.label && props == owner.def.props && on_relationships == owner.def.on_relationships
                    }
                    Ok(Some(_)) | Err(_) => false,
                };
                if its_own {
                    return Err(GraphError::SchemaConflict(format!(
                        "Unable to drop index: Index belongs to constraint: `{name}`"
                    )));
                }
            }
        }
        let row = self.schema_row(family, name, false)?;
        let scoped = crate::access::current().is_some();
        // One read of the definition, which the check below decides on, the
        // sidecar is named by and the delete removes. `apply_schema` holds
        // the schema fence across the drop, as a declaration holds it across
        // its own, so no drop and declaration of the name lands in between:
        // unfenced, the row the delete took could be another session's,
        // declared after the check over what the scope hides. A row that does
        // not decode is refused to a scoped statement, which cannot be shown
        // it sees it, and dropped by an unscoped one, which has nothing to
        // check.
        let found = match self.index_def(name) {
            Ok(def) => def.map(Some),
            Err(e) if scoped => return Err(e),
            Err(_) => Some(None),
        };
        // An index the statement's scope hides is not there for it, as it is
        // not in its `SHOW INDEXES` (M8): answered as one that does not
        // exist, and left in place. Dropped, it told a session that guessed
        // the name that it existed, and took it from every session that can
        // see it.
        let hidden = scoped && matches!(&found, Some(Some(d)) if !crate::access::sees_index(d));
        if hidden || found.is_none() {
            if if_exists {
                return Ok(None);
            }
            return Err(nothing_to_drop(false, name));
        }
        if let Some(hook) = take_drop_index_race_hook() {
            hook(self);
        }
        // A range index's label and properties, read before its row goes:
        // what its sidecars on disk are named by.
        let (range_label, range_props): (Option<String>, Vec<String>) = match found {
            Some(Some(IndexDef::Range { label, props, .. })) => (Some(label), props),
            _ => (None, Vec::new()),
        };
        if in_txn {
            self.store_delete_w(&self.kv, &row);
        } else {
            let _ = self.autocommit(|allocated| Ok(self.store.delete_noting(&self.kv, &row, allocated)));
        }
        Ok(Some(DroppedIndex { range_label, range_props }))
    }

    /// What a dropped index obliges once its delete is committed: its caches
    /// let go of, and its sidecars removed.
    fn index_dropped(&self, name: &str, dropped: DroppedIndex) {
        let DroppedIndex { range_label, range_props } = dropped;
        // Same obligation as `create_index`: a dropped index must stop being
        // consulted, and index DDL does not move the schema epoch. A dropped
        // index's sidecars go with it: a property it covered may be shredded
        // later, and nothing else would remove them.
        self.forget_index_caches(name);
        self.remove_index_sidecars(name);
        self.range_index_cache.borrow_mut().forget();
        self.trigram_index_cache.borrow_mut().forget();
        self.hint_catalogue_cache.borrow_mut().forget();
        self.let_go_of_undeclared_rel_indexes();
        self.let_go_of_undeclared_point_indexes();
        let its_label = range_label.clone();
        // And its range sidecar — its properties' values in sorted order,
        // loaded into memory at every open (the #28 review, major 4) — once
        // the catalogue change has committed, and only for a property no
        // other declared range index covers. A crash before the unlink
        // leaves the file to the sweep at the next open.
        if !range_props.is_empty() {
            crash_point("graph.between_drop_index_and_unlink");
            let defs = self.scan_range_indexes();
            let still: std::collections::BTreeSet<&str> =
                defs.iter().flat_map(|d| d.props.iter().map(String::as_str)).collect();
            for p in range_props.iter().filter(|p| !still.contains(p.as_str())) {
                if let Some(t) = self.token_peek("prop:", &self.props, p) {
                    self.remove_range_sidecar(t);
                }
            }
            // And the label-scoped file of each of its properties another
            // declaration still covers on some other label: no declaration
            // names this label's index over it now (ledger L-1958).
            if let Some(label) = range_label {
                let still_scoped =
                    |p: &str| defs.iter().any(|d| d.label == label && d.props.iter().any(|q| q == p));
                if let Some(l) = self.token_peek("lbl:", &self.labels, &label) {
                    for p in range_props.iter().filter(|p| still.contains(p.as_str()) && !still_scoped(p)) {
                        if let Some(t) = self.token_peek("prop:", &self.props, p) {
                            self.remove_scoped_range_sidecar(l, t);
                        }
                    }
                }
            }
        }
        // And what is held of it in memory, once its files can fill no slot.
        if let Some(label) = its_label {
            self.let_go_of_a_dropped_range_index(&label, &range_props);
        }
    }

    /// Forget what is cached for the index `name`: its vector, relationship
    /// vector and sparse snapshots, and its term indexes. Each cache is keyed
    /// by the definition it was built over as well as by the name, so this is
    /// not what keeps a name created again from being answered from the index
    /// it replaced — a query that read the old definition can cache it again
    /// after this runs. It drops what nothing will use again.
    pub(crate) fn forget_index_caches(&self, name: &str) {
        for cache in [&self.vector_cache, &self.rel_vector_cache] {
            cache.rcu(|c| {
                let mut next = (**c).clone();
                next.retain(|k, _| k.0 != name);
                next
            });
        }
        self.sparse_cache.rcu(|c| {
            let mut next = (**c).clone();
            next.retain(|k, _| k.0 != name);
            next
        });
        self.term_cache.borrow_mut().retain(|(n, _, _), _| n != name);
        self.rel_term_cache.borrow_mut().retain(|(n, _, _), _| n != name);
    }

    /// Drop a constraint: the schema row, its marker family, and the epoch
    /// bump, in one transaction — a recreate under the same name must not
    /// inherit stale markers. (A writer that loaded the old list and commits
    /// BEFORE this drop can strand a marker our snapshot cannot see; that
    /// straggler is harmless — verify-on-hit re-checks every hit against the
    /// live owner under the CURRENT constraint — and `verify_constraint_markers`
    /// names it.)
    fn drop_constraint(&self, name: &str, if_exists: bool, own_index: bool) -> Result<(), GraphError> {
        if self.in_txn() {
            return Err(GraphError::SchemaConflict(
                "constraint DDL cannot run inside an open transaction".into(),
            ));
        }
        let mut attempt = 0u32;
        loop {
            let txn = self.open_txn();
            let (txn, r) = self.with_txn(txn, || self.drop_constraint_rows(name, if_exists, own_index));
            // NOTHING DECIDED ACROSS A REFUSED READ IS COMMITTED, as in
            // `in_own_txn`. A read of the row the view refused answered it as
            // absent, so a drop asked `if_exists` deleted nothing and said it
            // had: a failed build's drop reported its constraint gone while it
            // stood, building, and the markers a refused scan did not show
            // were left (ledger L-1950).
            let r = match (r, crate::statement_view::view_refusal()) {
                (Ok(_), Some(e)) => {
                    counted!("graph.schema batch rolled back: a read under its view was refused");
                    Err(GraphError::Store(e))
                }
                (r, _) => r,
            };
            match r {
                Ok(dropped) => match self.commit_owned(txn) {
                    Ok(()) => {
                        // Counted once it is committed (ledger L-2371); its
                        // own index row's sidecars and caches let go of then.
                        if let Some(own) = dropped {
                            crate::counts::add(crate::counts::Count::ConstraintsRemoved, 1);
                            if let Some(index) = own {
                                self.index_dropped(name, index);
                            }
                        }
                        return Ok(());
                    }
                    Err(GraphError::TxnConflict) if attempt < 64 => {
                        attempt += 1;
                        counted!("graph.constraint ddl re-run on conflict");
                        std::thread::yield_now();
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                Err(e) => {
                    self.rollback_owned(txn);
                    return Err(e);
                }
            }
        }
    }

    /// [`Graph::drop_constraint`]'s work, into the transaction installed on
    /// this thread: the schema row, its marker family, and the epoch bump,
    /// carried to the commit by the transaction. What it dropped: `None` for
    /// one `IF EXISTS` found missing, or hidden by the scope; with
    /// `own_index`, a user's drop, the index row of the constraint's name over
    /// its own schema as well (ledger L-2376) — a catalogue restored from
    /// Neo4j's `SHOW INDEXES` writes one, and left, it stood as a plain range
    /// index under a schema a constraint made after would own. A failed
    /// build, a revert and a stop's recovery leave it: it stood before the
    /// constraint did.
    fn drop_constraint_rows(
        &self,
        name: &str,
        if_exists: bool,
        own_index: bool,
    ) -> Result<Option<Option<DroppedIndex>>, GraphError> {
        let row = self.schema_row("con", name, false)?;
        let found = self.store_get_w(&self.kv, &row);
        let def = match &found {
            Some(bytes) => {
                let (_, def) =
                    Self::unnamed(&row, b"con:", bytes).ok_or_else(|| GraphError::Corrupt("constraint name utf8".into()))?;
                Some(Self::decode_constraint(def)?.0)
            }
            None => None,
        };
        // One the statement's scope hides is answered as one that does not
        // exist, and left in place, as `DROP INDEX` answers a hidden index.
        let hidden = crate::access::current().is_some() && def.as_ref().is_some_and(|d| !crate::access::sees_constraint(d));
        let Some(def) = def.filter(|_| !hidden) else {
            if if_exists {
                return Ok(None);
            }
            return Err(nothing_to_drop(true, name));
        };
        self.store_delete_w(&self.kv, &row);
        let mut own = None;
        if own_index && owns_an_index(&def) {
            let row_of_its_name = self.index_def(name)?;
            if let Some(IndexDef::Range { label, props, .. }) = row_of_its_name.filter(|d| *d == own_index_of(&def)) {
                let idx = self.schema_row("idx", name, false)?;
                self.store_delete_w(&self.kv, &idx);
                counted!("graph.a constraint's drop took its own index row with it");
                own = Some(DroppedIndex { range_label: Some(label), range_props: props });
            }
        }
        // Its family under either digest: one the keying step has not reached
        // yet is the constraint's too, and a recreate must not inherit it any
        // more than a keyed one.
        let mut families = vec![self.con_digest(name)?];
        if self.unkeyed_markers_left() {
            families.push(crate::constraint_key::constraint_digest(name));
        }
        for digest in families {
            let mut prefix = vec![crate::constraint_key::MARKER_TAG];
            prefix.extend_from_slice(&digest);
            for body in self.store.scan_bodies_prefix(&self.index, &prefix) {
                self.store_delete_w(&self.index, &body);
            }
        }
        self.bump_constraint_epoch()?;
        Ok(Some(own))
    }

    // ── Schema statements of an explicit transaction (ledger L-2370) ────────
    //
    // Neo4j 5.26.27 takes any number of schema statements in an explicit
    // transaction, with reads beside them and no data writes
    // ([`Graph::note_txn_kind`]), and commits or rolls them back as one:
    // another session sees none of them before the commit, and a rollback
    // undoes a CREATE and a DROP. Here each is checked as it runs and queued
    // on the transaction; its COMMIT prepares the queue
    // ([`Graph::prepare_schema_commit`]) and folds what is left into one
    // commit. A crash before that commit leaves only constraints no client
    // was told of, which the next start drops ([`Graph::recover_schema_intents`]);
    // after it, nothing is left to finish but caches and sidecar files.

    /// Take the schema fence once no other transaction's COMMIT holds one of
    /// the constraints `names` built and undecided (ledger L-2370; `own` are
    /// this COMMIT's). Such a constraint stands in the catalogue but is not
    /// yet the graph's: one `IF NOT EXISTS` found made, or dropped, would be
    /// answered on a decision still to come, and a revert would take it from
    /// a statement told it exists. So it is waited out, as Neo4j makes a
    /// second schema statement on a name wait for the first transaction's
    /// commit — with the fence let go, since the COMMIT that decides takes
    /// it.
    fn fence_past_prepared(
        &self,
        names: &[&str],
        own: &[String],
    ) -> Result<std::sync::MutexGuard<'_, ()>, GraphError> {
        loop {
            let fence = self.schema_fence.lock().unwrap_or_else(|e| e.into_inner());
            let waiting = names
                .iter()
                .find(|n| !own.iter().any(|o| o == **n) && self.constraint_builds.is_prepared(n));
            let Some(name) = waiting else {
                return Ok(fence);
            };
            drop(fence);
            // ONLY WHAT HOLDS NOTHING WAITS. A COMMIT that has built
            // constraints of its own and waited on another's could wait on one
            // that waits on it — each holding a name the other names — and
            // neither would ever decide. It is answered as a conflict instead,
            // which its revert follows and a driver's managed transaction runs
            // again, by when the other has decided.
            if !own.is_empty() {
                counted!("graph.a COMMIT holding constraints met another's undecided one and was answered as a conflict");
                return Err(GraphError::TxnConflict);
            }
            counted!("graph.schema statements that waited for another transaction's COMMIT to decide a constraint");
            // Bounded: a COMMIT installs no stop of its own, and a constraint
            // whose revert was refused is held until the maintenance drops it.
            // Waited out that long, the statement is answered as a conflict,
            // which a driver's managed transaction runs again.
            match self.constraint_builds.wait_unprepared(name, &crate::cancel::cancel_requested, PREPARED_WAIT_ROUNDS) {
                WaitEnd::Free => {}
                WaitEnd::Stopped => return Err(GraphError::Cancelled),
                WaitEnd::Long => {
                    counted!("graph.schema statements that waited their longest for another COMMIT and were answered as a conflict");
                    return Err(GraphError::TxnConflict);
                }
            }
        }
    }

    /// [`Graph::fence_past_prepared`] for the names `list` gives, listed
    /// again once the fence is held: a COMMIT prepares only under the fence,
    /// so one it prepared while this waited, which the statement would be
    /// decided by (an equivalent constraint, ledger L-2376), is waited out
    /// too, and what is decided under the fence this returns is what will
    /// stand.
    fn fence_past_prepared_of(
        &self,
        list: impl Fn() -> Vec<String>,
        own: &[String],
    ) -> Result<std::sync::MutexGuard<'_, ()>, GraphError> {
        let mut names = list();
        loop {
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let fence = self.fence_past_prepared(&refs, own)?;
            let late: Vec<String> = list()
                .into_iter()
                .filter(|n| !names.contains(n) && !own.contains(n) && self.constraint_builds.is_prepared(n))
                .collect();
            if late.is_empty() {
                return Ok(fence);
            }
            drop(fence);
            names.extend(late);
        }
    }

    /// The constraints a schema command must wait out while another
    /// transaction's COMMIT holds them built and undecided (ledger L-2370):
    /// the one a constraint statement names, and for a range index the
    /// uniqueness or key constraints over its schema, whose index it would be
    /// answered as.
    fn prepared_names_for(&self, cmd: &SchemaCmd) -> Vec<String> {
        match cmd {
            SchemaCmd::DropConstraint { name, .. } => vec![name.clone()],
            SchemaCmd::CreateConstraint { label, props, kind, of_type, on_relationships, .. } => {
                let name = constraint_name_of(cmd).unwrap_or_default();
                let def = ConstraintDef {
                    label: label.clone(),
                    props: props.clone(),
                    kind: *kind,
                    of_type: of_type.clone(),
                    on_relationships: *on_relationships,
                };
                let mut waits = self.prepared_deciding(&name, Some(NewRule::Constraint(&def)));
                if !waits.contains(&name) {
                    waits.push(name);
                }
                waits
            }
            SchemaCmd::CreateRangeIndex { name, label, props, on_relationships, .. } => {
                let name = name
                    .clone()
                    .unwrap_or_else(|| crate::rule_names::of_range_index(*on_relationships, label, props));
                let def = IndexDef::Range {
                    label: label.clone(),
                    props: props.clone(),
                    on_relationships: *on_relationships,
                };
                self.prepared_deciding(&name, Some(NewRule::Index(&def)))
            }
            SchemaCmd::CreatePointIndex { name, label, prop, .. } => {
                let name = name.clone().unwrap_or_else(|| crate::rule_names::of_point_index(label, prop));
                self.prepared_deciding(&name, None)
            }
            // Any other index is never a constraint's own: its name alone
            // can meet one.
            SchemaCmd::CreateTrigramIndex { name, .. }
            | SchemaCmd::CreateVectorIndex { name, .. }
            | SchemaCmd::CreateFulltextIndex { name, .. }
            | SchemaCmd::CreateSparseIndex { name, .. } => self.prepared_deciding(name, None),
            _ => Vec::new(),
        }
    }

    /// The constraints a COMMIT holds built and undecided that a create
    /// named `name` would be decided by (ledger L-2376): one of its name,
    /// and of `rule` one equivalent to it or asking its property for another
    /// type, or for a range index a uniqueness
    /// or key constraint over its schema, whose index it would be answered
    /// as. Such a one is waited out, as Neo4j makes a schema statement wait
    /// for the transaction whose schema change it would meet. Nothing, and
    /// no catalogue read, almost always.
    fn prepared_deciding(&self, name: &str, rule: Option<NewRule<'_>>) -> Vec<String> {
        let prepared = self.constraint_builds.prepared();
        if prepared.is_empty() {
            return Vec::new();
        }
        self.load_constraints_named()
            .map(|cs| {
                cs.into_iter()
                    .filter(|c| prepared.contains(&c.name))
                    .filter(|c| {
                        c.name == name
                            || match rule {
                                Some(NewRule::Constraint(def)) => {
                                    c.def == *def
                                        || crate::property_types::conflict(&c.def, def)
                                        || (owns_an_index(def)
                                            && owns_an_index(&c.def)
                                            && own_index_of(&c.def) == own_index_of(def))
                                }
                                Some(NewRule::Index(def)) => owns_an_index(&c.def) && own_index_of(&c.def) == *def,
                                None => false,
                            }
                    })
                    .map(|c| c.name)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The rules a schema create is decided against, as committed: every
    /// constraint and index row (ledger L-2376). Read under the schema
    /// fence, which every declaration through this graph holds, so what is
    /// decided from it is what stands when the create writes. Not recorded:
    /// a decision moves nothing a transaction validates.
    fn rule_catalogue(&self) -> Result<RuleCatalogue, GraphError> {
        // Each constraint's name and definition alone: no marker digest,
        // which enforcement's list computes and a decision never reads.
        let mut constraints = Vec::new();
        for (body, bytes) in self.store.scan_body_prefix(&self.kv, b"con:") {
            let (name, def_bytes) = Self::unnamed(&body, b"con:", &bytes)
                .ok_or_else(|| GraphError::Corrupt("constraint name utf8".into()))?;
            constraints.push((name, Self::decode_constraint(def_bytes)?.0));
        }
        Ok(RuleCatalogue {
            constraints,
            indexes: self.scan_index_defs().into_iter().map(|(n, d)| (n, d, false)).collect(),
        })
    }

    /// The rules named `name`, as committed: two point reads.
    fn rules_named(&self, name: &str) -> Result<RuleCatalogue, GraphError> {
        let mut rules = RuleCatalogue::default();
        let row = self.schema_row("con", name, false)?;
        if let Some(bytes) = self.store.get(&self.kv, &row) {
            let (_, def_bytes) =
                Self::unnamed(&row, b"con:", &bytes).ok_or_else(|| GraphError::Corrupt("constraint row".into()))?;
            rules.constraints.push((name.to_string(), Self::decode_constraint(def_bytes)?.0));
        }
        if let Some(def) = self.index_def(name)? {
            rules.indexes.push((name.to_string(), def, false));
        }
        Ok(rules)
    }

    /// What a create of `rule` named `name` does (ledger L-2376), decided as
    /// Neo4j decides it against the catalogue as committed with `over`
    /// applied (an explicit transaction's own earlier statements): by its
    /// name first, from the rules of that name alone, and only past that from
    /// every rule. A create whose name stands — an application's start running its
    /// `IF NOT EXISTS` again — costs two point reads; one whose name is free
    /// reads the whole catalogue, for an equivalent rule. Not counted.
    fn decide_create(
        &self,
        name: &str,
        rule: NewRule<'_>,
        if_not_exists: bool,
        over: &dyn Fn(&mut RuleCatalogue),
    ) -> Result<Decision, GraphError> {
        let mut named = self.rules_named(name)?;
        // A rule of the name that the statement's scope does not show
        // (remediation plan M8): the name is taken, and the refusal says no
        // more, neither the rule's kind nor, by a no-op under IF NOT EXISTS
        // that only one kind would answer, which kind it is. An equivalent
        // rule shares the statement's own schema, which the scope shows
        // (`access::hold_schema`), so it is never one.
        let hidden = named.constraints.iter().any(|(_, c)| !crate::access::sees_constraint(c))
            || named.indexes.iter().any(|(_, d, _)| !crate::access::sees_index(d));
        over(&mut named);
        if let Some(d) = named.decide_by_name(name, rule, if_not_exists) {
            let refused = matches!(d, Decision::Refuse(_));
            // A made-up name another rule holds: an equivalent rule makes IF
            // NOT EXISTS nothing under whatever name it stands, and only
            // without one is the statement refused.
            if refused && if_not_exists && crate::rule_names::is_made_up(name, rule) {
                let mut all = self.rule_catalogue()?;
                over(&mut all);
                if matches!(all.decide_by_rule(name, rule, true), Decision::NoOp) {
                    return Ok(Decision::NoOp);
                }
            }
            // An index's IF NOT EXISTS under a name the statement wrote is
            // nothing whichever kind holds the name, so it tells no kind, and
            // stays nothing.
            let kind_told = refused || !(matches!(rule, NewRule::Index(_)) && if_not_exists);
            if hidden && kind_told {
                let code = match rule {
                    NewRule::Constraint(_) => SchemaRefusalCode::ConstraintWithNameAlreadyExists,
                    NewRule::Index(_) => SchemaRefusalCode::IndexWithNameAlreadyExists,
                };
                return Ok(refusal(code, format!("There already exists an index or a constraint called '{name}'.")));
            }
            return Ok(d);
        }
        counted!("graph.a schema create read the whole catalogue: its name was free");
        let mut all = self.rule_catalogue()?;
        over(&mut all);
        Ok(all.decide(name, rule, if_not_exists))
    }

    /// [`Graph::decide_create`], counted: what a statement's create does.
    fn schema_rule_decision(
        &self,
        name: &str,
        rule: NewRule<'_>,
        if_not_exists: bool,
        over: &dyn Fn(&mut RuleCatalogue),
    ) -> Result<Decision, GraphError> {
        let d = self.decide_create(name, rule, if_not_exists, over)?;
        match &d {
            Decision::Make => {}
            Decision::NoOp => {
                counted!("graph.a schema create IF NOT EXISTS found its rule, an equivalent one or its name, and made nothing");
            }
            Decision::Refuse(_) => {
                counted!("graph.a schema create was refused: its rule, an equivalent one or its name stands");
            }
        }
        Ok(d)
    }

    /// Decide a create an explicit transaction runs, at its RUN, as Neo4j
    /// decides it there (ledger L-2376): against the catalogue as committed
    /// with the transaction's own earlier schema statements applied over it,
    /// as Neo4j's transaction state shows them. `None`: nothing to queue;
    /// `Some(makes)`: queued, `makes` as [`PendingSchema::makes`].
    fn queued_create(&self, planned: &Planned) -> Result<Option<bool>, GraphError> {
        let (name, rule, if_not_exists) = match planned {
            Planned::Index { name, if_not_exists, def } => (name.as_str(), NewRule::Index(def), *if_not_exists),
            Planned::Constraint { name, if_not_exists, def } => {
                (name.as_str(), NewRule::Constraint(def), *if_not_exists)
            }
            Planned::Drop { .. } => return Ok(Some(false)),
        };
        // Another transaction's COMMIT holds a constraint this create would be
        // decided by, built and undecided: not decided here, but at this one's
        // COMMIT, which waits for it.
        if !self.prepared_deciding(name, Some(rule)).is_empty() {
            return Ok(Some(false));
        }
        // The transaction's earlier schema statements over the catalogue, as
        // they ran.
        let earlier = |rules: &mut RuleCatalogue| {
            crate::TXN_TOUCHED.with(|t| {
                if let Some(t) = t.borrow().as_ref() {
                    for p in &t.schema {
                        rules.apply_queued(p);
                    }
                }
            });
        };
        // An equivalent this transaction dropped earlier is gone to it:
        // `DROP CONSTRAINT a` then `CREATE CONSTRAINT b` of the same rule
        // renames it. Neo4j 5.26.27 refuses that create until the drop is
        // committed (lschema T5); engram makes it. Its COMMIT decides again
        // over the same statements, builds `b` while `a` still stands (their
        // markers are keyed apart, and a prepared constraint is shown to no
        // one), and then drops `a`.
        let decided = self.schema_rule_decision(name, rule, if_not_exists, &earlier)?;
        match decided {
            Decision::Make => Ok(Some(true)),
            Decision::NoOp => Ok(None),
            Decision::Refuse(r) => Err(GraphError::SchemaRefused(r)),
        }
    }

    /// Check a schema command of the explicit transaction installed on this
    /// thread and queue it for the transaction's COMMIT. A create is decided
    /// as Neo4j decides it at its RUN ([`Graph::queued_create`]): refused, or
    /// under `IF NOT EXISTS` queued as nothing. A drop is queued undecided:
    /// whether the name exists is decided at the COMMIT alone
    /// ([`Graph::drop_schema`]).
    fn queue_schema(&self, planned: Planned) -> Result<(), GraphError> {
        let (constraint, name) = match &planned {
            Planned::Index { name, .. } => (false, name.clone()),
            Planned::Constraint { name, .. } => (true, name.clone()),
            Planned::Drop { constraint, name, .. } => (*constraint, name.clone()),
        };
        // What the transaction's own last schema statement on the name did:
        // made it (`true`) or dropped it (`false`).
        let earlier = crate::TXN_TOUCHED.with(|t| {
            t.borrow().as_ref().and_then(|t| {
                t.schema.iter().rev().find_map(|p| match &p.planned {
                    Planned::Index { name: n, .. } if !constraint && *n == name => Some(true),
                    Planned::Constraint { name: n, .. } if constraint && *n == name => Some(true),
                    Planned::Drop { constraint: c, name: n, .. } if *c == constraint && *n == name => Some(false),
                    _ => None,
                })
            })
        });
        // Whether that last statement on the name was a create its RUN
        // counted (ledger L-2371): one queued undecided, behind another
        // COMMIT's hold, counted nothing, nor does a drop after it.
        let earlier_counted = crate::TXN_TOUCHED.with(|t| {
            t.borrow().as_ref().is_some_and(|t| {
                t.schema.iter().rev().find_map(|p| match &p.planned {
                    Planned::Index { name: n, .. } if !constraint && *n == name => Some(p.makes),
                    Planned::Constraint { name: n, .. } if constraint && *n == name => Some(p.makes),
                    Planned::Drop { constraint: c, name: n, .. } if *c == constraint && *n == name => Some(false),
                    _ => None,
                }) == Some(true)
            })
        });
        // `None`: nothing to queue; `Some(makes)`: queued, `makes` as
        // [`PendingSchema::makes`].
        // Whether the transaction's last statement on the name as an index
        // dropped it: a constraint of that name would be built at the COMMIT
        // over the index row the drop removes only after, and own it, and the
        // drop would then be refused as one of a constraint's own index.
        // Neo4j makes such a constraint (lschema T9, T10): ledger L-2384.
        let index_dropped = constraint
            && crate::TXN_TOUCHED.with(|t| {
                t.borrow().as_ref().and_then(|t| {
                    t.schema.iter().rev().find_map(|p| match &p.planned {
                        Planned::Index { name: n, .. } if *n == name => Some(false),
                        Planned::Drop { constraint: false, name: n, .. } if *n == name => Some(true),
                        _ => None,
                    })
                }) == Some(true)
            });
        let queue = match (&planned, earlier) {
            (Planned::Constraint { .. }, _) if index_dropped => {
                return Err(GraphError::SchemaConflict(format!(
                    "the index `{name}` was dropped earlier in this transaction, and a constraint is not created \
                     under its name in the same transaction: commit the drop first"
                )));
            }
            // Its build would run at the COMMIT before the drop it follows is
            // applied, so it would meet the constraint of its name it replaces.
            // Neo4j refuses it too over the same rule (lschema T7), and makes
            // it over another (T8): ledger L-2384.
            (Planned::Constraint { .. }, Some(false)) => {
                return Err(GraphError::SchemaConflict(format!(
                    "the constraint `{name}` was dropped earlier in this transaction, and is not created again \
                     under its name in the same transaction: commit the drop first"
                )));
            }
            (Planned::Index { .. } | Planned::Constraint { .. }, _) => self.queued_create(&planned)?,
            (Planned::Drop { if_exists, .. }, Some(false)) => {
                if !*if_exists {
                    return Err(nothing_to_drop(constraint, &name));
                }
                None
            }
            // A drop of what this transaction makes: the two are nothing
            // (Neo4j's I), and neither is applied. A create queued undecided
            // is not cancelled: the drop is queued after it, and decided at
            // the COMMIT.
            (Planned::Drop { .. }, Some(true)) => {
                let cancelled = crate::TXN_TOUCHED.with(|t| {
                    let mut t = t.borrow_mut();
                    let Some(t) = t.as_mut() else {
                        return false;
                    };
                    let at = t.schema.iter().rposition(|p| match &p.planned {
                        Planned::Index { name: n, .. } => !constraint && *n == name,
                        Planned::Constraint { name: n, .. } => constraint && *n == name,
                        Planned::Drop { .. } => false,
                    });
                    match at {
                        Some(at) if t.schema[at].makes => {
                            t.schema.remove(at);
                            true
                        }
                        _ => false,
                    }
                });
                if cancelled {
                    counted!("graph.a transaction's schema statement dropped what it created, and both were nothing");
                    None
                } else {
                    Some(false)
                }
            }
            (Planned::Drop { .. }, None) => Some(false),
        };
        // ITS COUNT IS ITS RUN'S (ledger L-2371), as Neo4j's PULL in an
        // explicit transaction reports a schema statement's: a create that
        // makes the name, and a drop of one this transaction's counted
        // create made or of one the catalogue holds as the scope is shown it
        // (one hidden, or held undecided by another COMMIT, is absent), read
        // without recording it. The COMMIT decides again, and the count
        // stands or falls with it.
        let counted = match (&planned, queue) {
            (Planned::Index { .. }, Some(true)) => Some(crate::counts::Count::IndexesAdded),
            (Planned::Constraint { .. }, Some(true)) => Some(crate::counts::Count::ConstraintsAdded),
            (Planned::Drop { constraint, .. }, _)
                if earlier_counted || (earlier.is_none() && self.drop_finds(*constraint, &name)) =>
            {
                Some(if *constraint {
                    crate::counts::Count::ConstraintsRemoved
                } else {
                    crate::counts::Count::IndexesRemoved
                })
            }
            _ => None,
        };
        let adopts = queue.is_some() && matches!(planned, Planned::Constraint { .. }) && self.index_def(&name)?.is_some();
        if let Some(which) = counted {
            crate::counts::add(which, 1);
        }
        if let Some(makes) = queue {
            let pending = PendingSchema {
                planned,
                makes,
                adopts,
                scope: crate::access::current(),
                write: crate::access::current_write(),
            };
            crate::TXN_TOUCHED.with(|t| {
                if let Some(t) = t.borrow_mut().as_mut() {
                    t.schema.push(pending);
                }
            });
            counted!("graph.schema statements of an explicit transaction queued for its commit");
        }
        Ok(())
    }

    /// Whether a `DROP` queued in an explicit transaction finds `name` in the
    /// committed catalogue as `SHOW` and its COMMIT see it: what its count
    /// says at its RUN (ledger L-2371). Absent where the statement's scope
    /// hides it; a constraint another COMMIT holds built and undecided, which
    /// `SHOW` does not list and which may never exist; and a uniqueness or
    /// key constraint's own index, whose drop alone the COMMIT refuses
    /// (ledger L-2185). Not recorded, so it moves nothing the COMMIT decides.
    fn drop_finds(&self, constraint: bool, name: &str) -> bool {
        if constraint {
            return !self.constraint_builds.is_prepared(name)
                && self
                    .load_constraints_named()
                    .is_ok_and(|cs| cs.iter().any(|c| c.name == name && crate::access::sees_constraint(&c.def)));
        }
        let Ok(Some(def)) = self.index_def(name) else {
            return false;
        };
        if !crate::access::sees_index(&def) {
            return false;
        }
        // Its owner as `drop_index_now` finds it, and the same test of the
        // index as the constraint's own.
        let owned = |c: &LoadedConstraint| {
            c.name == name
                && matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                && crate::access::sees_constraint(&c.def)
                && matches!(&def, IndexDef::Range { label, props, on_relationships }
                    if *label == c.def.label && *props == c.def.props && *on_relationships == c.def.on_relationships)
        };
        !self.load_constraints_named().is_ok_and(|cs| cs.iter().any(owned))
    }

    /// Prepare the schema statements of `txn` for its COMMIT (ledger
    /// L-2370), and hand back the transaction its commit is made with. Each
    /// constraint it creates is decided again against the catalogue as it
    /// stands, and built: `IF NOT EXISTS` of one that now exists is nothing,
    /// and the plain form refused. Its name is first written onto the
    /// transaction's intent row, under the schema fence, which holds off
    /// every other declaration, so the row lists only constraints this
    /// COMMIT makes; a start after a crash drops them. What is left — index
    /// rows and drops — is carried by a FRESH transaction into its commit,
    /// which also deletes the intent row: that commit decides the whole. A
    /// transaction typed by schema statements holds no data writes, so the
    /// reads its old snapshot made guard nothing, and that snapshot would
    /// conflict with the rows this prepare commits. A caller that writes
    /// rows of its own into the commit — a follower's seq row — writes them
    /// into the transaction this returns. Idempotent; nothing to do without
    /// schema statements. On a refusal, what it built is dropped.
    pub fn prepare_schema_commit(&self, txn: crate::GraphTxn) -> Result<crate::GraphTxn, GraphError> {
        // Counted at each statement's RUN, never here (ledger L-2371).
        let _uncounted = crate::counts::Uncounted::enter();
        if txn.touched.schema_prepared || txn.touched.schema.is_empty() {
            return Ok(txn);
        }
        let crate::GraphTxn { inner, mut touched, log_pin } = txn;
        // Fail closed: the transaction's type keeps writes out of it.
        if inner.has_writes() {
            return Err(GraphError::Txn("a transaction holding schema statements also holds writes".into()));
        }
        drop((inner, log_pin));
        let queued = std::mem::take(&mut touched.schema);
        let mut rest = Vec::with_capacity(queued.len());
        // What this prepare made, which a refusal drops; the one it is making,
        // which a panic mid-build may have declared; and its intent row.
        let mut made: Vec<String> = Vec::new();
        let making: std::cell::Cell<Option<String>> = std::cell::Cell::new(None);
        let mut intent: Option<Vec<u8>> = None;
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), GraphError> {
            for p in queued {
                if !matches!(p.planned, Planned::Constraint { .. }) {
                    rest.push(p);
                    continue;
                }
                let PendingSchema { planned, scope, write, adopts, .. } = p;
                let Planned::Constraint { name, if_not_exists, def } = planned else {
                    continue;
                };
                // Not while a stop's intents stand unread: one may name this
                // constraint and drop it later.
                if self.constraint_builds.intents_unread() {
                    self.constraint_builds.note_left();
                    return Err(GraphError::Unavailable(
                        "the schema commits a stop left are not read yet (their keys were not to be had): a \
                         constraint is built in a transaction once the maintenance has read them; retry"
                            .into(),
                    ));
                }
                // Fenced, past any other COMMIT's undecided constraint of the
                // name or equivalent to it, so what is decided here is what
                // will stand.
                let fence = self.fence_past_prepared_of(
                    || {
                        let mut waits = self.prepared_deciding(&name, Some(NewRule::Constraint(&def)));
                        if !waits.contains(&name) {
                            waits.push(name.clone());
                        }
                        waits
                    },
                    &made,
                )?;
                // An ENCRYPT since the statement ran: no constraint over an
                // encrypted property, decided again under the fence, which an
                // ENCRYPT takes too.
                crate::columns::check_schema(self, &def.props)?;
                // DECIDED AGAIN as its RUN decided it (ledger L-2376), against
                // the catalogue as it stands: what other transactions
                // committed since, and what this COMMIT built before it, with
                // the transaction's earlier statements still to be applied
                // over it, its drops among them, as its RUN saw them. A rule
                // committed meanwhile makes IF NOT EXISTS nothing, and refuses
                // the plain form with Neo4j's code. Its RUN's count stands
                // (Neo4j's schema lock would have kept the two apart). An index
                // row of its name is adopted only if its RUN found it: one
                // written since is another's index under a name it holds.
                let over = |rules: &mut RuleCatalogue| {
                    for e in &rest {
                        rules.apply_queued(e);
                    }
                    if !adopts {
                        rules.refuse_adoption(&name);
                    }
                };
                let decided = crate::access::with_access(scope.clone(), || {
                    self.schema_rule_decision(&name, NewRule::Constraint(&def), if_not_exists, &over)
                })?;
                match decided {
                    Decision::Make => {}
                    Decision::NoOp => {
                        counted!("graph.a transaction's constraint IF NOT EXISTS was found made at its commit");
                        continue;
                    }
                    Decision::Refuse(r) => return Err(GraphError::SchemaRefused(r)),
                }
                let key = intent
                    .get_or_insert_with(|| {
                        let key = schema_intent_key();
                        self.constraint_builds.set_intent(&key, true);
                        key
                    })
                    .clone();
                // Listed before it is declared, so a stop finds it; named
                // among what a refusal drops only once it is built, so a
                // refusal before it declared drops nothing of another's.
                let mut listed = made.clone();
                listed.push(name.clone());
                self.write_schema_intent(&key, &listed)?;
                self.constraint_builds.set_prepared(&name, true);
                making.set(Some(name.clone()));
                let asked = def.clone();
                // Declared in the plain form whatever the statement said: one
                // another instance of the coordinate declared meanwhile — its
                // fence is its own — is refused by name, and never answered
                // as made and then dropped as this COMMIT's. Decided above, and
                // not again over the catalogue alone, which still holds what
                // the transaction drops after it.
                let r = crate::access::with_access(scope, || {
                    crate::access::with_write_scope(write, || {
                        self.create_constraint_decided(&name, false, def, Some(fence))
                    })
                });
                making.set(None);
                match r {
                    Ok(()) => made.push(name),
                    // Its name declared meanwhile by another instance of the
                    // coordinate, which IF NOT EXISTS makes nothing, or, under
                    // a made-up name and as another rule, refuses. Nothing of
                    // this COMMIT's stands under it, so its revert drops none.
                    Err(GraphError::SchemaRefused(r))
                        if if_not_exists && r.code == SchemaRefusalCode::ConstraintWithNameAlreadyExists =>
                    {
                        self.constraint_builds.set_prepared(&name, false);
                        if !self.standing_name_is_nothing(&name, &asked)? {
                            return Err(GraphError::SchemaRefused(r));
                        }
                        counted!("graph.a transaction's constraint IF NOT EXISTS was found made at its commit");
                    }
                    // A build that failed dropped what it declared — unless
                    // its drop was refused and the constraint stands, building:
                    // then it is this COMMIT's still, held and listed, for its
                    // revert, the maintenance or the next opening to drop, and
                    // never a build left for the maintenance to finish.
                    Err(e) => {
                        if self.constraint_stands_building(&name) {
                            made.push(name);
                        } else {
                            self.constraint_builds.set_prepared(&name, false);
                        }
                        return Err(e);
                    }
                }
            }
            Ok(())
        }));
        match built {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                self.revert_schema_prepare(&made, intent.as_deref());
                return Err(e);
            }
            Err(panic) => {
                made.extend(making.take());
                self.revert_schema_prepare(&made, intent.as_deref());
                std::panic::resume_unwind(panic);
            }
        }
        let mut fresh = self.open_txn();
        fresh.touched.kind = touched.kind;
        fresh.touched.schema = rest;
        fresh.touched.schema_made = made;
        fresh.touched.schema_intent = intent;
        fresh.touched.schema_prepared = true;
        Ok(fresh)
    }

    /// Commit an explicit transaction that ran schema statements (ledger
    /// L-2370): prepared, then its index rows, its drops and its intent row's
    /// delete written into it under each statement's recorded scope, and
    /// committed as one, with the schema fence held. On any refusal before
    /// that commit lands, the constraints its prepare built are dropped.
    pub(crate) fn commit_schema_owned(
        &self,
        txn: crate::GraphTxn,
    ) -> Result<(), (GraphError, Option<engram_store::ConflictInfo>)> {
        // Counted at each statement's RUN, never here (ledger L-2371).
        let _uncounted = crate::counts::Uncounted::enter();
        let txn = self.prepare_schema_commit(txn).map_err(|e| (e, None))?;
        let crate::GraphTxn { inner, mut touched, log_pin } = txn;
        let pending: Vec<PendingSchema> = std::mem::take(&mut touched.schema);
        let made: Vec<String> = std::mem::take(&mut touched.schema_made);
        let intent: Option<Vec<u8>> = touched.schema_intent.take();
        let txn = crate::GraphTxn { inner, touched, log_pin };
        // Past any other COMMIT's undecided constraint this one drops, fenced
        // from there to its commit. And past one an index it creates would be
        // decided by (ledger L-2376): of the index's name, or over the schema
        // of a range index, whose index that would be answered as.
        let waits = || {
            let mut waits: Vec<String> = Vec::new();
            for p in &pending {
                match &p.planned {
                    Planned::Drop { constraint: true, name, .. } => waits.push(name.clone()),
                    Planned::Index { name, def, .. } => {
                        waits.extend(self.prepared_deciding(name, Some(NewRule::Index(def))));
                    }
                    _ => {}
                }
            }
            waits
        };
        let fence = match self.fence_past_prepared_of(waits, &made) {
            Ok(fence) => fence,
            Err(e) => {
                self.rollback_owned(txn);
                self.revert_schema_prepare(&made, intent.as_deref());
                return Err((e, None));
            }
        };
        let folding = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.with_txn(txn, || -> Result<Vec<Folded>, GraphError> {
            // What the prepare built, read in this transaction: a drop of it
            // committed meanwhile conflicts this commit, which never then
            // answers for a constraint that is gone.
            for name in &made {
                let row = self.schema_row("con", name, false)?;
                if self.store_get_w(&self.kv, &row).is_none() {
                    return Err(GraphError::TxnConflict);
                }
            }
            let mut out = Vec::new();
            // Each queued create is decided again (ledger L-2376) against the
            // catalogue as committed, under the fence, with the constraints
            // the prepare built, and the statements folded before it applied
            // over it: whether each made its rule.
            let mut folded: Vec<(&Planned, bool)> = Vec::new();
            for p in &pending {
                let before = |rules: &mut RuleCatalogue| {
                    for (planned, made) in &folded {
                        rules.apply(planned, *made);
                    }
                };
                // What it left for after the commit, and whether it took
                // effect: a drop of a rule its scope hides took none.
                let (done, took) = crate::access::with_access(p.scope.clone(), || {
                    crate::access::with_write_scope(p.write.clone(), || -> Result<(Option<Folded>, bool), GraphError> {
                        match &p.planned {
                            Planned::Index { name, if_not_exists, def } => {
                                // An ENCRYPT since the statement ran, decided
                                // again under the fence.
                                crate::columns::check_schema(self, &index_props(def))?;
                                let made = self.create_index_now(name, *if_not_exists, def.clone(), true, &before)?;
                                Ok((made.then(|| Folded::IndexMade(name.clone())), made))
                            }
                            Planned::Drop { constraint: false, name, if_exists } => {
                                let dropped = self.drop_index_now(name, *if_exists, true)?;
                                let took = dropped.is_some();
                                Ok((dropped.map(|d| Folded::IndexDropped(name.clone(), d)), took))
                            }
                            Planned::Drop { constraint: true, name, if_exists } => {
                                let dropped = self.drop_constraint_rows(name, *if_exists, true)?;
                                let took = dropped.is_some();
                                Ok((dropped.flatten().map(|d| Folded::IndexDropped(name.clone(), d)), took))
                            }
                            // Never here: the prepare built every constraint, and
                            // left only index rows and drops to fold.
                            Planned::Constraint { .. } => Ok((None, true)),
                        }
                    })
                })?;
                folded.push((&p.planned, took));
                out.extend(done);
            }
            if let Some(key) = &intent {
                self.store_delete_w(&self.kv, key);
            }
            // Nothing decided across a refused read is committed, as in
            // `in_own_txn`.
            if let Some(e) = crate::statement_view::view_refusal() {
                return Err(GraphError::Store(e));
            }
            Ok(out)
        })));
        // A panic in the fold or the commit drops what the prepare built
        // before it goes on: left, the constraint would stand enforced, and
        // hidden from every SHOW, for the life of the coordinate.
        let (txn, folded) = match folding {
            Ok(done) => done,
            Err(panic) => {
                drop(fence);
                self.revert_schema_prepare(&made, intent.as_deref());
                std::panic::resume_unwind(panic);
            }
        };
        let folded = match folded {
            Ok(folded) => folded,
            Err(e) => {
                self.rollback_owned(txn);
                drop(fence);
                self.revert_schema_prepare(&made, intent.as_deref());
                return Err((e, None));
            }
        };
        let committed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.commit_owned_reporting(txn)));
        drop(fence);
        let committed = match committed {
            Ok(committed) => committed,
            Err(panic) => {
                // The intent row goes in the commit: gone, the commit landed
                // and only what is noted in memory is let go of.
                let landed = intent.as_ref().is_none_or(|key| self.store.get(&self.kv, key).is_none());
                if landed {
                    for name in &made {
                        self.constraint_builds.set_prepared(name, false);
                    }
                    if let Some(key) = &intent {
                        self.constraint_builds.set_intent(key, false);
                    }
                    for f in folded {
                        match f {
                            Folded::IndexMade(name) => self.index_created(&name),
                            Folded::IndexDropped(name, dropped) => self.index_dropped(&name, dropped),
                        }
                    }
                } else {
                    self.revert_schema_prepare(&made, intent.as_deref());
                }
                std::panic::resume_unwind(panic);
            }
        };
        if let Err(e) = committed {
            self.revert_schema_prepare(&made, intent.as_deref());
            return Err(e);
        }
        for name in &made {
            self.constraint_builds.set_prepared(name, false);
        }
        if let Some(key) = &intent {
            self.constraint_builds.set_intent(key, false);
        }
        for f in folded {
            match f {
                Folded::IndexMade(name) => self.index_created(&name),
                Folded::IndexDropped(name, dropped) => self.index_dropped(&name, dropped),
            }
        }
        counted!("graph.explicit transactions whose schema statements committed");
        Ok(())
    }

    /// Undo a COMMIT's prepare that will not be decided: the constraints it
    /// built dropped — no client was told of them — and its intent row
    /// deleted once they are. A drop refused leaves the row for the next
    /// start to finish.
    pub(crate) fn revert_schema_prepare(&self, made: &[String], intent: Option<&[u8]>) {
        // No statement's to count (ledger L-2371), whoever calls.
        let _uncounted = crate::counts::Uncounted::enter();
        let mut dropped = Vec::new();
        let mut left = Vec::new();
        for name in made.iter().rev() {
            match self.drop_constraint(name, true, false) {
                Ok(()) => dropped.push(name.clone()),
                // Left prepared: hidden from every SHOW, waited out by every
                // statement that names it, and never built on by the
                // maintenance, which drops it from the intent once its keys
                // are back ([`Graph::retry_constraint_builds_left_building`]).
                Err(e) => {
                    left.push(name.clone());
                    self.constraint_builds.note_left();
                    engram_observe::log_warn!(
                        "[engram-graph] a transaction's COMMIT failed, and the constraint `{name}` its prepare built \
                         could not be dropped ({e}): the maintenance, or the next start, drops it"
                    );
                }
            }
        }
        left.reverse();
        // The intent lists what is left of it, and only that, BEFORE a dropped
        // name is let go of: free, the name can be declared afresh by another
        // session, and a row still naming it would have the next recovery drop
        // that one. A row that cannot be rewritten keeps every name held.
        let rewritten = match intent {
            None => true,
            Some(key) if left.is_empty() => self
                .autocommit(|allocated| Ok(self.store.delete_noting(&self.kv, key, allocated)))
                .is_ok(),
            Some(key) => self.write_schema_intent(key, &left).is_ok(),
        };
        if rewritten {
            for name in &dropped {
                self.constraint_builds.set_prepared(name, false);
            }
        } else {
            self.constraint_builds.note_left();
        }
        // Left standing, the row is the maintenance's, or the next opening's of
        // the coordinate, to finish.
        if let Some(key) = intent {
            self.constraint_builds.set_intent(key, false);
        }
        if !dropped.is_empty() {
            counted!("graph.constraints a transaction's failed COMMIT had built, dropped", dropped.len() as u64);
        }
    }

    /// Whether the constraint `name` stands BUILDING: one a failed build
    /// left so, its own drop refused.
    fn constraint_stands_building(&self, name: &str) -> bool {
        let Ok(row) = self.schema_row("con", name, false) else {
            return true;
        };
        let Some(bytes) = self.store.get(&self.kv, &row) else {
            // A read the key view refused answers as absent: across one —
            // the very outage that refused the build's drop — it is held as
            // standing, and its revert's drop decides.
            return crate::statement_view::view_refusal().is_some();
        };
        match Self::unnamed(&row, b"con:", &bytes).map(|(_, def)| Self::decode_constraint(def)) {
            Some(Ok((_, _, building))) => building,
            // Not to be read: held as standing, and dropped by what drops.
            _ => true,
        }
    }

    /// Write the intent row `key` listing `names`, at once, in a commit of
    /// its own: before the constraint it adds is declared.
    fn write_schema_intent(&self, key: &[u8], names: &[String]) -> Result<(), GraphError> {
        let mut value = Vec::new();
        for n in names {
            let len = u16::try_from(n.len())
                .map_err(|_| GraphError::SchemaConflict("a schema name longer than 65535 bytes".into()))?;
            value.extend_from_slice(&len.to_be_bytes());
            value.extend_from_slice(n.as_bytes());
        }
        self.autocommit(|allocated| self.store.put_noting(&self.kv, key, StoredValue::Plain(value), allocated))
            .map_err(GraphError::Store)?;
        Ok(())
    }

    /// Finish what a stop left of explicit transactions' COMMITs (ledger
    /// L-2370), called at a start before [`Graph::resume_constraint_builds`]:
    /// each intent row still standing is a COMMIT that was not decided, so
    /// the constraints it lists that still stand — built, or building — are
    /// dropped, and the row is deleted. One line for each, naming it, for
    /// the start's log.
    pub fn recover_schema_intents(&self) -> Vec<String> {
        // No statement's to count (ledger L-2371), whoever calls.
        let _uncounted = crate::counts::Uncounted::enter();
        let mut lines = Vec::new();
        for key in self.store.scan_bodies_prefix(&self.kv, SCHEMA_INTENT_PREFIX) {
            // A COMMIT of this process's in flight on another instance of the
            // coordinate: its own to decide.
            if self.constraint_builds.intent_in_flight(&key) {
                continue;
            }
            let Some(value) = self.store.get(&self.kv, &key) else {
                continue;
            };
            let mut names = Vec::new();
            let mut at = 0usize;
            while at + 2 <= value.len() {
                let len = u16::from_be_bytes([value[at], value[at + 1]]) as usize;
                let Some(n) = value.get(at + 2..at + 2 + len) else {
                    break;
                };
                names.push(String::from_utf8_lossy(n).into_owned());
                at += 2 + len;
            }
            // Fenced across the whole intent: no declaration lands between a
            // name's look and the row's rewrite, and a name is let go of only
            // once the row no longer lists it.
            let fence = self.schema_fence.lock().unwrap_or_else(|e| e.into_inner());
            let mut freed = Vec::new();
            let mut left = Vec::new();
            for name in names.iter().rev() {
                // Listed before it was declared: one the stop came before is
                // not there, and nothing is said of it.
                let standing = match self.schema_row("con", name, false) {
                    Ok(row) => self.store.get(&self.kv, &row).is_some(),
                    Err(_) => true,
                };
                if !standing {
                    freed.push(name.clone());
                    continue;
                }
                match self.drop_constraint(name, true, false) {
                    Ok(()) => {
                        freed.push(name.clone());
                        lines.push(format!(
                            "dropped the constraint `{name}`: an explicit transaction's COMMIT built it, and the \
                             commit that would have decided it never landed"
                        ));
                    }
                    // Held as a COMMIT's undecided constraint meanwhile, so no
                    // build finishes it and no statement takes it as made.
                    Err(e) => {
                        left.push(name.clone());
                        lines.push(format!(
                            "the constraint `{name}`, built by an explicit transaction's COMMIT that never landed, \
                             could not be dropped ({e}): asked again by the maintenance and at the next opening"
                        ));
                    }
                }
            }
            left.reverse();
            let rewritten = if left.is_empty() {
                self.autocommit(|allocated| Ok(self.store.delete_noting(&self.kv, &key, allocated))).is_ok()
            } else {
                self.write_schema_intent(&key, &left).is_ok()
            };
            for name in &left {
                self.constraint_builds.set_prepared(name, true);
            }
            if rewritten {
                for name in &freed {
                    self.constraint_builds.set_prepared(name, false);
                }
            } else {
                for name in &freed {
                    self.constraint_builds.set_prepared(name, true);
                }
            }
            if !left.is_empty() || !rewritten {
                self.constraint_builds.note_left();
            } else {
                counted!("graph.schema intents a stop left, reverted");
            }
            drop(fence);
        }
        // Every intent read, or a read refused: what no COMMIT may build a
        // constraint past until the maintenance reads it.
        let refused = crate::statement_view::view_refusal().is_some();
        self.constraint_builds.set_intents_unread(refused);
        if refused {
            self.constraint_builds.note_left();
        }
        lines
    }

    /// Note that this graph's opening could not read the intent rows a stop
    /// left (ledger L-2370): no COMMIT builds a constraint until the
    /// maintenance has read them ([`Graph::recover_schema_intents`]).
    pub fn note_schema_intents_unread(&self) {
        self.constraint_builds.set_intents_unread(true);
        self.constraint_builds.note_left();
    }

    /// Upgrade v1 constraints (population-walk enforcement) to marker
    /// families — one bounded-retry transaction per constraint, idempotent,
    /// called at server boot. A constraint whose population holds a tuple
    /// the canonical encoding does not cover is upgraded too: its other
    /// values get their markers, and that one is looked for by a walk. One
    /// whose population already holds duplicates (drift through the phantom
    /// this work closes) stays v1 and is REPORTED — an upgrade must not
    /// certify what does not hold.
    /// Returns `(upgraded, skipped-with-reasons)`.
    pub fn upgrade_constraint_markers(&self) -> Result<(usize, Vec<String>), GraphError> {
        if self.in_txn() {
            return Err(GraphError::SchemaConflict(
                "constraint upgrade cannot run inside an open transaction".into(),
            ));
        }
        let list = self.load_constraints_named()?;
        let mut upgraded = 0usize;
        let mut skipped = Vec::new();
        for c in list {
            if c.markers_built {
                continue;
            }
            let mut attempt = 0u32;
            loop {
                // Delete-and-recreate in ONE transaction: the recreate runs
                // the population check + marker backfill and stamps
                // `markers: true`; the delete first is what lets
                // `create_constraint_in_txn`'s existence check pass.
                let txn = self.open_txn();
                let (txn, r) = self.with_txn(txn, || {
                    let row = self.schema_row("con", &c.name, false)?;
                    self.store_delete_w(&self.kv, &row);
                    self.create_constraint_in_txn(&c.name, false, &c.def)
                });
                match r {
                    Ok(()) => match self.commit_owned(txn) {
                        Ok(()) => {
                            upgraded += 1;
                            break;
                        }
                        Err(GraphError::TxnConflict) if attempt < 64 => {
                            attempt += 1;
                            std::thread::yield_now();
                            continue;
                        }
                        Err(e) => return Err(e),
                    },
                    Err(GraphError::ConstraintViolation(why)) => {
                        self.rollback_owned(txn);
                        skipped.push(format!("`{}` stays walk-enforced: {why}", c.name));
                        break;
                    }
                    Err(e) => {
                        self.rollback_owned(txn);
                        return Err(e);
                    }
                }
            }
        }
        Ok((upgraded, skipped))
    }

    /// Move this graph's unique-constraint markers under keyed digests: the
    /// step each graph of a store sealed at rest takes before it serves
    /// (remediation plan M23) — at the boot that opts its directory in, and
    /// at every boot after until it has recorded that it is done.
    ///
    /// A marker's key digests the value it holds unique, and nothing seals a
    /// key. A directory written in the clear digested it unkeyed, which
    /// anyone holding the files can recompute for a guessed value: a national
    /// id confirmed by guessing, a low-cardinality value read off the disk by
    /// trying them all. So each marker is rewritten under the keyed digest
    /// (`Graph::marker_key`) and its unkeyed row deleted, in short batches
    /// of their own, and then a row records that the graph is done. A stop
    /// between batches is resumed by the next run, which finds the markers
    /// the stopped one did not reach where they were. Uniqueness holds
    /// throughout: until the record is written, enforcement reads both forms.
    ///
    /// A marker whose owner no longer holds its tuple is deleted rather than
    /// moved, as stale markers heal; and in a graph whose dictionary predates
    /// encryption, a marker of no constraint — a dropped one's straggler — is
    /// deleted too, being a digest of a value as surely. The deleted rows
    /// leave the files as compaction rewrites them, and a history purge
    /// takes them out of the store's history: the step records that purge
    /// as owed for its graph beside the store's log before each of its
    /// deletes commits ([`engram_store::Store::owe_history_purge_of`]), so a
    /// stop at any point after one leaves it for the next start, which finds
    /// the step done. The purge is asked for as this returns, whether the
    /// step finished or failed part way.
    ///
    /// Idempotent, and a no-op on a store that does not seal. Returns how
    /// many markers it moved; fails with the refusal when a key it reads
    /// under — its record's among them — cannot be had, and keeps nothing
    /// it read. [`Graph::key_constraint_markers_reporting`] says what it
    /// deleted too, and hands its caller the purge to ask for when it means
    /// to.
    pub fn key_constraint_markers(&self) -> Result<usize, GraphError> {
        let mut owed = None;
        self.key_constraint_markers_reporting(&mut owed).map(|keyed| keyed.moved)
    }

    /// [`Graph::key_constraint_markers`], saying how many markers it moved
    /// and how many unkeyed rows it deleted: a move's, a stale marker's and
    /// a stray's of no constraint. Every one of those deletes leaves its old
    /// row in the files until a history purge, which the step owed before
    /// the delete committed — a graph whose markers were all strays, or all
    /// stale, moves none and still deleted digests of values (ledger
    /// L-1867).
    ///
    /// What the step owes is put in `owed` before its first delete commits,
    /// and left there whether the step then finishes or fails part way: the
    /// batches that committed need the purge either way, and dropping it
    /// asks for the purge ([`engram_store::OwedPurge`], ledger L-1863). The
    /// caller holds it until it means to ask — the server's start, until its
    /// pass over every graph ends, so one purge serves them all.
    pub fn key_constraint_markers_reporting(
        &self,
        owed: &mut Option<engram_store::OwedPurge>,
    ) -> Result<MarkersKeyed, GraphError> {
        let known_done = self.markers_state.load(std::sync::atomic::Ordering::Acquire) == MARKERS_KEYED;
        if self.store.at_rest().is_none() || known_done {
            return Ok(MarkersKeyed::default());
        }
        if self.in_txn() {
            return Err(GraphError::SchemaConflict(
                "the unique markers cannot be keyed inside an open transaction".into(),
            ));
        }
        // Work on this graph that is not a statement: its maintenance view
        // (remediation plan NEW-1), its keys resolved at its start (M26). And
        // read as the store holds it, as enforcement reads a marker's owner
        // ([`unscoped`]).
        engram_store::with_key_view(crate::statement_view::maintenance_view(self), || {
            unscoped(|| {
                // The record first, and under the view: it is a value sealed
                // at rest, read at every start of a graph whose step is done.
                // Outside a view, a record whose key could not be had was
                // refused by a panic, there being no statement to fail — the
                // session or the start that opened the graph went down with
                // it, rather than the one graph being refused.
                let left = self.unkeyed_markers_left();
                if let Some(e) = crate::statement_view::view_refusal() {
                    return Err(GraphError::Store(e));
                }
                if !left {
                    return Ok(MarkersKeyed::default());
                }
                self.key_constraint_markers_in_view(owed)
            })
        })
    }

    /// [`Graph::key_constraint_markers`], under the graph's maintenance view.
    fn key_constraint_markers_in_view(&self, owed: &mut Option<engram_store::OwedPurge>) -> Result<MarkersKeyed, GraphError> {
        let mut keyed = MarkersKeyed::default();
        for _ in 0..64 {
            let Some(holds) = self.key_markers_once(&mut keyed, owed)? else {
                counted!("graph.unique marker keying restarted: the constraint list changed");
                std::thread::yield_now();
                continue;
            };
            // Nothing is recorded from what a refused read hid.
            if let Some(e) = crate::statement_view::view_refusal() {
                return Err(GraphError::Store(e));
            }
            // A graph with no constraint and no marker has nothing to
            // record: a row in every graph a session merely opens is a write
            // nobody asked for, and the next run finds as little.
            if holds {
                self.in_own_txn(|| {
                    self.store_put(&self.kv, MARKERS_KEYED_BODY, StoredValue::Plain(vec![1]))
                        .map(|_| ())
                        .map_err(GraphError::Store)
                })?;
            }
            self.markers_state
                .store(MARKERS_KEYED, std::sync::atomic::Ordering::Release);
            return Ok(keyed);
        }
        Err(GraphError::SchemaConflict(
            "the unique markers could not be keyed: the constraint list kept changing under the step".into(),
        ))
    }

    /// One run of the keying step over the constraint list as it stands,
    /// adding what it moves and deletes to `keyed`. `None`: a constraint was created or
    /// dropped under it, and the run starts again from a list read anew — or
    /// it could take a new constraint's markers for a dropped one's.
    /// `Some(holds)`: done, and whether the graph holds a constraint or a
    /// marker at all. What it owes before a delete commits goes in `owed`.
    fn key_markers_once(
        &self,
        keyed: &mut MarkersKeyed,
        owed: &mut Option<engram_store::OwedPurge>,
    ) -> Result<Option<bool>, GraphError> {
        // Owed once, and recorded again before each batch after: the record
        // says it before every delete commits.
        let owe = |owed: &mut Option<engram_store::OwedPurge>| {
            owed.get_or_insert_with(|| self.store.owe_history_purge_of(self.realm(), self.namespace()))
                .record_again();
        };
        let epoch = self.constraint_epoch_recorded();
        let list = self.load_constraints_named()?;
        if let Some(e) = crate::statement_view::view_refusal() {
            return Err(GraphError::Store(e));
        }
        for c in list
            .iter()
            .filter(|c| matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey))
        {
            let unkeyed = crate::constraint_key::constraint_digest(&c.name);
            let mut family = vec![crate::constraint_key::MARKER_TAG];
            family.extend_from_slice(&unkeyed);
            // Most constraints have nothing left to move: one look says so.
            if self.marker_rows(&family, 1).is_empty() {
                continue;
            }
            // The family in 256 slices, each drained a batch at a time from
            // its start: a walk passes over the rows earlier batches deleted,
            // and a slice bounds how many.
            for slice in 0..=u8::MAX {
                let mut prefix = family.clone();
                prefix.push(slice);
                loop {
                    let bodies = self.marker_rows(&prefix, MARKER_KEYING_BATCH);
                    if bodies.is_empty() {
                        break;
                    }
                    // Owed before the batch's deletes commit: once they have,
                    // nothing a start finds asks again for the purge of the
                    // rows they leave, the step being found done.
                    owe(owed);
                    let Some((n, deleted)) = self.in_own_txn(|| self.key_marker_batch(c, &bodies, epoch))? else {
                        return Ok(None);
                    };
                    keyed.moved += n;
                    keyed.deleted += deleted;
                    counted!("graph.unique markers moved under keyed digests", n as u64);
                    // A stop here leaves part of the family moved and the
                    // rest where it was, and nothing recorded: the next run
                    // moves the rest, and enforcement reads both meanwhile.
                    crash_point("graph.unique markers keyed between batches");
                }
            }
        }
        // Markers of no constraint. Only a dictionary that predates
        // encryption ever wrote unkeyed markers, so only its graph has
        // unkeyed stragglers; a keyed one's would digest nothing guessable.
        let mut any_marker = false;
        if !matches!(self.dict_mode(false), Ok(Some(Some(_)))) {
            let known: std::collections::BTreeSet<[u8; 8]> = list
                .iter()
                .flat_map(|c| [c.digest, crate::constraint_key::constraint_digest(&c.name)])
                .collect();
            loop {
                let mut strays = Vec::new();
                self.store
                    .for_each_key_span(&self.index, &[crate::constraint_key::MARKER_TAG], u64::MAX, &mut |body| {
                        any_marker = true;
                        let con = body.get(1..9).and_then(|d| <[u8; 8]>::try_from(d).ok());
                        if body.len() == 25 && con.is_some_and(|d| !known.contains(&d)) {
                            strays.push(body.to_vec());
                        }
                        strays.len() < MARKER_KEYING_BATCH
                    });
                if strays.is_empty() {
                    break;
                }
                owe(owed);
                let Some(n) = self.in_own_txn(|| self.delete_marker_batch(&strays, epoch))? else {
                    return Ok(None);
                };
                keyed.deleted += n;
                counted!("graph.unique markers of no constraint deleted when keyed", n as u64);
            }
        }
        Ok(Some(!list.is_empty() || any_marker || keyed.moved > 0))
    }

    /// Up to `n` of this graph's committed index rows under `prefix`, from
    /// its start.
    fn marker_rows(&self, prefix: &[u8], n: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.store.for_each_key_span(&self.index, prefix, u64::MAX, &mut |body| {
            out.push(body.to_vec());
            out.len() < n
        });
        out
    }

    /// One batch of the keying step for `c`: each of `bodies` — rows under
    /// its unkeyed identity — deleted, and its owner marked under the keyed
    /// digest when the row was still its marker. Returns how many were
    /// marked, and how many rows were deleted; `None` when the constraint
    /// list changed since `epoch`.
    fn key_marker_batch(&self, c: &LoadedConstraint, bodies: &[Vec<u8>], epoch: u64) -> Result<Option<(usize, usize)>, GraphError> {
        // RECORDED: a constraint DDL committing during the batch conflicts
        // it, and one that committed since the list was read shows here.
        if self.constraint_epoch_recorded() != epoch {
            return Ok(None);
        }
        let unkeyed = crate::constraint_key::constraint_digest(&c.name);
        let is_rel = c.def.on_relationships;
        let (mut moved, mut deleted) = (0usize, 0usize);
        for body in bodies {
            // Recorded reads throughout: a writer that moves this owner or
            // this value meanwhile conflicts the batch, which re-runs.
            let Some(owner) = marker_owner(self.store_get_w(&self.index, body)) else {
                continue; // gone since the walk
            };
            self.store_delete_w(&self.index, body);
            deleted += 1;
            // The row was the owner's marker only if the owner is still in
            // the population and its tuple digests to this row.
            let props = self.population_props(c, owner)?;
            let canon = props.as_ref().and_then(|p| Self::marker_canon(c, p));
            let (Some(props), Some(canon)) = (props, canon) else {
                counted!("graph.unique markers found stale when keyed, deleted");
                continue;
            };
            // Or in the instant's form, as a directory written before every
            // field was held keeps a datetime under an offset (ledger L-2254,
            // step 2): its owner is marked under the key its value has now.
            let instant = Self::marker_instant_canon(c, &props);
            if crate::constraint_key::marker_body(&unkeyed, &canon) != *body
                && instant.is_none_or(|o| crate::constraint_key::marker_body(&unkeyed, &o) != *body)
            {
                counted!("graph.unique markers found stale when keyed, deleted");
                continue;
            }
            let key = self.marker_key(&c.digest, &canon)?;
            let keep = match marker_owner(self.store_get_w(&self.index, &key)) {
                Some(o) if o == owner => true,
                // Another live owner of the tuple holds it already: a
                // duplicate the constraint predates, which the fsck names.
                Some(o) => {
                    let t: Vec<&Value> = c.def.props.iter().filter_map(|p| props.get(p)).collect();
                    self.marker_owner_live_unscoped(c, is_rel, o, &t)?
                }
                None => false,
            };
            if !keep {
                self.store_put(&self.index, &key, StoredValue::Plain(owner.to_be_bytes().to_vec()))
                    .map_err(GraphError::Store)?;
            }
            moved += 1;
        }
        Ok(Some((moved, deleted)))
    }

    /// Delete those of `bodies` — markers of no constraint — still there.
    /// Returns how many; `None` when the constraint list changed since
    /// `epoch`.
    fn delete_marker_batch(&self, bodies: &[Vec<u8>], epoch: u64) -> Result<Option<usize>, GraphError> {
        if self.constraint_epoch_recorded() != epoch {
            return Ok(None);
        }
        let mut deleted = 0usize;
        for body in bodies {
            if self.store_get_w(&self.index, body).is_some() {
                self.store_delete_w(&self.index, body);
                deleted += 1;
            }
        }
        Ok(Some(deleted))
    }

    /// `id`'s properties while it is in `c`'s population: a node carrying
    /// its label, or a relationship of its type.
    fn population_props(&self, c: &LoadedConstraint, id: u64) -> Result<Option<BTreeMap<String, Value>>, GraphError> {
        Ok(if c.def.on_relationships {
            self.rel(id)?.filter(|r| r.rel_type == c.def.label).map(|r| r.props)
        } else {
            match self.node(id)? {
                Some(Value::Node { labels, props, .. }) if labels.contains(&c.def.label) => Some(props),
                _ => None,
            }
        })
    }

    /// Rebuild every v2 constraint's marker family from the committed
    /// population — the bulk-exit half of the marker contract. Unlogged,
    /// like the bulk rows it covers; single-writer by the bulk contract.
    pub(crate) fn rebuild_constraint_markers_after_bulk(&self) -> Result<(), GraphError> {
        let list = self.load_constraints_named()?;
        for c in list.iter().filter(|c| {
            c.markers_built
                && matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
        }) {
            // One member at a time (ledger L-2112).
            self.for_each_in_population(&c.def, &mut |id, props| {
                if let Some(key) = self.marker_key_for(c, props)? {
                    self.store
                        .put_unlogged(
                            &self.index,
                            &key,
                            StoredValue::Plain(id.to_be_bytes().to_vec()),
                        )
                        .map_err(GraphError::Store)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Each member of a constraint's population — every node of its label,
    /// or every relationship of its type — handed to `f` with its
    /// properties, one record resolved at a time and let go of once `f` has
    /// what it needs of it (ledger L-2112): only the ids are held, charged to
    /// the statement's meter where one runs, and the statement's stop is read
    /// every [`POPULATION_LOOK_EVERY`] members. A constraint's creation, the
    /// marker rebuild after a bulk load and the markers' check read every
    /// member with all its properties into one list, with no reservation, no
    /// stop and no charge, where each needs a member's tuple: for a dominant
    /// relationship type or a large label, the partition's records at once.
    fn for_each_in_population(
        &self,
        def: &ConstraintDef,
        f: &mut PopulationVisit<'_>,
    ) -> Result<(), GraphError> {
        let ids: crate::HeldIds = if def.on_relationships {
            crate::HeldIds::of_statement(std::sync::Arc::new(self.rel_ids_of_type(&def.label)?))?
        } else {
            self.label_ids_held(&def.label)?
        };
        if let Some(hook) = take_population_walk_hook() {
            hook(self);
        }
        for (i, id) in ids.iter().copied().enumerate() {
            if (i + 1).is_multiple_of(POPULATION_LOOK_EVERY) && crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            if def.on_relationships {
                let Some(r) = self.rel(id)? else {
                    continue;
                };
                if r.rel_type != def.label {
                    continue;
                }
                f(r.id, &r.props)?;
            } else if let Some(Value::Node { props, .. }) = self.node(id)? {
                f(id, &props)?;
            }
        }
        Ok(())
    }

    /// FSCK for the marker protocol: every complete, encodable tuple in a
    /// v2 constraint's population must have a marker resolving to a live
    /// owner with an eq3-equal tuple. Returns problems; empty is healthy.
    /// (Orphan markers — owner gone or moved — are self-healing via
    /// verify-on-hit and are reported as notes, not failures.)
    ///
    /// Two members holding one tuple, the marker naming one of them, are
    /// not a problem here: [`Graph::check_constraint_markers`] counts them.
    pub fn verify_constraint_markers(&self) -> Result<Vec<String>, GraphError> {
        let mut problems = Vec::new();
        for c in self.load_constraints_named()? {
            if !c.markers_built
                || c.building
                || !matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
            {
                continue;
            }
            let what = if c.def.on_relationships { "relationship" } else { "node" };
            // One member at a time (ledger L-2112).
            self.for_each_in_population(&c.def, &mut |id, props| {
                match self.marker_standing(&c, id, props)? {
                    MarkerStanding::Missing => {
                        problems.push(format!("constraint `{}`: {what} {id} has no marker for its tuple", c.name));
                    }
                    MarkerStanding::Mismatched => problems.push(format!(
                        "constraint `{}`: marker for {what} {id}'s tuple resolves to a dead or mismatched owner",
                        c.name
                    )),
                    MarkerStanding::NoneOwed | MarkerStanding::Held | MarkerStanding::HeldByATwin => {}
                }
                Ok(())
            })?;
        }
        Ok(problems)
    }

    /// How member `id` of `c`'s population, holding `props`, stands with the
    /// marker its tuple owes.
    fn marker_standing(
        &self,
        c: &LoadedConstraint,
        id: u64,
        props: &BTreeMap<String, Value>,
    ) -> Result<MarkerStanding, GraphError> {
        let Some(canon) = Self::marker_canon(c, props) else {
            return Ok(MarkerStanding::NoneOwed); // un-encodable tuple: walk-enforced, no marker owed
        };
        let key = self.marker_key(&c.digest, &canon)?;
        // A marker kept at the instant's key, keyed or not yet (ledger
        // L-2254, step 2).
        let olds = match Self::marker_instant_canon(c, props) {
            Some(o) => {
                let mut keys = vec![self.marker_key(&c.digest, &o)?];
                keys.extend(self.unkeyed_marker(c, &o));
                keys
            }
            None => Vec::new(),
        };
        // A marker the keying step has not reached yet holds the tuple as
        // well as a keyed one does.
        let hit = self
            .store
            .get(&self.index, &key)
            .or_else(|| {
                self.unkeyed_marker(c, &canon)
                    .and_then(|k| self.store.get(&self.index, &k))
            })
            .or_else(|| olds.iter().find_map(|k| self.store.get(&self.index, k)));
        let Some(v) = hit else {
            return Ok(MarkerStanding::Missing);
        };
        let owner = v
            .get(..8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_be_bytes);
        Ok(match owner {
            Some(o) if o == id => MarkerStanding::Held,
            Some(o) => {
                // Another owner claims the tuple: a twin if that owner is
                // live and eq3-equal (a duplicate the constraint predates,
                // or one written while a declaration's markers were not
                // enforced: ledger L-2239).
                let t: Vec<&Value> = c.def.props.iter().filter_map(|p| props.get(p)).collect();
                if self.marker_owner_live(c, c.def.on_relationships, o, &t)? {
                    MarkerStanding::HeldByATwin
                } else {
                    MarkerStanding::Mismatched
                }
            }
            None => MarkerStanding::Mismatched,
        })
    }

    /// The markers of every uniqueness and key constraint of this graph,
    /// checked member by member and COUNTED BY CONSTRAINT (ledger L-2245):
    /// what an administrator reads to know whether a store's constraints
    /// hold, and what a repair would have to do.
    ///
    /// [`Graph::verify_constraint_markers`] answers a sentence a problem,
    /// held in one list however many there are, and passes over two members
    /// that hold one tuple: the marker names one of them, live, and that
    /// was written as the duplicate a constraint may predate. It is also
    /// what a declaration whose markers were not enforced through its build
    /// leaves (ledger L-2239): a row written unchecked and unmarked, and
    /// then, when a `MERGE` sought its tuple by the markers and found none,
    /// a second row with the same tuple, marked. So the members that share
    /// a tuple are counted here, apart from those with no marker at all and
    /// from those whose marker names an owner that is gone or holds another
    /// tuple.
    ///
    /// A member found wanting is read again before it is counted: a write
    /// that moves its tuple commits its record and its markers together, but
    /// this reads the two one after the other, and a commit between them
    /// would otherwise be counted as a fault. Read at no one point in time:
    /// under writes a count is of what was seen, and a second run settles a
    /// doubt.
    ///
    /// A constraint still being built is named and not checked (a marker
    /// missing proves nothing yet), and so is one of an older form enforced
    /// by a walk. The statement's stop ends the check, as it ends any walk
    /// of a population.
    pub fn check_constraint_markers(&self) -> Result<Vec<ConstraintMarkersCheck>, GraphError> {
        let mut out = Vec::new();
        for c in self.load_constraints_named()? {
            if !matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey) {
                continue;
            }
            let mut check = ConstraintMarkersCheck {
                constraint: c.name.clone(),
                state: if c.building {
                    MarkersState::Building
                } else if !c.markers_built {
                    MarkersState::EnforcedByAWalk
                } else {
                    MarkersState::Checked
                },
                members: 0,
                no_marker_owed: 0,
                unmarked: 0,
                shared: 0,
                mismatched: 0,
                sample: Vec::new(),
            };
            if check.state != MarkersState::Checked {
                out.push(check);
                continue;
            }
            counted!("graph.a constraint's markers were checked member by member");
            self.for_each_in_population(&c.def, &mut |id, props| {
                check.members += 1;
                let mut standing = self.marker_standing(&c, id, props)?;
                if matches!(standing, MarkerStanding::Missing | MarkerStanding::Mismatched | MarkerStanding::HeldByATwin) {
                    // Read again: see above.
                    let again = if c.def.on_relationships {
                        self.rel(id)?.filter(|r| r.rel_type == c.def.label).map(|r| r.props)
                    } else {
                        match self.node(id)? {
                            Some(Value::Node { props, .. }) => Some(props),
                            _ => None,
                        }
                    };
                    standing = match again {
                        Some(props) => self.marker_standing(&c, id, &props)?,
                        // Gone since it was listed: no member, nothing owed.
                        None => MarkerStanding::NoneOwed,
                    };
                }
                let counter = match standing {
                    MarkerStanding::Held => return Ok(()),
                    MarkerStanding::NoneOwed => {
                        check.no_marker_owed += 1;
                        return Ok(());
                    }
                    MarkerStanding::Missing => &mut check.unmarked,
                    MarkerStanding::HeldByATwin => &mut check.shared,
                    MarkerStanding::Mismatched => &mut check.mismatched,
                };
                *counter += 1;
                if check.sample.len() < MARKERS_CHECK_SAMPLE {
                    check.sample.push(id);
                }
                Ok(())
            })?;
            out.push(check);
        }
        Ok(out)
    }

    /// Look an index up by name.
    /// Every vector index, as `(name, label, prop)` — the write path's
    /// membership test. Corrupt rows are skipped, not fatal (the reader
    /// never trusts a single side).
    /// The DECLARED range indexes, read back from the schema catalogue.
    ///
    /// Cached against the schema epoch exactly as `constraints_snapshot` is,
    /// and for the same two reasons: the planner consults it per statement, and
    /// a DDL that commits after a statement's snapshot must abort that
    /// statement rather than let it keep planning against a stale catalogue.
    ///
    /// Kept only if no index DDL cleared the cache while it was read
    /// ([`CatalogueCache`], ledger L-2145): kept across a `CREATE INDEX`, the
    /// new index was planned by no statement, and across a `DROP INDEX`, the
    /// dropped index's definition was consulted, until the next index DDL.
    /// That cost plans only, never an answer: the planner seeks a range index
    /// it builds from the store's rows, and the drop took the copy persisted
    /// of it from the store and its files from the disk; but the dropped
    /// index's slot was held as a declared one, never let go of for room,
    /// and its file written again by each settled tick, to be removed by the
    /// check after the write.
    pub(crate) fn declared_range_indexes(
        &self,
    ) -> Result<std::sync::Arc<Vec<RangeIndexDef>>, GraphError> {
        let generation = {
            let cache = self.range_index_cache.borrow();
            if let Some((_, list)) = cache.kept() {
                counted!("graph.range index catalogue served from cache");
                self.store_note_read(&self.kv, Self::CON_EPOCH_BODY);
                return Ok(std::sync::Arc::clone(list));
            }
            cache.generation()
        };
        // Read as validation reads it: a transaction that read the catalogue
        // conflicts with a constraint's DDL committed since its snapshot.
        let _ = self.constraint_epoch_recorded();
        // The point it is read at, taken before the read: no declaration
        // committed after the read is in it, and a point-in-time view at or
        // above this point reads the same catalogue (`Graph::as_of`).
        let read_at = self.store.now_ts();
        counted!("graph.range index catalogue read from the store");
        let list = std::sync::Arc::new(self.scan_range_indexes());
        #[cfg(test)]
        catalogue_race_seam(CatalogueRead::Range, self);
        // As in `constraints_snapshot`: a catalogue read across a refused
        // read is missing the indexes it was not shown, and is neither
        // planned from nor kept for the statements after it.
        if let Some(e) = crate::statement_view::view_refusal() {
            counted!("graph.range index catalogue not kept: a read under its view was refused");
            return Err(GraphError::Store(e));
        }
        if !self
            .range_index_cache
            .borrow_mut()
            .keep_if_unmoved(generation, (read_at, std::sync::Arc::clone(&list)))
        {
            counted!("graph.range index catalogue not kept: an index was declared or dropped while it was read");
        }
        Ok(list)
    }

    /// Every `IndexDef::Range` in the catalogue.
    pub(crate) fn scan_range_indexes(&self) -> Vec<RangeIndexDef> {
        let mut out = Vec::new();
        for (body, bytes) in self.store.scan_body_prefix(&self.kv, b"idx:") {
            let Some((name, def_bytes)) = Self::unnamed(&body, b"idx:", &bytes) else {
                continue;
            };
            let text = String::from_utf8_lossy(def_bytes).into_owned();
            let Ok(v) = json::from_json(&text) else {
                continue;
            };
            if let Some(IndexDef::Range {
                label,
                props,
                on_relationships,
            }) = value_to_def(&v)
            {
                // The planner consumes NODE indexes only — a rel-scoped
                // range index consulted for a node scan would "accelerate"
                // the wrong population. Rel range indexes are stored and
                // SHOWable, but never planned against.
                if on_relationships {
                    continue;
                }
                out.push(RangeIndexDef { name, label, props });
            }
        }
        // Deterministic order: the planner picks among these, and a rule whose
        // answer depended on catalogue scan order would diverge between two
        // runs of the same seed — which the determinism gate compares.
        out.sort_by(|a, b| (&a.label, &a.props, &a.name).cmp(&(&b.label, &b.props, &b.name)));
        out
    }

    /// The first of `hints` naming an index this graph does not hold, or one
    /// `access`, the statement's scope, may not see (ledger L-2124; the
    /// owner, 2026-11-05: "Refuse by name, as Neo4j"). `USING INDEX` is
    /// answered by a range index on the label or type with exactly those
    /// properties in that order, a text or a point index on its one property, or
    /// a uniqueness or key constraint on those properties; `RANGE` (`BTREE`) by
    /// the first and the last, `TEXT` by a text index, and `POINT` by a point
    /// index. Each is answered only by an index or
    /// constraint on its variable's own population, a node's or a
    /// relationship's. A label, type or property the scope hides is answered
    /// as one with no index, judged in the hinted variable's own dimension,
    /// its labels or its types, as `SHOW INDEXES` judges an index
    /// (`access::sees_schema`): the hint tells the session nothing its
    /// catalogue would not. Read under the statement's key view, as its run
    /// reads the catalogue, from the catalogue cached for hints (cleared by
    /// every index DDL, as the planner's range catalogue is) and the
    /// constraints cached against the schema epoch. A hint under `USE
    /// NAMESPACE n` is looked up in `n`'s graph, under the session's scope
    /// there, as the statement's federation installed on this thread
    /// ([`crate::with_federation`]) names them: the graph its arm runs on.
    pub fn index_hint_unserved(
        &self,
        hints: &[engram_cypher::IndexHint],
        access: Option<&crate::AccessScope>,
    ) -> Result<Option<engram_cypher::IndexHint>, crate::RunError> {
        if hints.is_empty() {
            return Ok(None);
        }
        crate::statement_view::run_under(self, || self.index_hint_unserved_in_view(hints, access).map_err(crate::RunError::Graph))
    }

    /// [`Graph::index_hint_unserved`], under the view installed: the view of
    /// the statement the hints are of, or, for a statement text a call runs
    /// (`engram.snapshot.run`), of the statement that runs it. A hint under
    /// `USE NAMESPACE n` is looked up in namespace `n`'s graph, under the
    /// session's scope there, as its arm runs ([`crate::federation`]):
    /// looked up in this graph instead (L-2124's re-review), such a hint was
    /// refused when only `n` held its index and answered when only this
    /// graph did. A namespace not open to the statement is its arm's to
    /// refuse, by name, as it runs.
    pub(crate) fn index_hint_unserved_in_view(
        &self,
        hints: &[engram_cypher::IndexHint],
        access: Option<&crate::AccessScope>,
    ) -> Result<Option<engram_cypher::IndexHint>, GraphError> {
        let own = self.namespace().0;
        let mut here = None;
        for h in hints {
            let held = match h.namespace.filter(|ns| *ns != own) {
                None => {
                    let read = match here.take() {
                        Some(read) => read,
                        None => (self.hint_catalogue()?, self.constraints_snapshot()?),
                    };
                    let held = hint_held(h, &read.0, &read.1, access);
                    here = Some(read);
                    held
                }
                Some(ns) => match crate::federation::source_for_hints(self, ns) {
                    Some((source, scope)) => {
                        let (catalogue, constraints) = (source.hint_catalogue()?, source.constraints_snapshot()?);
                        hint_held(h, &catalogue, &constraints, scope.as_deref())
                    }
                    None => true,
                },
            };
            if !held {
                counted!("graph.a planner hint named an index the graph does not hold");
                return Ok(Some(h.clone()));
            }
        }
        Ok(None)
    }

    /// The declared indexes a planner hint may name ([`HintCatalogue`]): from
    /// the cache, or read from the catalogue and kept there. A catalogue read
    /// across a refused read is missing what it was not shown, and is not
    /// kept: the statement it serves fails. Nor is one read while an index
    /// was declared or dropped ([`HintCatalogueCache`]): it serves the
    /// statement that read it, and the next reads again.
    pub(crate) fn hint_catalogue(&self) -> Result<std::sync::Arc<HintCatalogue>, GraphError> {
        let generation = {
            let cache = self.hint_catalogue_cache.borrow();
            if let Some(c) = cache.kept() {
                counted!("graph.planner hint catalogue served from cache");
                return Ok(std::sync::Arc::clone(c));
            }
            cache.generation()
        };
        counted!("graph.planner hint catalogue read from the store");
        let mut c = HintCatalogue::default();
        for (_, def) in self.scan_index_defs() {
            match def {
                IndexDef::Range {
                    label,
                    props,
                    on_relationships,
                } => {
                    c.range.insert((on_relationships, label, props));
                }
                IndexDef::Trigram { label, prop } => {
                    c.text.insert((label, prop));
                }
                IndexDef::Point { label, prop } => {
                    c.point.insert((label, prop));
                }
                _ => {}
            }
        }
        #[cfg(test)]
        catalogue_race_seam(CatalogueRead::Hint, self);
        if let Some(e) = crate::statement_view::view_refusal() {
            counted!("graph.planner hint catalogue not kept: a read under its view was refused");
            return Err(GraphError::Store(e));
        }
        let c = std::sync::Arc::new(c);
        if !self.hint_catalogue_cache.borrow_mut().keep_if_unmoved(generation, std::sync::Arc::clone(&c)) {
            counted!("graph.planner hint catalogue not kept: an index was declared or dropped while it was read");
        }
        Ok(c)
    }

    /// The stored definition of index `name`, or `None` if absent.
    pub fn index_def(&self, name: &str) -> Result<Option<IndexDef>, GraphError> {
        let Some(bytes) = self.store.get(&self.kv, &self.schema_row("idx", name, false)?) else {
            return Ok(None);
        };
        let row = self.schema_row("idx", name, false)?;
        let (_, def_bytes) = Self::unnamed(&row, b"idx:", &bytes)
            .ok_or_else(|| GraphError::Corrupt("index row".into()))?;
        let text = String::from_utf8(def_bytes.to_vec())
            .map_err(|_| GraphError::Corrupt("index def utf8".into()))?;
        let v = json::from_json(&text).map_err(GraphError::Corrupt)?;
        value_to_def(&v)
            .ok_or_else(|| GraphError::Corrupt("index def shape".into()))
            .map(Some)
    }

    /// Answer `SHOW INDEXES` / `SHOW CONSTRAINTS` from the schema catalogue:
    /// `(columns, rows)`, every column of Neo4j's by its name (`show_columns`) —
    /// tools key on those exact names. Unimplemented subjects refuse BY NAME (the same contract
    /// procedures follow), and a YIELD/WHERE tail refuses rather than
    /// answering with the projection silently ignored.
    ///
    /// Held to the running statement's scope (remediation plan M8): an entry
    /// naming a label or relationship type it cannot see, or a property it
    /// may not read, is left out, as the entity or the property is left out
    /// of what a query returns.
    pub fn show_schema(
        &self,
        subject: &str,
        kind: Option<&str>,
        tail: bool,
    ) -> Result<(Vec<String>, Vec<Vec<Value>>), GraphError> {
        let up = subject.to_ascii_uppercase();
        // What the engine has to call, as far as the session may call it.
        if let Some(listing) = crate::show_catalogue::list(&up, kind, tail) {
            return listing;
        }
        let known = matches!(
            up.as_str(),
            "INDEX" | "INDEXES" | "CONSTRAINT" | "CONSTRAINTS"
        );
        if known && tail {
            return Err(GraphError::SchemaConflict(format!(
                "SHOW {subject} with a trailing clause (YIELD/WHERE/RETURN) is not supported yet"
            )));
        }
        match up.as_str() {
            "INDEX" | "INDEXES" => {
                counted!("graph.show indexes");
                // EACH UNIQUENESS OR KEY CONSTRAINT'S OWN INDEX, as Neo4j lists
                // the index backing one (ledger L-2167): named as its
                // constraint, `owningConstraint` naming it. Engram's
                // constraint holds markers, which a lookup on exactly its
                // keys reads; its index is listed where no index row of its
                // name is, and an index row of its name and schema is listed
                // as its own.
                // Not a constraint an explicit transaction's COMMIT has built
                // and not yet decided (ledger L-2370).
                let prepared = self.constraint_builds.prepared();
                let owners: Vec<LoadedConstraint> = self
                    .load_constraints_named()?
                    .into_iter()
                    .filter(|c| matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey))
                    .filter(|c| crate::access::sees_constraint(&c.def))
                    .filter(|c| !prepared.contains(&c.name))
                    .collect();
                let owned_by = |name: &str, def: &IndexDef| -> Option<String> {
                    let IndexDef::Range { label, props, on_relationships } = def else {
                        return None;
                    };
                    owners
                        .iter()
                        .find(|c| {
                            c.name == name
                                && c.def.label == *label
                                && c.def.props == *props
                                && c.def.on_relationships == *on_relationships
                        })
                        .map(|c| c.name.clone())
                };
                let mut listed: Vec<(String, IndexDef, Option<String>, bool)> = Vec::new();
                for (name, def) in self.scan_index_defs() {
                    let owner = owned_by(&name, &def);
                    listed.push((name, def, owner, false));
                }
                for c in &owners {
                    if listed.iter().any(|(name, ..)| *name == c.name) {
                        continue;
                    }
                    let def = IndexDef::Range {
                        label: c.def.label.clone(),
                        props: c.def.props.clone(),
                        on_relationships: c.def.on_relationships,
                    };
                    listed.push((c.name.clone(), def, Some(c.name.clone()), c.building));
                }
                listed.sort_by(|a, b| a.0.cmp(&b.0));
                let mut rows = Vec::new();
                for (name, def, owner, building) in listed {
                    if !crate::access::sees_index(&def) {
                        continue;
                    }
                    let options = index_options(&def);
                    let ty = index_type_name(&def);
                    // A constraint's own index is made by its constraint.
                    let create = match &owner {
                        Some(o) => owners
                            .iter()
                            .find(|c| c.name == *o)
                            .and_then(|c| crate::show_columns::create_constraint(&c.name, &c.def)),
                        None => crate::show_columns::create_index(&name, &def, self.fulltext_default_scoring()),
                    };
                    let (on_relationships, labels, props) = match def {
                        // The vector property first, then the additional
                        // properties, in one list, as Neo4j reports them.
                        IndexDef::Vector {
                            labels,
                            prop,
                            config,
                        } => (
                            config.on_relationships,
                            labels,
                            std::iter::once(prop).chain(config.filter_props).collect(),
                        ),
                        IndexDef::Fulltext { labels, props, on_relationships, .. } => (on_relationships, labels, props),
                        IndexDef::Range {
                            label,
                            props,
                            on_relationships,
                        } => (on_relationships, vec![label], props),
                        IndexDef::Trigram { label, prop } | IndexDef::Point { label, prop } => (false, vec![label], vec![prop]),
                        IndexDef::Sparse {
                            label,
                            prop,
                            config,
                        } => (
                            false,
                            vec![label],
                            std::iter::once(prop).chain(config.filter_props).collect(),
                        ),
                    };
                    // `SHOW VECTOR INDEXES` and its kind.
                    if kind.is_some_and(|k| k != ty) {
                        continue;
                    }
                    rows.push(
                        crate::show_columns::ListedIndex {
                            name,
                            kind: ty,
                            on_relationships,
                            labels,
                            props,
                            building,
                            options,
                            owner,
                            create,
                        }
                        .row(),
                    );
                }
                Ok((crate::show_columns::OF_INDEXES.map(String::from).to_vec(), rows))
            }
            "CONSTRAINT" | "CONSTRAINTS" => {
                counted!("graph.show constraints");
                let mut cs = self.load_constraints_named()?;
                // Not one an explicit transaction's COMMIT has built and not
                // yet decided (ledger L-2370).
                let prepared = self.constraint_builds.prepared();
                cs.retain(|c| crate::access::sees_constraint(&c.def) && !prepared.contains(&c.name));
                cs.retain(|c| kind.is_none_or(|k| crate::show_columns::is_of_kind(&c.def, k)));
                cs.sort_by(|a, b| a.name.cmp(&b.name));
                let rows = cs
                    .into_iter()
                    .map(|c| {
                        let ty = constraint_type_name(c.def.kind, c.def.on_relationships);
                        // The options of a uniqueness or key constraint's own
                        // index, as `SHOW INDEXES` lists it (under the
                        // constraint's name, `owningConstraint` naming it
                        // back); another constraint owns none.
                        let options =
                            if owns_an_index(&c.def) { index_options(&own_index_of(&c.def)) } else { Value::Null };
                        crate::show_columns::constraint_row(c.name, c.def, ty, options)
                    })
                    .collect();
                Ok((crate::show_columns::OF_CONSTRAINTS.map(String::from).to_vec(), rows))
            }
            _ => Err(GraphError::SchemaConflict(format!(
                "SHOW {subject} is not supported yet"
            ))),
        }
    }

    /// Each constraint `SHOW CONSTRAINTS` lists to the running statement, by
    /// name: whether it is of relationships, its label or type, and the
    /// constraint as Neo4j writes one.
    pub(crate) fn constraints_in_words(&self) -> Result<Vec<(bool, String, String)>, GraphError> {
        let prepared = self.constraint_builds.prepared();
        let mut listed = self.load_constraints_named()?;
        listed.retain(|c| crate::access::sees_constraint(&c.def) && !prepared.contains(&c.name));
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(listed
            .iter()
            .map(|c| (c.def.on_relationships, c.def.label.clone(), constraint_text(&c.name, &c.def)))
            .collect())
    }

    /// The names of every declared index and constraint over `property` —
    /// what must go before the property can be encrypted, since each would
    /// hold its values.
    pub fn schema_on_property(&self, property: &str) -> Result<Vec<String>, GraphError> {
        let mut out: Vec<String> = self
            .scan_index_defs()
            .into_iter()
            .filter(|(_, d)| match d {
                // A filter column holds its property's values as surely as
                // the indexed property does.
                IndexDef::Vector { prop, config, .. } => {
                    prop == property || config.filter_props.iter().any(|p| p == property)
                }
                IndexDef::Sparse { prop, config, .. } => {
                    prop == property || config.filter_props.iter().any(|p| p == property)
                }
                IndexDef::Trigram { prop, .. } | IndexDef::Point { prop, .. } => prop == property,
                IndexDef::Fulltext { props, .. } | IndexDef::Range { props, .. } => props.iter().any(|p| p == property),
            })
            .map(|(n, _)| n)
            .collect();
        out.extend(
            self.load_constraints_named()?
                .into_iter()
                .filter(|c| c.def.props.iter().any(|p| p == property))
                .map(|c| c.name),
        );
        Ok(out)
    }

    /// Every stored index as `(name, def)`, name-ordered — two runs of one
    /// seed must render one catalogue (the determinism gate compares output).
    pub(crate) fn scan_index_defs(&self) -> Vec<(String, IndexDef)> {
        let mut out = Vec::new();
        for (body, bytes) in self.store.scan_body_prefix(&self.kv, b"idx:") {
            let Some((name, def_bytes)) = Self::unnamed(&body, b"idx:", &bytes) else {
                continue;
            };
            let text = String::from_utf8_lossy(def_bytes).into_owned();
            let Ok(v) = json::from_json(&text) else {
                continue;
            };
            if let Some(def) = value_to_def(&v) {
                out.push((name, def));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Decode every stored constraint, both scopes. Callers filter by scope:
    /// [`Self::constraints_for`] (nodes) and [`Self::rel_constraints_for`]
    /// (relationships) must each see ONLY their own, or a constraint validated
    /// against the wrong population would silently never fire.
    fn load_constraints(&self) -> Result<Vec<ConstraintDef>, GraphError> {
        Ok(self
            .load_constraints_named()?
            .into_iter()
            .map(|c| c.def)
            .collect())
    }

    /// Constraints as ENFORCEMENT sees them: the def plus the name-derived
    /// marker identity and whether the marker family is built (see
    /// `constraint_key`). Reads the committed schema rows.
    pub(crate) fn load_constraints_named(&self) -> Result<Vec<LoadedConstraint>, GraphError> {
        let mut out = Vec::new();
        for (body, bytes) in self.store.scan_body_prefix(&self.kv, b"con:") {
            let (name, def_bytes) = Self::unnamed(&body, b"con:", &bytes)
                .ok_or_else(|| GraphError::Corrupt("constraint name utf8".into()))?;
            let (def, markers_built, building) = Self::decode_constraint(def_bytes)?;
            out.push(LoadedConstraint {
                digest: self.con_digest(&name)?,
                name,
                def,
                markers_built,
                building,
            });
        }
        Ok(out)
    }

    /// A constraint row: its definition, whether its marker family is
    /// built, and whether it is still BUILDING online.
    fn decode_constraint(bytes: &[u8]) -> Result<(ConstraintDef, bool, bool), GraphError> {
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| GraphError::Corrupt("constraint utf8".into()))?;
        let v = json::from_json(&text).map_err(GraphError::Corrupt)?;
        let Value::Map(m) = v else {
            return Err(GraphError::Corrupt("constraint shape".into()));
        };
        let (Some(Value::Str(label)), Some(Value::List(props)), Some(Value::Str(kind))) =
            (m.get("label"), m.get("props"), m.get("kind"))
        else {
            return Err(GraphError::Corrupt("constraint fields".into()));
        };
        let mut ps = Vec::with_capacity(props.len());
        for p in (props).iter() {
            match p {
                Value::Str(s) => ps.push(s.clone()),
                _ => return Err(GraphError::Corrupt("constraint prop".into())),
            }
        }
        // `on_rel` is absent on constraints written before relationship
        // constraints existed — those are all node constraints. `markers` is
        // absent on constraints written before the marker protocol (v1) —
        // those are enforced by the population walk until upgraded.
        let on_relationships = matches!(m.get("on_rel"), Some(Value::Bool(true)));
        let markers_built = matches!(m.get("markers"), Some(Value::Bool(true)));
        let building = matches!(m.get("building"), Some(Value::Bool(true)));
        let kind = match kind.as_str() {
            "unique" => ConstraintKind::Unique,
            "notnull" => ConstraintKind::NotNull,
            "nodekey" => ConstraintKind::NodeKey,
            _ => return Err(GraphError::Corrupt("constraint kind".into())),
        };
        let (kind, of_type) = crate::property_types::read_back(kind, &mut ps);
        Ok((
            ConstraintDef {
                label: label.clone(),
                props: ps,
                kind,
                of_type,
                on_relationships,
            },
            markers_built,
            building,
        ))
    }

    /// The schema EPOCH row — bumped by every constraint DDL, READ (recorded)
    /// by every constrained write's enforcement. This is what makes
    /// constraint DDL OCC-visible: an in-flight transaction that enforced
    /// against the old constraint list read this key; the DDL's commit moves
    /// it; validation aborts the writer, whose re-run reloads the list. The
    /// body deliberately does NOT start with `con:` so the schema-row scan
    /// never sees it.
    pub(crate) const CON_EPOCH_BODY: &'static [u8] = b"con\x00epoch";

    /// The committed schema epoch — a RECORDED read inside a transaction.
    pub(crate) fn constraint_epoch_recorded(&self) -> u64 {
        self.store_get_w(&self.kv, Self::CON_EPOCH_BODY)
            .and_then(|b| b.try_into().ok().map(u64::from_le_bytes))
            .unwrap_or(0)
    }

    /// The constraint list, cached against the schema epoch: one recorded
    /// point read per enforcement (needed for OCC-visibility anyway) instead
    /// of a scan + JSON decode per constrained write.
    pub(crate) fn constraints_snapshot(
        &self,
    ) -> Result<std::sync::Arc<Vec<LoadedConstraint>>, GraphError> {
        // The HIT path, and the reason this function is shaped this way: the
        // epoch probe is an ALWAYS-ABSENT KV read that the sparse index cannot
        // reject, so it descends every sealed segment on every constrained
        // write. We only ever used its answer to decide whether the cache was
        // current — and the cache is invalidated directly by
        // `bump_constraint_epoch`, which is the only writer of that key and
        // runs on the one `Arc<Graph>` every session shares.
        //
        // So register the read instead of performing it. Validation asks only
        // whether the key MOVED since the snapshot, never what it said, so the
        // verdict and the abort set are unchanged: a constraint DDL committing
        // after our snapshot still moves `kv/con\0epoch` and still aborts every
        // in-flight enforcing writer.
        if self.constraint_epoch_cache.get() {
            if let Some((_, list)) = self.constraint_cache.borrow().as_ref() {
                counted!("graph.constraint epoch served from cache");
                self.store_note_read(&self.kv, Self::CON_EPOCH_BODY);
                return Ok(std::sync::Arc::clone(list));
            }
        } else {
            // The differential arm: probe, compare, and only then serve.
            let epoch = self.constraint_epoch_recorded();
            if let Some((e, list)) = self.constraint_cache.borrow().as_ref() {
                if *e == epoch {
                    return Ok(std::sync::Arc::clone(list));
                }
            }
        }
        // COLD: the real recorded read, exactly as before. A miss must still
        // learn the epoch, because that is what a later probe-arm hit compares
        // against.
        let epoch = self.constraint_epoch_recorded();
        let list = std::sync::Arc::new(self.load_constraints_named()?);
        // Read under a key view that refused a read (remediation plan NEW-1,
        // M26), the list is missing every constraint whose row did not open:
        // this write is not enforced from it, and it is never kept. The hit
        // path above would serve it, unread, to every write after the outage,
        // and a duplicate would commit with no error.
        if let Some(e) = crate::statement_view::view_refusal() {
            counted!("graph.constraint list not kept: a read under its view was refused");
            return Err(GraphError::Store(e));
        }
        // KEPT ONLY WHERE NO READER THAT FINDS IT CAN BE OWED A LATER LIST
        // (ledger L-2239). The hit path above serves what is kept to every
        // write and registers the epoch read without performing it, so a
        // kept list answers for every reader whose snapshot is at or after
        // its own. Two reads must therefore not be kept. One made while a
        // declaration's or a drop's transaction has bumped the epoch and not
        // ended: the bump cleared the cache, this read saw the committed
        // rows, without the declaration, and kept after the commit it was
        // the list of every write until the next constraint DDL. A
        // `CREATE CONSTRAINT` under concurrent writes to its label so left
        // its whole backfill unenforced: rows created with no marker, rows
        // moved with the old tuple's marker left and none for the new, and
        // the constraint then declared built over them. And one made by a
        // reader whose snapshot is behind a committed bump (a transaction
        // opened before the declaration, writing after it): its epoch is
        // below the graph's. Either reader is answered from what it read,
        // and is itself held by its recorded read of the epoch.
        let mut cache = self.constraint_cache.borrow_mut();
        let in_flight = self.constraint_ddl_in_flight.load(std::sync::atomic::Ordering::Acquire);
        let committed = self.constraint_epoch_committed.load(std::sync::atomic::Ordering::Acquire);
        if in_flight == 0 && epoch >= committed {
            *cache = Some((epoch, std::sync::Arc::clone(&list)));
        } else {
            counted!(
                "graph.constraint list not kept: a constraint declaration or drop had not ended, or its reader's snapshot is behind one"
            );
        }
        Ok(list)
    }

    /// Bump the schema epoch — WITHIN the caller's transaction, so the bump
    /// commits atomically with the DDL it describes. From here until that
    /// transaction ends no list is kept ([`ConstraintBump`], ledger L-2239).
    fn bump_constraint_epoch(&self) -> Result<(), GraphError> {
        let next = self.constraint_epoch_recorded() + 1;
        self.store_put(
            &self.kv,
            Self::CON_EPOCH_BODY,
            StoredValue::Plain(next.to_le_bytes().to_vec()),
        )
        .map_err(GraphError::Store)?;
        // Counted in flight before the cache is cleared, under its lock: a
        // read that finds the cache empty finds the count.
        {
            let mut cache = self.constraint_cache.borrow_mut();
            self.constraint_ddl_in_flight.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            *cache = None;
        }
        let bump = ConstraintBump {
            next,
            in_flight: std::sync::Arc::clone(&self.constraint_ddl_in_flight),
        };
        // The transaction carries it to its end. With none installed the
        // put above is committed already.
        let direct = crate::TXN_TOUCHED.with(|t| match t.borrow_mut().as_mut() {
            Some(touched) => {
                // A second bump of one transaction: the later epoch stands,
                // and the earlier is uncounted as it is replaced.
                touched.constraint_bump = Some(bump);
                None
            }
            None => Some(bump),
        });
        if let Some(bump) = direct {
            self.constraint_bump_committed(bump);
        }
        Ok(())
    }

    /// A transaction that bumped the schema epoch has committed: `bump`'s
    /// epoch is the graph's, whatever list was kept is let go of, and the
    /// bump is uncounted, so the next read's list is kept (ledger L-2239).
    pub(crate) fn constraint_bump_committed(&self, bump: ConstraintBump) {
        {
            let mut cache = self.constraint_cache.borrow_mut();
            self.constraint_epoch_committed.fetch_max(bump.next, std::sync::atomic::Ordering::AcqRel);
            *cache = None;
        }
        drop(bump);
    }

    /// Every NODE constraint whose label is in `labels`.
    pub fn constraints_for(&self, labels: &[String]) -> Result<Vec<ConstraintDef>, GraphError> {
        Ok(self
            .load_constraints()?
            .into_iter()
            .filter(|c| !c.on_relationships && labels.contains(&c.label))
            .collect())
    }

    /// Every RELATIONSHIP constraint on `rel_type`.
    pub fn rel_constraints_for(&self, rel_type: &str) -> Result<Vec<ConstraintDef>, GraphError> {
        Ok(self
            .load_constraints()?
            .into_iter()
            .filter(|c| c.on_relationships && c.label == rel_type)
            .collect())
    }

    /// Enforce constraints for a node about to hold `labels` × `props`. Inside
    /// a transaction a required property it lacks is noted for the commit, not
    /// refused (`owed_at_commit`).
    /// `owner` is the node being written (fresh-minted for a create); its
    /// own current value never counts as a duplicate of itself.
    ///
    /// For a v2 constraint (marker family built) this is 1–2 recorded point
    /// reads plus a buffered marker put — and, because both racing writers
    /// of one value WRITE the same marker key, OCC validation turns the
    /// concurrent-duplicate phantom into an ordinary conflict. For a v1
    /// constraint, or a tuple the canonical encoding does not cover, the
    /// O(population) walk still answers.
    pub fn enforce_constraints(
        &self,
        owner: u64,
        labels: &[String],
        props: &BTreeMap<String, Value>,
    ) -> Result<(), GraphError> {
        let cons = self.constraints_snapshot()?;
        for c in cons.iter() {
            if c.def.on_relationships || !labels.contains(&c.def.label) {
                continue;
            }
            self.enforce_or_owe(&cons, c, owner, false, props)?;
        }
        Ok(())
    }

    /// [`Self::enforce_constraints`] for a write that sets `key` on a node
    /// that already stands: held to the constraints that name `key`, and to
    /// no other (ledger L-2228, step 4; what that leaves undone is in
    /// [`Self::a_constraint_names_one_of`]). A node being made, or given a
    /// label, is held to every constraint of its labels as before.
    pub(crate) fn enforce_constraints_naming(
        &self,
        owner: u64,
        labels: &[String],
        props: &BTreeMap<String, Value>,
        key: &str,
    ) -> Result<(), GraphError> {
        let cons = self.constraints_snapshot()?;
        for c in cons.iter() {
            if c.def.on_relationships || !labels.contains(&c.def.label) || !c.def.props.iter().any(|p| p == key) {
                continue;
            }
            self.enforce_or_owe(&cons, c, owner, false, props)?;
        }
        Ok(())
    }

    /// Hold a write to one constraint, its required properties refused at once
    /// where they are missing, and a type rule's where it is of another type:
    /// what a constraint's build asks of each member,
    /// and a write asks through [`Self::enforce_or_owe`].
    pub(crate) fn enforce_one(
        &self,
        c: &LoadedConstraint,
        owner: u64,
        is_rel: bool,
        props: &BTreeMap<String, Value>,
    ) -> Result<(), GraphError> {
        let tuple: Vec<Option<&Value>> = c
            .def
            .props
            .iter()
            .map(|p| props.get(p).filter(|v| !matches!(v, Value::Null)))
            .collect();
        let missing = tuple.iter().any(|v| v.is_none());
        if missing
            && matches!(
                c.def.kind,
                ConstraintKind::NotNull | ConstraintKind::NodeKey
            )
        {
            return Err(required_missing(&c.def));
        }
        if crate::property_types::broken_by(&c.def, props) {
            return Err(crate::property_types::wrong_type(&c.def));
        }
        // Uniqueness applies to rows with a COMPLETE tuple — null
        // components exempt a row, Neo4j's rule.
        if missing || !matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey) {
            return Ok(());
        }
        let t: Vec<&Value> = tuple.into_iter().map(|v| v.expect("checked")).collect();
        if c.markers_built {
            if let Some(canon) = crate::constraint_key::canonical_tuple(&t) {
                return self.enforce_marker(c, owner, is_rel, &t, &canon);
            }
        }
        self.enforce_walk(c, owner, is_rel, &t)?;
        self.hold_what_the_walk_did_not_find(c, is_rel, &t);
        Ok(())
    }

    /// THE WALK FOUND NO OTHER OF THE VALUE, and no marker will collide with another's:
    /// so the value is held for the commit as a MERGE holds what it looked for, by the
    /// label and the constraint's properties. A node of the value another transaction
    /// commits meanwhile refuses this one's commit, and run again its walk finds it. No
    /// other write of the label is refused.
    ///
    /// Nodes only, as a restriction is; nothing for a value that does not equal itself (a
    /// NaN, a list with a null in it), which no other can double; and nothing outside a
    /// transaction that validates what it reads, or with precision locking off, as for a
    /// MERGE.
    fn hold_what_the_walk_did_not_find(&self, c: &LoadedConstraint, is_rel: bool, t: &[&Value]) {
        if is_rel || !self.validates_reads() || !t.iter().all(|v| crate::constraint_key::one_value(v, v)) {
            return;
        }
        let props: Vec<(String, Value)> = c.def.props.iter().cloned().zip(t.iter().map(|v| (*v).clone())).collect();
        let _whole = crate::restriction_demand_scope(engram_store::ReadDemand::WHOLE);
        self.note_restriction_values(std::slice::from_ref(&c.def.label), &props);
        counted!("graph.constraint held a value it has no marker for");
    }

    /// The marker path — see `constraint_key` for the key and the protocol.
    fn enforce_marker(
        &self,
        c: &LoadedConstraint,
        owner: u64,
        is_rel: bool,
        t: &[&Value],
        canon: &[u8],
    ) -> Result<(), GraphError> {
        let key = self.marker_key(&c.digest, canon)?;
        let other = marker_owner(self.store_get_w(&self.index, &key));
        // A directory encrypted after its markers were written keeps them
        // under the unkeyed digest until this graph's keying step moves them
        // (remediation plan M23): until then that form is read too, recorded
        // like the keyed one, so a value whose marker the step has not
        // reached is refused as surely as one it has.
        if let Some(unkeyed) = self.unkeyed_marker(c, canon) {
            match marker_owner(self.store_get_w(&self.index, &unkeyed)) {
                // Our own value, not yet moved: the step moves it, and a
                // writer of the same value meets it here.
                Some(o) if o == owner && other.is_none() => return Ok(()),
                Some(o) if o != owner && self.marker_owner_live(c, is_rel, o, t)? => {
                    counted!("graph.constraint marker refused a duplicate");
                    Graph::note_unique_refusal(is_rel, o);
                    return Err(already_exists(&c.def));
                }
                // Stale, or ours beside a keyed marker: the step deletes it.
                _ => {}
            }
        }
        // A marker written while one instant was one value to a constraint
        // (ledger L-2254, step 2) is kept at the instant's key: read there
        // too, never written there, so a duplicate of a value marked then is
        // refused as surely as one marked since.
        for old in self.instant_markers(c, t)? {
            if let Some(o) = marker_owner(self.store_get_w(&self.index, &old)) {
                if o != owner && self.marker_owner_live(c, is_rel, o, t)? {
                    counted!("graph.constraint marker refused a duplicate");
                    Graph::note_unique_refusal(is_rel, o);
                    return Err(already_exists(&c.def));
                }
            }
        }
        match other {
            // Idempotent re-mark of our own value (a SET to the same tuple).
            Some(o) if o == owner => Ok(()),
            Some(o) => {
                // VERIFY-ON-HIT: refuse only against a LIVE owner whose tuple
                // is still eq3-equal. Everything stale — a crash-stranded
                // marker, a digest collision against a different tuple, an
                // owner that lost the label — heals by overwrite, so no
                // marker defect is ever silent corruption.
                if self.marker_owner_live(c, is_rel, o, t)? {
                    counted!("graph.constraint marker refused a duplicate");
                    Graph::note_unique_refusal(is_rel, o);
                    return Err(already_exists(&c.def));
                }
                // A live owner whose own tuple keys elsewhere (a marker kept
                // at the instant's key, ledger L-2254 step 2, or a digest's
                // collision) is given its own marker first: taken from it
                // with nothing in its place, it would stand unmarked and its
                // true duplicate get in.
                if let Some(own) = self.owners_own_marker(c, o, &key)? {
                    counted!("graph.constraint marker given to its owner's own key before another value took it");
                    self.store_put(&self.index, &own, StoredValue::Plain(o.to_be_bytes().to_vec()))
                        .map_err(GraphError::Store)?;
                }
                counted!("graph.constraint marker healed");
                self.store_put(
                    &self.index,
                    &key,
                    StoredValue::Plain(owner.to_be_bytes().to_vec()),
                )
                .map_err(GraphError::Store)?;
                Ok(())
            }
            None => {
                // A recorded MISS (the read-set covers it) plus a buffered
                // put: two racing writers of one fresh value now collide
                // write-write at validation — the phantom, closed.
                self.store_put(
                    &self.index,
                    &key,
                    StoredValue::Plain(owner.to_be_bytes().to_vec()),
                )
                .map_err(GraphError::Store)?;
                Ok(())
            }
        }
    }

    /// Is `other` a live entity that still carries `c`'s label/type and a
    /// tuple that is one value to the constraint with `t`
    /// (`constraint_key::one_value`: `eq3`, every field, as the marker's key
    /// holds it; ledger L-2254)? Recorded reads — a refusal based on `other`
    /// must abort if
    /// `other` moves before we commit.
    ///
    /// Read as the store holds it, not as the running statement may see it
    /// ([`unscoped`]): a scope that denies a constrained property strips it
    /// from the value read, so `other` looked like it had lost its tuple and
    /// its marker was healed over — the duplicate went in.
    fn marker_owner_live(
        &self,
        c: &LoadedConstraint,
        is_rel: bool,
        other: u64,
        t: &[&Value],
    ) -> Result<bool, GraphError> {
        unscoped(|| self.marker_owner_live_unscoped(c, is_rel, other, t))
    }

    fn marker_owner_live_unscoped(
        &self,
        c: &LoadedConstraint,
        is_rel: bool,
        other: u64,
        t: &[&Value],
    ) -> Result<bool, GraphError> {
        if is_rel {
            let Some(r) = self.rel(other)? else {
                return Ok(false);
            };
            if r.rel_type != c.def.label {
                return Ok(false);
            }
            Ok(c.def.props.iter().zip(t).all(|(p, v)| {
                r.props
                    .get(p)
                    .is_some_and(|o| crate::constraint_key::one_value(o, v))
            }))
        } else {
            let Some(Value::Node { labels, props, .. }) = self.node(other)? else {
                return Ok(false);
            };
            if !labels.contains(&c.def.label) {
                return Ok(false);
            }
            Ok(c.def.props.iter().zip(t).all(|(p, v)| {
                props
                    .get(p)
                    .is_some_and(|o| crate::constraint_key::one_value(o, v))
            }))
        }
    }

    /// The v1 / uncovered-tuple fallback: the population walk, exactly as it
    /// always worked — over the population as the store holds it
    /// ([`unscoped`]), as [`Self::marker_owner_live`] reads its one entity.
    /// The refusal is made outside the walk, under the statement's scope,
    /// which decides what it may name.
    fn enforce_walk(
        &self,
        c: &LoadedConstraint,
        owner: u64,
        is_rel: bool,
        t: &[&Value],
    ) -> Result<(), GraphError> {
        match unscoped(|| self.walk_for_duplicate(c, owner, is_rel, t))? {
            Some(other) => {
                Graph::note_unique_refusal(is_rel, other);
                Err(already_exists(&c.def))
            }
            None => Ok(()),
        }
    }

    /// The entity other than `owner` already holding tuple `t` under `c`.
    fn walk_for_duplicate(
        &self,
        c: &LoadedConstraint,
        owner: u64,
        is_rel: bool,
        t: &[&Value],
    ) -> Result<Option<u64>, GraphError> {
        if is_rel {
            // One relationship resolved at a time, as the nodes below are:
            // every relationship of the type, read whole into one list,
            // held each record and its properties for the whole walk.
            for id in self.rel_ids_of_type(&c.def.label)? {
                if id == owner {
                    continue;
                }
                let Some(other) = self.rel(id)? else {
                    continue;
                };
                if other.rel_type != c.def.label {
                    continue;
                }
                let same = c.def.props.iter().zip(t).all(|(p, v)| {
                    other
                        .props
                        .get(p)
                        .is_some_and(|o| crate::constraint_key::one_value(o, v))
                });
                if same {
                    return Ok(Some(other.id));
                }
            }
        } else {
            for id in self.nodes_by_label(Some(&c.def.label))? {
                if id == owner {
                    continue;
                }
                let Some(Value::Node { props: other, .. }) = self.node(id)? else {
                    continue;
                };
                let same = c.def.props.iter().zip(t).all(|(p, v)| {
                    other
                        .get(p)
                        .is_some_and(|o| crate::constraint_key::one_value(o, v))
                });
                if same {
                    return Ok(Some(id));
                }
            }
        }
        Ok(None)
    }

    /// Ownership-checked marker removal for `owner`'s current tuples under
    /// every applicable v2 constraint — the delete half of the protocol.
    /// `applies_to` is the node's labels (or the one relationship type).
    pub(crate) fn remove_constraint_markers(
        &self,
        owner: u64,
        is_rel: bool,
        applies_to: &[String],
        props: &BTreeMap<String, Value>,
    ) -> Result<(), GraphError> {
        let cons = self.constraints_snapshot()?;
        for c in cons.iter() {
            if c.def.on_relationships != is_rel
                || !c.markers_built
                || !matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                || !applies_to.contains(&c.def.label)
            {
                continue;
            }
            if let Some(canon) = Self::marker_canon(c, props) {
                self.remove_owned_markers(c, owner, &canon)?;
            }
            // And one kept at the instant's key (ledger L-2254, step 2).
            if let Some(old) = Self::marker_instant_canon(c, props) {
                self.remove_owned_markers(c, owner, &old)?;
            }
        }
        Ok(())
    }

    /// The keys a marker for the tuple `t` under `c` was kept at while a
    /// datetime was its instant to a constraint (ledger L-2254, step 2): its
    /// instant's form, keyed and, while unkeyed markers may be left, not.
    /// Empty where the tuple has no such form.
    fn instant_markers(&self, c: &LoadedConstraint, t: &[&Value]) -> Result<Vec<Vec<u8>>, GraphError> {
        let Some(old) = crate::constraint_key::instant_tuple(t) else {
            return Ok(Vec::new());
        };
        let mut keys = vec![self.marker_key(&c.digest, &old)?];
        keys.extend(self.unkeyed_marker(c, &old));
        Ok(keys)
    }

    /// The key at which `o`, the live owner of the marker at `taken` whose
    /// tuple is not the one taking it, is owed a marker of its own: its own
    /// tuple's, where no marker holds that key yet; `None` where it needs
    /// none. The write is the caller's ([`Graph::enforce_marker`]).
    fn owners_own_marker(&self, c: &LoadedConstraint, o: u64, taken: &[u8]) -> Result<Option<Vec<u8>>, GraphError> {
        // Read as the store holds it, as `marker_owner_live` reads it.
        let Some(props) = unscoped(|| self.population_props(c, o))? else {
            return Ok(None);
        };
        let Some(canon) = Self::marker_canon(c, &props) else {
            return Ok(None);
        };
        let own = self.marker_key(&c.digest, &canon)?;
        if own.as_slice() == taken || self.store_get_w(&self.index, &own).is_some() {
            return Ok(None);
        }
        Ok(Some(own))
    }

    /// The instant's form of `props`' tuple under `c` ([`instant_tuple`]).
    fn marker_instant_canon(c: &LoadedConstraint, props: &BTreeMap<String, Value>) -> Option<Vec<u8>> {
        let tuple: Vec<&Value> = c
            .def
            .props
            .iter()
            .map(|p| props.get(p).filter(|v| !matches!(v, Value::Null)))
            .collect::<Option<Vec<_>>>()?;
        crate::constraint_key::instant_tuple(&tuple)
    }

    /// Delete `owner`'s marker for the tuple `canon` under `c`, wherever it
    /// is kept: under the keyed digest, and under the unkeyed one while the
    /// keying step may not have reached it. Ownership-checked, by recorded
    /// reads, so a marker another entity holds is never taken from it.
    fn remove_owned_markers(&self, c: &LoadedConstraint, owner: u64, canon: &[u8]) -> Result<(), GraphError> {
        let keyed = self.marker_key(&c.digest, canon)?;
        for key in std::iter::once(keyed).chain(self.unkeyed_marker(c, canon)) {
            if marker_owner(self.store_get_w(&self.index, &key)) == Some(owner) {
                self.store_delete_w(&self.index, &key);
            }
        }
        Ok(())
    }

    /// The canonical encoding of `props`' tuple under `c`, if complete and
    /// encodable — what a marker's key digests.
    fn marker_canon(c: &LoadedConstraint, props: &BTreeMap<String, Value>) -> Option<Vec<u8>> {
        let tuple: Vec<&Value> = c
            .def
            .props
            .iter()
            .map(|p| props.get(p).filter(|v| !matches!(v, Value::Null)))
            .collect::<Option<Vec<_>>>()?;
        crate::constraint_key::canonical_tuple(&tuple)
    }

    /// The marker key for `props`' tuple under `c`, if complete and
    /// canonically encodable.
    fn marker_key_for(
        &self,
        c: &LoadedConstraint,
        props: &BTreeMap<String, Value>,
    ) -> Result<Option<Vec<u8>>, GraphError> {
        match Self::marker_canon(c, props) {
            Some(canon) => self.marker_key(&c.digest, &canon).map(Some),
            None => Ok(None),
        }
    }

    /// The node uniqueness or key constraint whose markers can answer an
    /// equality seek on `keys` over a pattern requiring `labels` (ledger
    /// L-2167): the first, in the catalogue's order, on one of `labels`
    /// whose every property is among `keys`, built and online, over no
    /// encrypted property. A constraint still building is not used: a marker
    /// miss proves nothing while its population is being marked. `None`
    /// when there is none, and then the seek is planned as before.
    pub(crate) fn marker_constraint_for(
        &self,
        labels: &[String],
        keys: &[&str],
    ) -> Result<Option<MarkerConstraint>, GraphError> {
        if labels.is_empty() || keys.is_empty() {
            return Ok(None);
        }
        let cons = self.constraints_snapshot()?;
        Ok(cons
            .iter()
            .find(|c| {
                !c.def.on_relationships
                    && c.markers_built
                    && !c.building
                    && matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                    && labels.contains(&c.def.label)
                    && c.def.props.iter().all(|p| keys.contains(&p.as_str()))
                    && !c.def.props.iter().any(|p| self.is_encrypted_property(p))
            })
            .map(|c| MarkerConstraint {
                name: c.name.clone(),
                label: c.def.label.clone(),
                props: c.def.props.clone(),
                digest: c.digest,
            }))
    }

    /// The node holding `values` (one per property of `c`, in its order)
    /// under the uniqueness constraint `c`, from its markers (ledger
    /// L-2167): one point read of the marker, keyed as the constraint keys
    /// it, and under the unkeyed digest too while the graph's keying step
    /// may not have reached it; the transaction's own writes overlaid, as a
    /// write of the tuple in it buffered its marker; and the owner read and
    /// held to the label and the tuple under the statement's scope, so a
    /// stale marker, a digest collision or a property the scope denies
    /// answers nothing. Equal as the constraint compares (`1` and `1.0` are
    /// one value), which an equality's re-verification agrees with. Ids
    /// ascending, at most one but for a marker the keying step has not moved
    /// yet. `None` when the tuple has no marker form (a null, a NaN, a value
    /// the markers do not encode) or its key cannot be had: the seek is
    /// planned as before.
    ///
    /// On a loaded server the poller's `MATCH (c:Gorse {orgId,
    /// repoId, branch})`, exactly the keys of the uniqueness constraint
    /// `gorse_key`, was answered from a composite index derived
    /// again after nearly every write, or by its per-key path, where its
    /// markers answer it with one read.
    pub(crate) fn marker_seek(&self, c: &MarkerConstraint, values: &[&Value]) -> Result<Option<Vec<u64>>, GraphError> {
        // The owner is held to its label and the tuple, so it is read for
        // the constraint's properties alone (ledger L-2338): read whole, a
        // bramble's 330 KB record was opened whole at every seek
        // of its key, beside the matcher's own read of it.
        let tuple: std::collections::BTreeSet<String> = c.props.iter().cloned().collect();
        let owners = self.marker_owners(c, values, &|owner| self.node_projected(owner, &tuple))?;
        Ok(owners.map(|owners| owners.into_iter().map(|(id, _)| id).collect()))
    }

    /// [`Graph::marker_seek`] handing back each owner as it was read (ledger
    /// L-2481): the owner is read ONCE, on the constraint's properties and
    /// `demand` together (`None`: in full), held to the label and the tuple
    /// as there, and returned, so a caller that binds it reads it no second
    /// time. The read is `node_projected`'s (or `node`'s): a transaction's
    /// buffered version wins, and a read of the committed store is recorded
    /// in its read set under the node's key, as the bind's own read is.
    /// Ascending by id; `None` where [`Graph::marker_seek`] answers `None`.
    pub(crate) fn marker_seek_reading(
        &self,
        c: &MarkerConstraint,
        values: &[&Value],
        demand: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Option<Vec<Value>>, GraphError> {
        let read: Option<std::collections::BTreeSet<String>> =
            demand.map(|d| d.iter().chain(c.props.iter()).cloned().collect());
        let owners = self.marker_owners(c, values, &|owner| match &read {
            Some(set) => self.node_projected(owner, set),
            None => self.node(owner),
        })?;
        Ok(owners.map(|owners| owners.into_iter().map(|(_, node)| node).collect()))
    }

    /// The owners the markers name for `values` under `c`, each read by
    /// `read` and held to the label and the tuple, ascending by id: the one
    /// walk [`Graph::marker_seek`] and [`Graph::marker_seek_reading`] share.
    fn marker_owners(
        &self,
        c: &MarkerConstraint,
        values: &[&Value],
        read: &dyn Fn(u64) -> Result<Option<Value>, GraphError>,
    ) -> Result<Option<Vec<(u64, Value)>>, GraphError> {
        if values.len() != c.props.len() || values.iter().any(|v| matches!(v, Value::Null)) {
            return Ok(None);
        }
        let Some(canon) = crate::constraint_key::canonical_tuple(values) else {
            return Ok(None);
        };
        let Ok(keyed) = self.marker_key(&c.digest, &canon) else {
            return Ok(None);
        };
        let unkeyed = self
            .unkeyed_markers_left()
            .then(|| crate::constraint_key::marker_body(&crate::constraint_key::constraint_digest(&c.name), &canon));
        let mut owners: Vec<(u64, Value)> = Vec::with_capacity(1);
        for key in std::iter::once(keyed).chain(unkeyed) {
            let Some(owner) = marker_owner(self.store_get_peek(&self.index, &key)) else {
                continue;
            };
            if owners.iter().any(|(id, _)| *id == owner) {
                continue;
            }
            let Some(node) = read(owner)? else {
                continue;
            };
            let holds = match &node {
                Value::Node { labels, props, .. } => {
                    labels.contains(&c.label)
                        && c.props
                            .iter()
                            .zip(values)
                            .all(|(p, v)| props.get(p).is_some_and(|o| o.eq3(v) == engram_cypher::Truth::True))
                }
                _ => false,
            };
            if holds {
                owners.push((owner, node));
            }
        }
        owners.sort_unstable_by_key(|(id, _)| *id);
        crate::counters::SEEKS_SERVED_BY_A_CONSTRAINTS_MARKERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(owners))
    }

    /// Marker moves for an UPDATE: delete the pre-image tuple's marker
    /// (ownership-checked) wherever the tuple CHANGED. The post-image marker
    /// is placed by the enforcement call the writer already makes — run this
    /// AFTER enforcement, so a refusal leaves every marker untouched.
    pub(crate) fn move_constraint_markers(
        &self,
        owner: u64,
        is_rel: bool,
        applies_to: &[String],
        pre: &BTreeMap<String, Value>,
        post: &BTreeMap<String, Value>,
    ) -> Result<(), GraphError> {
        let cons = self.constraints_snapshot()?;
        for c in cons.iter() {
            if c.def.on_relationships != is_rel
                || !c.markers_built
                || !matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                || !applies_to.contains(&c.def.label)
            {
                continue;
            }
            let pre_canon = Self::marker_canon(c, pre);
            if pre_canon == Self::marker_canon(c, post) {
                continue; // the tuple did not move
            }
            if let Some(canon) = pre_canon {
                self.remove_owned_markers(c, owner, &canon)?;
            }
        }
        Ok(())
    }

    /// Whether a constraint declared on one of `applies_to` (a node's labels,
    /// or the relationship type that is its one entry, `is_rel`) NAMES one
    /// of `keys`: a property of its tuple, or the property it requires.
    ///
    /// It is what decides whether a write of those properties is held to a
    /// constraint at all. A constraint that names none of them sees the same
    /// tuple, and the same required property, before the write and after
    /// it: the write cannot break it, and no marker moves. What
    /// [`Self::enforce_constraints`] and [`Self::enforce_rel_constraints`]
    /// still do for such a constraint, and a write not held to it does not:
    ///
    /// 1. refuse the write where the row ALREADY lacks a required property:
    ///    a row an online build of a NOT NULL or a NODE KEY has not reached,
    ///    or one a bulk ingest wrote;
    /// 2. refuse it where another live member ALREADY holds the row's tuple,
    ///    the twin a row with no marker can acquire;
    /// 3. mark the row where its tuple has no marker: early, under a build;
    ///    and with no build running it is how a row left with no marker is
    ///    healed, at its next write.
    ///
    /// All three are about what the row was before the write and none about
    /// what the write does: a build fails on such a row itself, and a
    /// verification an administrator runs is the repair, not the accident of
    /// a later write. NO WRITE HEALS A MARKER BY ACCIDENT ANY MORE: a store
    /// that ever ran main 358 with a constraint declared under writes
    /// (ledger L-2239) can hold members with no marker, and they are
    /// repaired only by that check (ledger L-2245). A write of one property
    /// and a run of several are held
    /// alike ([`Self::enforce_constraints_naming`]); a node being made or
    /// given a label is held to every constraint of its labels. The read of
    /// the constraints' epoch is registered as theirs is, so a declaration
    /// that commits after this was asked aborts the writer.
    pub(crate) fn a_constraint_names_one_of(
        &self,
        is_rel: bool,
        applies_to: &[String],
        keys: &[&str],
    ) -> Result<bool, GraphError> {
        let cons = self.constraints_snapshot()?;
        Ok(cons.iter().any(|c| {
            c.def.on_relationships == is_rel
                && applies_to.contains(&c.def.label)
                && c.def.props.iter().any(|p| keys.contains(&p.as_str()))
        }))
    }

    /// Enforce RELATIONSHIP constraints for an edge of `rel_type` about to
    /// hold `props`. `owner` is the relationship being written. The mirror of
    /// [`Self::enforce_constraints`] over the relationship population — same
    /// null-exempts-uniqueness rule, same refusals, same marker protocol.
    pub fn enforce_rel_constraints(
        &self,
        owner: u64,
        rel_type: &str,
        props: &BTreeMap<String, Value>,
    ) -> Result<(), GraphError> {
        let cons = self.constraints_snapshot()?;
        for c in cons.iter() {
            if !c.def.on_relationships || c.def.label != rel_type {
                continue;
            }
            self.enforce_or_owe(&cons, c, owner, true, props)?;
        }
        Ok(())
    }

    /// [`Self::enforce_rel_constraints`] for a write that sets `key` on a
    /// relationship that already stands: held to the constraints that name
    /// `key` (see [`Self::enforce_constraints_naming`]).
    pub(crate) fn enforce_rel_constraints_naming(
        &self,
        owner: u64,
        rel_type: &str,
        props: &BTreeMap<String, Value>,
        key: &str,
    ) -> Result<(), GraphError> {
        let cons = self.constraints_snapshot()?;
        for c in cons.iter() {
            if !c.def.on_relationships || c.def.label != rel_type || !c.def.props.iter().any(|p| p == key) {
                continue;
            }
            self.enforce_or_owe(&cons, c, owner, true, props)?;
        }
        Ok(())
    }

    // ── The two live procedures ─────────────────────────────────────────

    /// `db.index.vector.queryNodes(name, k, query)`.
    ///
    /// Answered from the index's snapshot (`vector_index.rs`), which is caught
    /// up from the change logs before it answers, so no approximate answer is
    /// ever given from a world that no longer exists. At or below the
    /// crossover every live vector is scored; above it the HNSW proposes the
    /// candidates. Either way the candidates are RESCORED exactly from the
    /// stored values, so a score is the number `vector.similarity.*` gives
    /// for the pair and a ranking cannot reveal the arm. Which arm answered is
    /// REPORTED in the plan, never inferred.
    ///
    /// Inside a transaction with buffered writes the candidates and their
    /// scores are the COMMITTED ones, as Neo4j's index answers are: a
    /// transaction does not see its own uncommitted embeddings in an index
    /// search.
    pub fn vector_query(
        &self,
        index: &str,
        k: usize,
        query: &[f64],
    ) -> Result<(Vec<(Value, f64)>, VectorPlan), GraphError> {
        self.vector_query_over(index, self.index_def(index)?, k, query)
    }

    /// [`Self::vector_query`] over `def`, the definition of `index` its caller
    /// read — `None` if there was none. A caller that held the call to the
    /// statement's scope by a definition (`access::hold_call`) answers over
    /// that one: a second read here could find the name dropped and created
    /// again over a property nothing held.
    pub(crate) fn vector_query_over(
        &self,
        index: &str,
        def: Option<IndexDef>,
        k: usize,
        query: &[f64],
    ) -> Result<(Vec<(Value, f64)>, VectorPlan), GraphError> {
        let r = crate::vector_index::VectorRestriction::default();
        let (rows, plan) = self.vector_search_rows(index, def, k, query, &r, true, false, false)?;
        Ok((rows.into_iter().filter_map(|(_, s, n)| n.map(|n| (n, s))).collect(), plan))
    }

    /// A vector search FILTERED inside the index: the `k` best rows among
    /// those passing every predicate in `filters` (a conjunction), as
    /// `engram.vector.search` and the `SEARCH … WHERE` clause ask for it.
    ///
    /// Each predicate names an ADDITIONAL property the index declared with
    /// `WITH [...]`; any other property is refused with Neo4j's message,
    /// because testing it would need the node, which is what a post-filter
    /// does. Neo4j's other two rules are kept too: no two predicates on one
    /// property in the same direction, and no equality mixed with a range.
    ///
    /// The passing set is computed exactly from the index's filter columns,
    /// so a filtered search returns `min(k, passing)` rows (see
    /// `VectorSnapshot::candidates_filtered` for the arms). A row is
    /// returned only if its values, read from the same source its score is
    /// read from, pass: the stored node outside a transaction, the committed
    /// row inside one with writes.
    pub fn vector_search(
        &self,
        index: &str,
        k: usize,
        query: &[f64],
        filters: &[crate::vector_index::VectorFilter],
    ) -> Result<(Vec<(Value, f64)>, VectorPlan), GraphError> {
        let r = crate::vector_index::VectorRestriction::of(filters);
        let (rows, plan) = self.vector_search_rows(index, self.index_def(index)?, k, query, &r, true, false, false)?;
        Ok((rows.into_iter().filter_map(|(_, s, n)| n.map(|n| (n, s))).collect(), plan))
    }

    /// `db.index.vector.queryRelationships(index, k, query)`: the `k`
    /// relationships of a RELATIONSHIP vector index nearest `query`, best
    /// first, on the same scale and with the same arms as `queryNodes`.
    pub fn vector_query_relationships(
        &self,
        index: &str,
        k: usize,
        query: &[f64],
    ) -> Result<(Vec<(Value, f64)>, VectorPlan), GraphError> {
        self.vector_query_relationships_over(index, self.index_def(index)?, k, query)
    }

    /// [`Self::vector_query_relationships`] over `def`, the definition its
    /// caller held, for the reason [`Self::vector_query_over`] gives.
    pub(crate) fn vector_query_relationships_over(
        &self,
        index: &str,
        def: Option<IndexDef>,
        k: usize,
        query: &[f64],
    ) -> Result<(Vec<(Value, f64)>, VectorPlan), GraphError> {
        let r = crate::vector_index::VectorRestriction::default();
        let (rows, plan) = self.vector_search_rows(index, def, k, query, &r, true, false, true)?;
        Ok((rows.into_iter().filter_map(|(_, s, n)| n.map(|n| (n, s))).collect(), plan))
    }

    /// Every form of [`Graph::vector_search`] at once, as
    /// `engram.vector.search` asks: a [`VectorRestriction`] (a disjunction of
    /// filter conjunctions, a candidate id set), the transaction's own writes
    /// when `own_writes`, and the nodes built only when `materialise`. Hits
    /// are `(id, score, node)`, best first.
    ///
    /// [`VectorRestriction`]: crate::vector_index::VectorRestriction
    pub fn vector_search_restricted(
        &self,
        index: &str,
        k: usize,
        query: &[f64],
        restriction: &crate::vector_index::VectorRestriction,
        own_writes: bool,
        materialise: bool,
    ) -> Result<(Vec<VectorHit>, VectorPlan), GraphError> {
        self.vector_search_restricted_over(index, self.index_def(index)?, k, query, restriction, own_writes, materialise)
    }

    /// [`Self::vector_search_restricted`] over `def`, the definition its
    /// caller held, for the reason [`Self::vector_query_over`] gives.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn vector_search_restricted_over(
        &self,
        index: &str,
        def: Option<IndexDef>,
        k: usize,
        query: &[f64],
        restriction: &crate::vector_index::VectorRestriction,
        own_writes: bool,
        materialise: bool,
    ) -> Result<(Vec<VectorHit>, VectorPlan), GraphError> {
        if !materialise && !own_writes {
            counted!("graph.vector lean searches");
        }
        self.vector_search_rows(index, def, k, query, restriction, materialise, own_writes, false)
    }

    /// [`Graph::vector_search`] that also sees the active transaction's OWN
    /// writes (`engram.vector.search(…, {ownWrites: true})`, the remediation
    /// plan's A3 overlay; off by default, as Neo4j's index search does not
    /// see them). Every node the transaction wrote under the embedding or a
    /// filter property, or moved into or out of an indexed label, is left out
    /// of the committed candidates and scored instead from the transaction's
    /// view — its new vector, its new filter values, or not at all if it no
    /// longer qualifies. The committed index is asked for as many more
    /// candidates as there are such nodes, so none it would have ranked is
    /// lost. Outside a transaction with writes it is `vector_search`.
    pub fn vector_search_own_writes(
        &self,
        index: &str,
        k: usize,
        query: &[f64],
        filters: &[crate::vector_index::VectorFilter],
    ) -> Result<(Vec<(Value, f64)>, VectorPlan), GraphError> {
        let r = crate::vector_index::VectorRestriction::of(filters);
        let (rows, plan) = self.vector_search_rows(index, self.index_def(index)?, k, query, &r, true, true, false)?;
        Ok((rows.into_iter().filter_map(|(_, s, n)| n.map(|n| (n, s))).collect(), plan))
    }

    /// [`Graph::vector_search`] answering node IDS, not nodes — the LEAN
    /// result (`engram.vector.search … YIELD id, elementId, score` with no
    /// `node`). No node is materialised: each candidate's stored vector (and
    /// filter values) is read from its committed record for the exact
    /// rescore, where the node form builds the whole node, its embedding as a
    /// list of numbers included, only to read that one property. The ids and
    /// scores are the node form's: inside a transaction with writes it builds
    /// the nodes too, since a node the transaction deleted is not a hit.
    pub fn vector_search_ids(
        &self,
        index: &str,
        k: usize,
        query: &[f64],
        filters: &[crate::vector_index::VectorFilter],
    ) -> Result<(Vec<(u64, f64)>, VectorPlan), GraphError> {
        counted!("graph.vector lean searches");
        let r = crate::vector_index::VectorRestriction::of(filters);
        let (rows, plan) = self.vector_search_rows(index, self.index_def(index)?, k, query, &r, false, false, false)?;
        Ok((rows.into_iter().map(|(id, s, _)| (id, s)).collect(), plan))
    }

    /// The search every form shares: `(id, score, node)` best first, the node
    /// built only when `materialise`, the transaction's own writes seen when
    /// `own_writes` (which builds every node: its view is the transaction's).
    /// It answers over `def`, the definition of `index` its caller read.
    #[allow(clippy::too_many_arguments)]
    fn vector_search_rows(
        &self,
        index: &str,
        def: Option<IndexDef>,
        k: usize,
        query: &[f64],
        restriction: &crate::vector_index::VectorRestriction,
        materialise: bool,
        own_writes: bool,
        relationships: bool,
    ) -> Result<(Vec<VectorHit>, VectorPlan), GraphError> {
        let own_writes = own_writes && self.in_txn_with_writes();
        // Inside a transaction with writes every form builds the node: a node
        // the transaction deleted is not a hit, and only its view says so.
        let materialise = materialise || self.in_txn_with_writes();
        // An exact search may score every vector there is: by their ids, and the
        // nodes of those that stay are built after. Not in a transaction with
        // writes, whose view alone says which nodes there are.
        let late = materialise && restriction.look.exact && !relationships && !self.in_txn_with_writes();
        let materialise = materialise && !late;
        let Some(def) = def else {
            return Err(GraphError::SchemaConflict(format!(
                "no such index `{index}`"
            )));
        };
        let IndexDef::Vector {
            labels,
            prop,
            config,
        } = def
        else {
            return Err(GraphError::SchemaConflict(format!(
                "`{index}` is not a vector index"
            )));
        };
        // Each surface queries the entity it names, as Neo4j's do.
        if config.on_relationships != relationships {
            return Err(GraphError::SchemaConflict(if config.on_relationships {
                format!(
                    "`{index}` is a relationship vector index: query it with \
                     db.index.vector.queryRelationships"
                )
            } else {
                format!("`{index}` is a node vector index: query it with db.index.vector.queryNodes")
            }));
        }
        let restrict = crate::vector_index::Restrict {
            any_of: restriction
                .any_of
                .iter()
                .map(|conj| vector_filter_columns(index, &config.filter_props, conj))
                .collect::<Result<_, _>>()?,
            ids: restriction.ids.as_ref().map(|ids| ids.iter().copied().collect()),
            look: restriction.look,
        };
        if let Some(d) = config.dimensions {
            if query.len() != d {
                return Err(GraphError::BadPropertyValue(format!(
                    "the query vector has {} dimensions, but index `{index}` holds \
                     {d}-dimensional vectors",
                    query.len()
                )));
            }
        }
        let similarity = config.similarity;
        let qnorm = query.iter().map(|x| x * x).sum::<f64>().sqrt();
        if qnorm == 0.0 && similarity == Similarity::Cosine {
            return Err(GraphError::BadPropertyValue("a zero query vector".into()));
        }
        let Some(q) = crate::vector_index::prepared(query, similarity) else {
            return Err(GraphError::BadPropertyValue(
                "the query vector has a component that is not a finite number".into(),
            ));
        };
        let dim = query.len();
        // The HNSW measures cosine only, so a euclidean or dot index is
        // always answered exactly: correct at any size, and linear in it
        // until the ANN arm has a second metric.
        let exact_max = match similarity {
            Similarity::Cosine => self.vector_exact_max.get(),
            Similarity::Euclidean | Similarity::Dot => usize::MAX,
        };
        // The score, on NEO4J'S SCALE: `(1 + cos) / 2` for cosine and
        // `1 / (1 + d²)` for euclidean, both in [0, 1], best = 1. It used to
        // be the raw cosine in [-1, 1], which an application merging this
        // procedure with `vector.similarity.cosine` could not compare. Dot,
        // which Neo4j does not have, scores the inner product itself: what a
        // MUVERA encoding's dot product estimates is a MaxSim, not a number
        // in [0, 1].
        let exact_score = |v: &[f64]| -> f64 {
            match similarity {
                Similarity::Cosine => {
                    let dot: f64 = v.iter().zip(query).map(|(a, b)| a * b).sum();
                    let cos = dot / (v.iter().map(|x| x * x).sum::<f64>().sqrt() * qnorm);
                    // Floored at 0 as Neo4j floors it (and as the function
                    // does): exactly opposite vectors round to -1.1e-16.
                    ((1.0 + cos) / 2.0).max(0.0)
                }
                Similarity::Euclidean => {
                    let d2: f64 = v.iter().zip(query).map(|(a, b)| (a - b) * (a - b)).sum();
                    1.0 / (1.0 + d2)
                }
                Similarity::Dot => v.iter().zip(query).map(|(a, b)| a * b).sum(),
            }
        };

        let view = if relationships {
            self.rel_vector_view(index, &labels, &prop, &config, dim, exact_max)?
        } else {
            self.vector_view(index, &labels, &prop, &config, dim, exact_max)?
        };
        // `k` × the expansion factor, every one rescored exactly below.
        let want = ((k as f64) * config.expansion()).ceil().min(usize::MAX as f64) as usize;
        // The own-writes overlay: the nodes this transaction touched under
        // the index's sources, answered from its view, not the index's.
        let touched: std::collections::BTreeSet<u64> = if own_writes && relationships {
            match self.token_peek("prop:", &self.props, &prop) {
                Some(t) => self.txn_touched_rel_ids(t),
                None => std::collections::BTreeSet::new(),
            }
        } else if own_writes {
            let props: Vec<u32> = std::iter::once(prop.as_str())
                .chain(config.filter_props.iter().map(String::as_str))
                .filter_map(|p| self.token_peek("prop:", &self.props, p))
                .collect();
            let label_tokens: Vec<u32> = labels
                .iter()
                .filter_map(|l| self.token_peek("lbl:", &self.labels, l))
                .collect();
            self.txn_touched_ids(&props, &label_tokens)
        } else {
            std::collections::BTreeSet::new()
        };
        let want = want.saturating_add(touched.len());
        // An exact search scores twice what it answers as it is stored, whatever
        // expansion the index names: the first pass ranks in 32 bits.
        let want = if restrict.look.exact { want.max(k.saturating_mul(2).saturating_add(touched.len())) } else { want };
        // Codes rank by what they kept of a vector: an exact search over them
        // scores every vector as it is stored.
        let want = if restrict.look.exact && config.codes() != Quantization::None { want.max(view.snap.live()) } else { want };
        // What an exact search ranks is the whole index: its scores, and with a
        // restriction where each row that passes stands.
        let mut scoring = crate::stmt_memory::Charge::new();
        if restrict.look.exact && scoring.counting() {
            // The list of rows that pass grows as it is filled: for a moment it
            // stands once whole and once half.
            let row = if restrict.is_open() { 16 } else { 72 };
            scoring.set((view.snap.live() as u64).saturating_mul(row)).map_err(crate::stmt_memory::graph_err)?;
        }
        let (candidates, arm, passing) = if restrict.is_open() {
            let (c, used_ann) = view.snap.candidates_by(&q, want, exact_max, restrict.look);
            let arm = if used_ann {
                VectorArm::Ann {
                    rebuilt: view.built_ann,
                }
            } else {
                VectorArm::Exact
            };
            (c, arm, None)
        } else {
            use crate::vector_index::FilteredArm;
            let (c, farm, n) = view.snap.candidates_restricted(&q, want, exact_max, &restrict);
            let rebuilt = view.built_ann;
            let arm = match farm {
                FilteredArm::Exact => VectorArm::Exact,
                FilteredArm::Ann => VectorArm::Ann { rebuilt },
                FilteredArm::AnnThenExact => VectorArm::AnnThenExact { rebuilt },
            };
            counted!("graph.vector filtered searches");
            (c, arm, Some(n))
        };
        // A pass that was stopped ranked only some of them.
        crate::cancel::check().map_err(crate::stmt_memory::graph_err)?;
        drop(scoring);
        if !matches!(arm, VectorArm::Exact) {
            sometimes!("graph.vector planner chose ann", true);
        }
        // The exact rescore. Outside a transaction the materialised node
        // carries the stored vector; inside one with buffered writes the
        // committed row is read, so the score matches the committed
        // candidate set rather than this transaction's own edits.
        let committed_only = self.in_txn_with_writes() && !own_writes;
        let prop_token = self.token_peek("prop:", &self.props, &prop);
        let candidates: Vec<u64> = if touched.is_empty() {
            candidates
        } else {
            counted!("graph.vector own-writes overlay applied");
            candidates
                .into_iter()
                .filter(|id| !touched.contains(id))
                .chain(touched.iter().copied())
                .collect()
        };
        let filter_tokens: Vec<Option<u32>> = if restrict.any_of.is_empty() {
            Vec::new()
        } else {
            config
                .filter_props
                .iter()
                .map(|p| self.token_peek("prop:", &self.props, p))
                .collect()
        };
        // WHAT THE SEARCH HOLDS, charged to its statement's meter (ledger
        // L-2056's review): its candidates, and each hit it ranks with the
        // node it built. A `k` the caller chooses, times the expansion, was
        // memory counted by no figure.
        let mut held = crate::stmt_memory::Charge::new();
        if held.counting() {
            held.set((candidates.len() as u64).saturating_mul(8)).map_err(crate::stmt_memory::graph_err)?;
        }
        let mut hits = crate::stmt_memory::Charge::new();
        let mut ranked: Vec<VectorHit> = Vec::with_capacity(candidates.len());
        for (at, id) in candidates.into_iter().enumerate() {
            if at % 1024 == 0 {
                crate::cancel::check().map_err(crate::stmt_memory::graph_err)?;
            }
            let node = if materialise {
                let found = if relationships {
                    self.rel(id)?.map(|r| r.to_value())
                } else {
                    self.node(id)?
                };
                match found {
                    Some(n) => Some(n),
                    None => continue,
                }
            } else {
                None
            };
            // A touched node qualifies only if it still carries an indexed
            // label (a relationship, one of the index's types), in the
            // transaction's view.
            if touched.contains(&id) {
                let labelled = match &node {
                    Some(Value::Node { labels: have, .. }) => have.iter().any(|l| labels.contains(l)),
                    Some(Value::Rel { rel_type, .. }) => labels.contains(rel_type),
                    _ => false,
                };
                if !labelled {
                    continue;
                }
            }
            // The lean form always reads the committed record: outside a
            // transaction with writes it holds what the node would.
            let (stored, values) = if committed_only || node.is_none() {
                match prop_token {
                    Some(t) if relationships => (self.committed_rel_vector(id, t)?, Vec::new()),
                    Some(t) => self.committed_values(id, t, &filter_tokens)?,
                    None => (None, Vec::new()),
                }
            } else {
                match &node {
                    Some(Value::Node { props, .. } | Value::Rel { props, .. }) => (
                        crate::vector_index::numeric_list(props.get(&prop).cloned()),
                        if restrict.any_of.is_empty() {
                            Vec::new()
                        } else {
                            config
                                .filter_props
                                .iter()
                                .map(|p| crate::vector_index::filter_value_of(props.get(p).cloned()))
                                .collect()
                        },
                    ),
                    _ => (None, Vec::new()),
                }
            };
            let Some(v) = stored.filter(|v| v.len() == dim) else {
                continue;
            };
            if !restrict.admits(id, |col| values.get(col)) {
                counted!("graph.vector filtered candidate failed its recheck");
                continue;
            }
            let score = exact_score(&v);
            if score.is_finite() {
                ranked.push((id, score, node));
                hits.rows(ranked.len(), || {
                    let node = ranked.last().and_then(|h| h.2.as_ref()).map_or(0, crate::stmt_memory::value_bytes);
                    (std::mem::size_of::<VectorHit>() as u64).saturating_add(node)
                })
                .map_err(crate::stmt_memory::graph_err)?;
            }
        }
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        if late {
            // One that went since it was scored is no hit: the next is.
            let mut built = crate::stmt_memory::Charge::new();
            let mut kept: Vec<VectorHit> = Vec::with_capacity(k.min(ranked.len()));
            for (id, score, _) in ranked {
                if kept.len() == k {
                    break;
                }
                let Some(node) = self.node(id)? else { continue };
                kept.push((id, score, Some(node)));
                built
                    .rows(kept.len(), || {
                        let node = kept.last().and_then(|h| h.2.as_ref()).map_or(0, crate::stmt_memory::value_bytes);
                        (std::mem::size_of::<VectorHit>() as u64).saturating_add(node)
                    })
                    .map_err(crate::stmt_memory::graph_err)?;
            }
            ranked = kept;
        }
        ranked.truncate(k);
        let eligible = view.snap.live();
        let skipped = view.members.saturating_sub(eligible);
        if skipped > 0 {
            sometimes!("graph.vector query skipped unindexable rows", true);
        }
        counted!("graph.vector queries");
        Ok((
            ranked,
            VectorPlan {
                eligible,
                skipped,
                arm,
                passing,
            },
        ))
    }

    /// `db.index.fulltext.queryNodes(name, query)`.
    ///
    /// Terms are OR-combined, case-insensitive and punctuation-split. Lucene's
    /// full query syntax this is not — no phrases, no field boosts, no fuzzy
    /// matching — and that is a documented divergence rather than a refusal: a
    /// simple query behaves as Neo4j's does.
    ///
    /// # Two scorers, one of which is chosen by the index's vintage
    ///
    /// An index carrying [`Scoring::Bm25`] is answered from a maintained term
    /// index. One carrying [`Scoring::Tf`] — which is every index created
    /// before that field existed — takes the original label scan, unchanged,
    /// so its rows, its scores and even its tie order are exactly what they
    /// have always been.
    ///
    /// The BM25 arm falls back to a scan of its own whenever the index cannot
    /// serve. The general path always answers.
    pub fn fulltext_query(
        &self,
        index: &str,
        query: &str,
        window: FulltextWindow,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        self.fulltext_query_over(index, self.index_def(index)?, query, window)
    }

    /// [`Self::fulltext_query`] over `def`, the definition of `index` its
    /// caller read and held — `None` if there was none — for the reason
    /// [`Self::vector_query_over`] gives.
    pub(crate) fn fulltext_query_over(
        &self,
        index: &str,
        def: Option<IndexDef>,
        query: &str,
        window: FulltextWindow,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        let Some(def) = def else {
            return Err(GraphError::SchemaConflict(format!(
                "no such index `{index}`"
            )));
        };
        let IndexDef::Fulltext {
            labels,
            props,
            scoring,
            analyzer,
            on_relationships,
        } = def
        else {
            return Err(GraphError::SchemaConflict(format!(
                "`{index}` is not a fulltext index"
            )));
        };
        // Each surface queries the entity it names: a relationship's id read
        // as a node's names another entity.
        if on_relationships {
            return Err(GraphError::SchemaConflict(format!(
                "`{index}` is a relationship fulltext index: query it with \
                 db.index.fulltext.queryRelationships"
            )));
        }
        // As a vector index's view refuses one: an index an ENCRYPT raced
        // its CREATE over is neither built nor served (the rev 275 review).
        if let Some(p) = props.iter().find(|p| self.is_encrypted_property(p)) {
            return Err(GraphError::SchemaConflict(format!(
                "index `{index}` covers the encrypted property `{p}`: it is neither built nor served (drop the index)"
            )));
        }
        let by = window.read_by(analyzer);
        if scoring == Scoring::Bm25 {
            // THE LEVER CHOOSES THE INDEX, NOT THE FORMULA. With it off the
            // query still gets BM25 — computed the slow way, by a scan. Letting
            // it fall through to the term-frequency path instead would mean the
            // A/B compared two different ANSWERS, so it could never show what
            // the index cost or saved.
            if self.bm25_scoring.get() {
                if let Some(hits) = self.fulltext_bm25(index, &labels, &props, by, query, window.reach())? {
                    counted!("graph.fulltext answered from the index");
                    return Ok(window.apply(hits));
                }
                // COUNTED, NOT `sometimes!` — the counter beside it already
                // says the scan answered, and reaching this in the sweep needs
                // an index whose property has never been written.
                // `the_index_and_the_fallback_scan_return_the_same_ranking`
                // proves the fallback reachable and, more importantly, proves
                // it returns the same answer.
                counted!("graph.fulltext index declined");
            }
            counted!("graph.fulltext fell back to a scan");
            return self
                .fulltext_bm25_by_scan(&labels, &props, by, query)
                .map(|hits| window.apply(hits));
        }
        self.fulltext_by_frequency(&labels, &props, by, query).map(|hits| window.apply(hits))
    }
}

/// Why a Neo4j index type Engram has nothing to build for is refused: the
/// text a `CREATE LOOKUP INDEX` or a relationship `CREATE POINT INDEX` or
/// `CREATE TEXT INDEX` is answered with.
pub fn unsupported_index(kind: &str, on_relationships: bool) -> String {
    match kind {
        "POINT" => "a relationship POINT index: a POINT index is over nodes, so none is created; a question \
                    about a relationship's point is answered by a scan"
            .into(),
        "LOOKUP" => "a LOOKUP index: Engram answers every label and relationship-type lookup from the \
                     memberships it always keeps, so there is no lookup index to create or drop"
            .into(),
        "TEXT" if on_relationships => "a relationship TEXT index: a node TEXT index is declared as a trigram \
                                       index, and there is no relationship trigram index"
            .into(),
        other => format!("a {other} index"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    /// A MEMBER WITH NO MARKER IS LEFT AS IT IS BY A WRITE OF PROPERTIES ITS
    /// CONSTRAINT DOES NOT NAME, ONE OR SEVERAL, AND MARKED BY A WRITE OF ONE
    /// IT NAMES (ledger L-2228, steps 3 and 4). A write is held to the
    /// constraints that name a property it sets, and enforcement marks a
    /// tuple that has no marker. So `SET a.s = .., a.t = ..` and `SET a.u =
    /// ..` both leave a member the race of L-2239 left with no marker
    /// exactly as it was, and `SET a.code = a.code` marks it. So does a
    /// write that names ANOTHER constraint of the label: `SET a.k = ..`
    /// moves `a_k`'s marker and leaves `a_code`'s member as it was. Pinned,
    /// so that it is a decision and not a discovery: a marker's repair is a
    /// verification's to make.
    #[test]
    fn a_member_with_no_marker_is_marked_only_by_a_write_its_constraint_names() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        run("UNWIND range(1, 5) AS k CREATE (:A {k: k, code: 'c' + toString(k)})");
        run("CREATE CONSTRAINT a_code FOR (a:A) REQUIRE a.code IS UNIQUE");
        run("CREATE CONSTRAINT a_k FOR (a:A) REQUIRE a.k IS UNIQUE");
        assert!(g.verify_constraint_markers().expect("verified").is_empty(), "the fixture: every member marked");
        // Member 3's marker under `a_code` is taken away.
        let key = {
            let cons = g.constraints_snapshot().expect("the constraints");
            let c = cons.iter().find(|c| c.name == "a_code").expect("declared");
            let canon = crate::constraint_key::canonical_tuple(&[&Value::Str("c3".into())]).expect("a canonical tuple");
            g.marker_key(&c.digest, &canon).expect("its marker's key")
        };
        g.store_delete_w(&g.index, &key);
        assert_eq!(g.verify_constraint_markers().expect("verified").len(), 1, "the fixture: one member with no marker");

        let ((), counters) = engram_observe::with_counters(|| run("MATCH (a:A {k: 3}) SET a.s = 's', a.t = 't'"));
        assert_eq!(counters.get("graph.props of one entity set as one write").copied(), Some(1), "{counters:?}");
        assert_eq!(
            g.verify_constraint_markers().expect("verified").len(),
            1,
            "a run that names none of the constraint's keys marked the member"
        );
        run("MATCH (a:A {k: 3}) SET a.u = 'u'");
        assert_eq!(
            g.verify_constraint_markers().expect("verified").len(),
            1,
            "a write of one property the constraint does not name marked the member"
        );
        // A write that names the OTHER constraint's key is held to that one
        // alone: `a_k`'s marker moves with the value, and `a_code`'s member
        // is left with no marker as it was.
        run("MATCH (a:A {k: 3}) SET a.k = 30");
        let problems = g.verify_constraint_markers().expect("verified");
        assert_eq!(problems.len(), 1, "a write of another constraint's key: {problems:?}");
        assert!(problems[0].starts_with("constraint `a_code`"), "{problems:?}");
        let again = engram_cypher::parse_any("MATCH (a:A {k: 4}) SET a.k = 30").expect("parse");
        assert!(crate::run_stmt(&g, &again, BTreeMap::new()).is_err(), "the moved value is not held unique");
        run("MATCH (a:A {k: 4}) SET a.k = 3");
        run("MATCH (a:A {k: 3}) SET a.k = 4");
        run("MATCH (a:A {k: 30}) SET a.k = 3");
        assert_eq!(g.verify_constraint_markers().expect("verified").len(), 1, "the value it left is free, and back");
        run("MATCH (a:A {k: 3}) SET a.code = a.code");
        assert!(
            g.verify_constraint_markers().expect("verified").is_empty(),
            "a write of the constraint's own property did not mark the member"
        );
        // And the constraint holds the member as before: its value is taken.
        let dup = engram_cypher::parse_any("MATCH (a:A {k: 4}) SET a.code = 'c3'").expect("parse");
        assert!(crate::run_stmt(&g, &dup, BTreeMap::new()).is_err(), "a duplicate of the member's value was set");
    }

    /// A VECTOR SEARCH'S CANDIDATES AND A FULLTEXT SEARCH'S DOCUMENTS ARE
    /// CHARGED TO THEIR STATEMENT (ledger L-2056's review). Each built a
    /// node for every hit or document it held — a `k` the caller chooses,
    /// times the expansion; every member of the labels a fulltext scan
    /// reads — and charged nothing: the statement held them unbounded by its
    /// share and unseen by the reclaim. Each now charges its meter, which
    /// peaks at least at the nodes it held; past its share the search is
    /// refused by name.
    #[test]
    fn a_vector_and_a_fulltext_search_charge_what_they_hold_to_their_statement() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        for q in [
            "CREATE VECTOR INDEX looks FOR (n:Person) ON (n.look)",
            "CREATE FULLTEXT INDEX bios FOR (n:Person) ON EACH [n.bio]",
            "UNWIND range(1, 3000) AS i CREATE (:Person {k: i, bio: 'rides a bike to the market every morning', \
               look: [1.0, toFloat(i)]})",
        ] {
            run(q);
        }
        let _alone = crate::stmt_memory::alone();
        let (vector, fulltext) = (crate::stmt_memory::test_meter(1), crate::stmt_memory::test_meter(1));
        let hits = crate::stmt_memory::with_meter(Some(std::sync::Arc::clone(&vector)), || {
            g.vector_query("looks", 3000, &[1.0, 0.0]).expect("the vector search answers").0.len()
        });
        let docs = crate::stmt_memory::with_meter(Some(std::sync::Arc::clone(&fulltext)), || {
            g.fulltext_query("bios", "bike", FulltextWindow::default()).expect("the fulltext search answers").len()
        });
        assert_eq!((hits, docs), (3000, 3000), "the fixture: every node is a hit");
        // A node of three short properties holds well over 200 bytes as a
        // value, and a charge is sized at each doubling of what it holds:
        // the last before 3,000 is 2,048.
        let least = 2048 * 200;
        assert!(vector.peak() >= least, "a vector search holding 3,000 nodes charged {} bytes", vector.peak());
        assert!(fulltext.peak() >= least, "a fulltext search holding 3,000 nodes charged {} bytes", fulltext.peak());
    }

    /// The node scan planner must never consult a REL-scoped range index —
    /// the scope bit CREATE used to discard. Both scopes are stored and
    /// SHOWable; only the node one reaches the planner's catalogue. Proven
    /// here because `scan_range_indexes` is the planner's feed and is not
    /// visible to integration tests.
    #[test]
    fn rel_scoped_range_indexes_never_reach_the_node_planner() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.apply_schema(&SchemaCmd::CreateRangeIndex {
            name: Some("ix_node".into()),
            if_not_exists: false,
            label: "Person".into(),
            props: vec!["name".into()],
            on_relationships: false,
        })
        .unwrap();
        g.apply_schema(&SchemaCmd::CreateRangeIndex {
            name: Some("ix_rel".into()),
            if_not_exists: false,
            label: "KNOWS".into(),
            props: vec!["since".into()],
            on_relationships: true,
        })
        .unwrap();
        let planned = g.scan_range_indexes();
        assert_eq!(planned.len(), 1, "only the node index is planned against");
        assert_eq!(planned[0].name, "ix_node");
        let (_, rows) = g.show_schema("INDEXES", None, false).unwrap();
        assert_eq!(rows.len(), 2, "both scopes stay SHOWable");
    }

    /// An index's caches are checked against the definition they were built
    /// over, not only cleared by the DDL that replaces it (remediation plan
    /// M10). A query that read `faces` before a `DROP INDEX` and a `CREATE
    /// INDEX` gave the name to another property can cache what it gathered
    /// after the DDL has run; the next query, over the new definition, must
    /// not be answered from that. Staged here by answering the old definition
    /// after the DDL, as the racing query would.
    #[test]
    fn an_index_cached_over_its_old_definition_is_not_served_for_its_new_one() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        for q in [
            "CREATE VECTOR INDEX faces FOR (n:Person) ON (n.face)",
            "CREATE VECTOR INDEX looks FOR (n:Person) ON (n.look)",
            "CREATE FULLTEXT INDEX diaries FOR (n:Person) ON EACH [n.bio, n.diary]",
            "UNWIND range(0, 3) AS i CREATE (:Person {k: i, bio: 'rides a bike', diary: 'owes money', \
               look: [1.0, toFloat(i)], face: [toFloat(i), 1.0]})",
        ] {
            run(q);
        }
        let (old_faces, old_diaries) = (g.index_def("faces").unwrap(), g.index_def("diaries").unwrap());
        for q in [
            "DROP INDEX faces",
            "CREATE VECTOR INDEX faces FOR (n:Person) ON (n.look)",
            "DROP INDEX diaries",
            "CREATE FULLTEXT INDEX diaries FOR (n:Person) ON EACH [n.bio]",
        ] {
            run(q);
        }
        // The racing queries, answering the definitions they read before.
        let over_face = g.vector_query_over("faces", old_faces, 4, &[1.0, 0.0]).unwrap().0;
        assert!(!g.fulltext_query_over("diaries", old_diaries, "money", FulltextWindow::default()).unwrap().is_empty());
        // The next ones are answered over the definitions they read.
        let over_look = g.vector_query("looks", 4, &[1.0, 0.0]).unwrap().0;
        assert_ne!(over_face, over_look, "the two properties rank the nodes alike, which proves nothing");
        assert_eq!(g.vector_query("faces", 4, &[1.0, 0.0]).unwrap().0, over_look, "`faces` is answered over `look`");
        assert!(
            g.fulltext_query("diaries", "money", FulltextWindow::default()).unwrap().is_empty(),
            "a word only a diary holds is found"
        );
    }

    /// The same for the searches built beside the security milestone (at the
    /// rebase onto its R1): `engram.vector.search`'s restricted search, and
    /// `engram.sparse.search`, answer over the definition their call held,
    /// and the next ones over the definition they read.
    #[test]
    fn a_restricted_or_sparse_search_answers_over_the_definition_its_call_held() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        for q in [
            "CREATE VECTOR INDEX faces FOR (n:Person) ON n.face WITH [n.k]",
            "CREATE VECTOR INDEX looks FOR (n:Person) ON n.look WITH [n.k]",
            "CREATE SPARSE INDEX words FOR (n:Person) ON (n.said)",
            "CREATE SPARSE INDEX heard FOR (n:Person) ON (n.heard)",
            "UNWIND range(0, 3) AS i CREATE (:Person {k: i, look: [1.0, toFloat(i)], face: [toFloat(i), 1.0], \
               said: engram.sparse([1, 2], [toFloat(i) + 1.0, 1.0]), heard: engram.sparse([1, 2], [1.0, 1.0])})",
        ] {
            run(q);
        }
        let (old_faces, old_words) = (g.index_def("faces").unwrap(), g.index_def("words").unwrap());
        for q in [
            "DROP INDEX faces",
            "CREATE VECTOR INDEX faces FOR (n:Person) ON n.look WITH [n.k]",
            "DROP INDEX words",
            "CREATE SPARSE INDEX words FOR (n:Person) ON (n.heard)",
        ] {
            run(q);
        }
        let all = crate::vector_index::VectorRestriction::default();
        let ranked = |hits: Vec<VectorHit>| hits.into_iter().map(|(id, s, _)| (id, s)).collect::<Vec<_>>();
        // The racing calls, answering the definitions they held.
        let over_face =
            ranked(g.vector_search_restricted_over("faces", old_faces, 4, &[1.0, 0.0], &all, false, false).unwrap().0);
        let over_look = ranked(g.vector_search_restricted("looks", 4, &[1.0, 0.0], &all, false, false).unwrap().0);
        assert_ne!(over_face, over_look, "the two properties rank the nodes alike, which proves nothing");
        assert_eq!(
            ranked(g.vector_search_restricted("faces", 4, &[1.0, 0.0], &all, false, false).unwrap().0),
            over_look,
            "`faces` is answered over `look`"
        );
        let q = engram_cypher::SparseValue::from_pairs(vec![(1, 1.0)]).expect("query");
        let over_said = g.sparse_search_filtered_over("words", old_words, &q, 4, false, &[]).unwrap().0;
        let over_heard = g.sparse_search_filtered("heard", &q, 4, false, &[]).unwrap().0;
        assert_ne!(over_said, over_heard, "the two properties score the nodes alike, which proves nothing");
        assert_eq!(
            g.sparse_search_filtered("words", &q, 4, false, &[]).unwrap().0,
            over_heard,
            "`words` is answered over `heard`"
        );
    }

    /// A persist writes only slots of an index's CURRENT definition (the rev
    /// 275 review): a query that held a definition since dropped and created
    /// again can cache a slot after the DDL cleared the name's, and its file
    /// would take the current index's path. Such a slot is dropped, unwritten.
    #[test]
    fn a_slot_of_a_replaced_definition_is_dropped_not_persisted() {
        let dir = std::env::temp_dir().join(format!("engram-orphan-slot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_retrieval_dir(Some(dir.clone()));
        g.set_vector_exact_max(0);
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        run("CREATE VECTOR INDEX faces FOR (n:Person) ON (n.face)");
        run("UNWIND range(0, 30) AS i CREATE (:Person {look: [1.0, toFloat(i)], face: [toFloat(i), 1.0]})");
        let old = g.index_def("faces").unwrap();
        run("DROP INDEX faces");
        run("CREATE VECTOR INDEX faces FOR (n:Person) ON (n.look)");
        // The racing query caches a slot of the old definition.
        g.vector_query_over("faces", old, 4, &[1.0, 0.0]).unwrap();
        assert!(g.vector_cache.load().keys().any(|k| k.0 == "faces"), "the old definition's slot is cached");
        assert_eq!(g.persist_retrieval_indexes().unwrap(), 0, "a slot of a replaced definition was written");
        assert!(!g.vector_cache.load().keys().any(|k| k.0 == "faces"), "the old definition's slot is dropped");
        // The current definition, once queried, is written.
        g.vector_query("faces", 4, &[1.0, 0.0]).unwrap();
        assert_eq!(g.persist_retrieval_indexes().unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An ENCRYPT drops every snapshot over the property, whatever its index
    /// (the review of #28): a slot a racing query cached for a definition
    /// since dropped is named by no declared index, and with no retrieval
    /// directory no persist ever sweeps it — it held the property's plaintext
    /// for the life of the graph.
    #[test]
    fn an_encrypt_drops_a_slot_no_declared_index_names() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_vector_exact_max(0);
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        run("CREATE VECTOR INDEX faces FOR (n:Person) ON (n.face)");
        run("UNWIND range(0, 30) AS i CREATE (:Person {face: [toFloat(i), 1.0]})");
        let old = g.index_def("faces").unwrap();
        run("DROP INDEX faces");
        g.vector_query_over("faces", old, 4, &[1.0, 0.0]).unwrap();
        assert!(g.vector_cache.load().keys().any(|k| k.0 == "faces"), "the dropped definition's slot is cached");
        g.forget_retrieval_structures("face");
        assert!(
            !g.vector_cache.load().keys().any(|k| k.0 == "faces"),
            "an ENCRYPT left a slot over `face` that no declared index names"
        );
    }

    /// The same for a property an orphan slot holds as a FILTER column (the
    /// review of #29): the slot's filter tokens are its snapshot's, not its
    /// key's, whose last field is label tokens.
    #[test]
    fn an_encrypt_drops_an_orphan_slot_whose_filter_column_it_encrypts() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_vector_exact_max(0);
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        run("CREATE VECTOR INDEX faces FOR (n:Person) ON n.face WITH [n.tag]");
        run("UNWIND range(0, 30) AS i CREATE (:Person {face: [toFloat(i), 1.0], tag: i % 3})");
        let old = g.index_def("faces").unwrap();
        run("DROP INDEX faces");
        g.vector_query_over("faces", old, 4, &[1.0, 0.0]).unwrap();
        assert!(g.vector_cache.load().keys().any(|k| k.0 == "faces"), "the dropped definition's slot is cached");
        g.forget_retrieval_structures("tag");
        assert!(
            !g.vector_cache.load().keys().any(|k| k.0 == "faces"),
            "an ENCRYPT of `tag` left an orphan slot holding it as a filter column"
        );
    }

    /// And a slot whose LABEL shares the encrypted property's number is kept
    /// (the review of #29): label and property tokens are numbered from the
    /// same start, and the key's label tokens are no property's.
    #[test]
    fn an_encrypt_keeps_a_slot_whose_label_shares_the_propertys_number() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_vector_exact_max(0);
        let run = |q: &str| {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        // The first label and the first property: one number.
        run("CREATE (:Person {secret: 1})");
        assert_eq!(
            g.token_peek("lbl:", &g.labels, "Person"),
            g.token_peek("prop:", &g.props, "secret"),
            "the test needs a label and a property of one number"
        );
        run("CREATE VECTOR INDEX faces FOR (n:Person) ON n.face");
        run("UNWIND range(0, 30) AS i CREATE (:Person {face: [toFloat(i), 1.0]})");
        g.vector_query("faces", 4, &[1.0, 0.0]).unwrap();
        assert!(g.vector_cache.load().keys().any(|k| k.0 == "faces"), "the index's slot is cached");
        g.forget_retrieval_structures("secret");
        assert!(
            g.vector_cache.load().keys().any(|k| k.0 == "faces"),
            "an index over `face` lost its slot to an ENCRYPT of `secret`, whose number its label shares"
        );
    }

    /// What the keyed digest costs a write on the unique-create profile
    /// (remediation plan M23), in one binary with the arms interleaved: a
    /// create of a fresh value under a unique constraint, on a store sealed at
    /// rest, with the graph's markers keyed as they now are, and with them
    /// held to the unkeyed digest a store that does not seal writes — the one
    /// difference between the arms being the marker's digest. Then the
    /// marker's key alone, per call. Run in release:
    ///
    /// ```text
    /// cargo test --release -p engram-graph --lib -- --ignored --nocapture unique_marker_digest_cost
    /// ```
    #[test]
    #[ignore = "a measurement: run in release with --ignored --nocapture"]
    #[allow(clippy::disallowed_methods)]
    fn unique_marker_digest_cost() {
        use std::sync::Arc;
        use std::time::Instant;
        const WRITES: i64 = 20_000;
        const ROUNDS: usize = 7;
        fn spread(mut v: Vec<f64>) -> (f64, f64, f64) {
            v.sort_by(f64::total_cmp);
            (v[v.len() / 2], v[0], v[v.len() - 1])
        }
        fn report(what: &str, unit: &str, a: Vec<f64>, b: Vec<f64>) {
            let ((am, alo, ahi), (bm, blo, bhi)) = (spread(a), spread(b));
            eprintln!(
                "[marker-digest-cost] {what}: unkeyed {am:.1} {unit} ({alo:.1}-{ahi:.1}), keyed {bm:.1} {unit} \
                 ({blo:.1}-{bhi:.1}), {:+.1} {unit}, {:+.2}%",
                bm - am,
                (bm / am - 1.0) * 100.0
            );
        }
        let rng = Arc::new(engram_crypto::SystemKeyRng::new());
        let ring = Arc::new(engram_crypto::KeyRing::new(
            Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
            Arc::new(engram_crypto::MemoryKeyTable::new()),
            rng,
            engram_crypto::KeyRingConfig::default(),
        ));
        let ar = engram_store::AtRest::new(ring, Arc::new(|| 1));
        let create = engram_cypher::parse_any("CREATE (:P {id: $id})").expect("parses");
        let ddl = engram_cypher::parse_any("CREATE CONSTRAINT p_id FOR (p:P) REQUIRE p.id IS UNIQUE").expect("parses");
        // One arm: a fresh sealed store, the constraint, and WRITES creates of
        // fresh values, each its own statement as the profile's are. ns/write.
        let arm = |keyed: bool| -> f64 {
            let g = Graph::new(Store::with_at_rest(Arc::clone(&ar)), Realm(1), Namespace(1));
            if !keyed {
                // The digest a store that does not seal keys markers by.
                let _ = g.marker_keys.keep(None, g.mark());
            }
            // One form read, as after the keying step.
            g.markers_state.store(MARKERS_KEYED, std::sync::atomic::Ordering::Release);
            crate::run_stmt(&g, &ddl, BTreeMap::new()).expect("the constraint");
            let t = Instant::now();
            for i in 0..WRITES {
                let params = BTreeMap::from([("id".to_string(), Value::Int(i))]);
                crate::run_stmt(&g, &create, params).expect("a fresh value");
            }
            let per = t.elapsed().as_nanos() as f64 / WRITES as f64;
            assert!(
                matches!(
                    crate::run_stmt(&g, &create, BTreeMap::from([("id".to_string(), Value::Int(7))])),
                    Err(crate::RunError::Graph(GraphError::ConstraintViolation(_)))
                ),
                "the arm enforced nothing"
            );
            per
        };
        // Both arms warmed once: the realm's key is provisioned on first use.
        let _ = (arm(true), arm(false));
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            a.push(arm(false));
            b.push(arm(true));
        }
        report("unique create of a fresh value, sealed store", "ns/write", a, b);

        // The key alone: what a write computes for its marker, through the
        // graph's own marker key, in each arm.
        let graph = |keyed: bool| {
            let g = Graph::new(Store::with_at_rest(Arc::clone(&ar)), Realm(1), Namespace(1));
            if !keyed {
                let _ = g.marker_keys.keep(None, g.mark());
            }
            g
        };
        let (plain, sealed) = (graph(false), graph(true));
        let (pc, sc) = (plain.con_digest("p_id").expect("digest"), sealed.con_digest("p_id").expect("digest"));
        let canons: Vec<Vec<u8>> = (0..WRITES)
            .map(|i| crate::constraint_key::canonical_tuple(&[&Value::Int(i)]).expect("encodable"))
            .collect();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let mut sink = 0u8;
        for _ in 0..ROUNDS {
            let t = Instant::now();
            for c in &canons {
                sink ^= plain.marker_key(&pc, c).expect("key")[24];
            }
            a.push(t.elapsed().as_nanos() as f64 / WRITES as f64);
            let t = Instant::now();
            for c in &canons {
                sink ^= sealed.marker_key(&sc, c).expect("key")[24];
            }
            b.push(t.elapsed().as_nanos() as f64 / WRITES as f64);
        }
        report("the marker key alone", "ns/key", a, b);
        std::hint::black_box(sink);

        // The step itself, once per graph: markers written in the clear,
        // adopted by an opt-in, and moved. In memory, so no fsync is in it.
        const MARKERS: i64 = 100_000;
        let plain = Graph::new(Store::new(), Realm(1), Namespace(1));
        crate::run_stmt(&plain, &ddl, BTreeMap::new()).expect("the constraint");
        let load = engram_cypher::parse_any(&format!("UNWIND range(1, {MARKERS}) AS i CREATE (:P {{id: i}})")).expect("parses");
        crate::run_stmt(&plain, &load, BTreeMap::new()).expect("the load");
        let mut steps = Vec::new();
        for _ in 0..3 {
            let ar = engram_store::AtRest::new(Arc::clone(ar.ring()), Arc::new(|| 1));
            ar.set_opting_in(true);
            let adopted = Store::recover_with(&plain.store.log_tail(0), Some(ar)).expect("the opt-in");
            let g = Graph::new(adopted, Realm(1), Namespace(1));
            let t = Instant::now();
            assert_eq!(g.key_constraint_markers().expect("the step"), MARKERS as usize);
            steps.push(t.elapsed().as_nanos() as f64 / MARKERS as f64);
        }
        let (m, lo, hi) = spread(steps);
        eprintln!("[marker-digest-cost] the keying step, once per graph: {m:.1} ns/marker ({lo:.1}-{hi:.1}) over {MARKERS} markers");
    }

    /// A CONSTRAINT'S POPULATION IS WALKED ONE RECORD AT A TIME, AND ENDS AT
    /// ITS STATEMENT'S STOP (ledger L-2112). A constraint's creation, the
    /// marker rebuild after a bulk load and the markers' check read every
    /// member of a label, or every relationship of a type, with all its
    /// properties into one list, with no stop read: the walk hands each
    /// member over with its record, which goes once its tuple is taken.
    /// Ten thousand nodes and as many relationships, each with a record of
    /// some kilobytes: every member is handed over once, with its tuple; and a
    /// walk whose statement is stopped as it begins ends within a look of its
    /// stop, having handed over no more than that.
    #[test]
    fn a_constraints_population_is_walked_one_record_at_a_time_and_ends_at_its_statements_stop() {
        let g = Graph::new(engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1));
        let mut params = BTreeMap::new();
        params.insert("s".to_string(), Value::Str("x".repeat(2000)));
        let stmt = engram_cypher::parse_any(
            "UNWIND range(1, 10000) AS i CREATE (a:Member {k: i, s: $s})-[:LINK {k: i, s: $s}]->(:Other)",
        )
        .expect("parse");
        crate::run_stmt(&g, &stmt, params).expect("the fixture");
        let node_def = ConstraintDef {
            kind: ConstraintKind::Unique,
            label: "Member".into(),
            props: vec!["k".into()],
            of_type: None,
            on_relationships: false,
        };
        let rel_def = ConstraintDef {
            label: "LINK".into(),
            on_relationships: true,
            ..node_def.clone()
        };
        for def in [&node_def, &rel_def] {
            let mut seen = std::collections::BTreeSet::new();
            g.for_each_in_population(def, &mut |id, props| {
                assert!(matches!(props.get("k"), Some(Value::Int(_))), "a member was handed over without its tuple");
                assert!(seen.insert(id), "a member was handed over twice");
                Ok(())
            })
            .expect("the walk");
            assert_eq!(seen.len(), 10_000, "the walk of {} handed over {} members", def.label, seen.len());
            let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let _installed = engram_cypher::cancel::install(Some(std::sync::Arc::clone(&flag)));
            let mut handed = 0usize;
            let ended = g.for_each_in_population(def, &mut |_, _| {
                handed += 1;
                flag.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            });
            assert!(matches!(ended, Err(GraphError::Cancelled)), "a stopped walk of {} ran to its end", def.label);
            assert!(handed <= POPULATION_LOOK_EVERY, "a stopped walk of {} handed over {handed} members", def.label);
        }
    }

    /// Declare a range index `name` on `label`(`prop`), a node's.
    fn declare_range(g: &Graph, name: &str, label: &str, prop: &str) {
        g.apply_schema(&SchemaCmd::CreateRangeIndex {
            name: Some(name.into()),
            if_not_exists: false,
            label: label.into(),
            props: vec![prop.into()],
            on_relationships: false,
        })
        .unwrap_or_else(|e| panic!("declaring {name}: {e}"));
    }

    /// A HINT CATALOGUE READ ACROSS AN INDEX'S DECLARATION IS NOT KEPT
    /// (L-2124's re-review). A hinted statement that found nothing kept
    /// scanned the declared indexes and then kept what it read; a `CREATE
    /// INDEX` on another worker that committed and cleared the cache between
    /// the two was undone by it, the catalogue from before the declaration
    /// kept until the next index DDL, and every hint naming the new index
    /// refused. Here the declaration lands between the scan and its keeping:
    /// the read across it serves its own statement, and the next hint naming
    /// the new index is served.
    #[test]
    fn a_hint_catalogue_read_across_an_index_declaration_is_not_kept() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let hint = |label: &str, prop: &str| {
            engram_cypher::index_hints(&format!("MATCH (n:{label}) USING INDEX n:{label}({prop}) RETURN n"))
        };
        declare_range(&g, "ix_a", "A", "p");
        CATALOGUE_RACE_HOOK.with(|h| {
            *h.borrow_mut() = Some((CatalogueRead::Hint, Box::new(|g: &Graph| declare_range(g, "ix_b", "B", "q"))))
        });
        assert_eq!(g.index_hint_unserved(&hint("A", "p"), None).expect("the lookup"), None, "the fixture: ix_a serves its hint");
        assert!(
            CATALOGUE_RACE_HOOK.with(|h| h.borrow().is_none()),
            "the premise: the declaration landed inside the catalogue's read"
        );
        assert_eq!(
            g.index_hint_unserved(&hint("B", "q"), None).expect("the lookup"),
            None,
            "a hint naming an index declared while the catalogue was read was refused: the catalogue read before the \
             declaration was kept"
        );
    }

    /// Arm the race hook for the read of `which`, to run `then` between its
    /// scan and its keeping.
    fn race(which: CatalogueRead, then: impl FnOnce(&Graph) + 'static) {
        CATALOGUE_RACE_HOOK.with(|h| *h.borrow_mut() = Some((which, Box::new(then))));
    }

    /// Whether the armed race hook ran.
    fn raced() -> bool {
        CATALOGUE_RACE_HOOK.with(|h| h.borrow().is_none())
    }

    /// The names of the range indexes the planner's catalogue holds.
    fn planned(g: &Graph) -> Vec<String> {
        g.declared_range_indexes().expect("the catalogue").iter().map(|d| d.name.clone()).collect()
    }

    /// Drop the index `name`.
    fn drop_index(g: &Graph, name: &str) {
        g.apply_schema(&SchemaCmd::DropIndex {
            name: name.into(),
            if_exists: false,
        })
        .unwrap_or_else(|e| panic!("dropping {name}: {e}"));
    }

    /// Declare a text (trigram) index `name` on `label`(`prop`).
    fn declare_text(g: &Graph, name: &str, label: &str, prop: &str) {
        g.apply_schema(&SchemaCmd::CreateTrigramIndex {
            name: name.into(),
            if_not_exists: false,
            label: label.into(),
            prop: prop.into(),
        })
        .unwrap_or_else(|e| panic!("declaring {name}: {e}"));
    }

    /// THE PLANNER'S RANGE CATALOGUE READ ACROSS AN INDEX'S DECLARATION OR
    /// DROP IS NOT KEPT (ledger L-2145). A statement that found no catalogue
    /// kept scanned the `idx:` rows and kept what it read; a `CREATE INDEX`
    /// on another worker that committed and cleared the cache between the two
    /// was undone by it, and the new index was planned by no statement until
    /// the next index DDL, as a `DROP INDEX` so landed left its definition in
    /// every plan. Here each lands between the scan and its keeping: the next
    /// statement's catalogue holds the index declared, and not the one
    /// dropped.
    #[test]
    fn the_range_catalogue_read_across_an_index_declaration_or_drop_is_not_kept() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        declare_range(&g, "ix_a", "A", "p");
        race(CatalogueRead::Range, |g: &Graph| declare_range(g, "ix_b", "B", "q"));
        assert_eq!(planned(&g), vec!["ix_a".to_string()], "the fixture: the read across the declaration");
        assert!(raced(), "the premise: the declaration landed inside the catalogue's read");
        assert_eq!(
            planned(&g),
            vec!["ix_a".to_string(), "ix_b".to_string()],
            "an index declared while the range catalogue was read is planned by no statement after it: the catalogue \
             read before the declaration was kept"
        );
        // A view given its graph's catalogue is given the one with the index.
        let view = g.as_of(g.now_ts()).expect("a view");
        assert_eq!(planned(&view), vec!["ix_a".to_string(), "ix_b".to_string()], "the view's catalogue");

        race(CatalogueRead::Range, |g: &Graph| drop_index(g, "ix_a"));
        drop_index(&g, "ix_b");
        declare_range(&g, "ix_b", "B", "q");
        assert_eq!(
            planned(&g),
            vec!["ix_a".to_string(), "ix_b".to_string()],
            "the fixture: the read across the drop"
        );
        assert!(raced(), "the premise: the drop landed inside the catalogue's read");
        assert_eq!(
            planned(&g),
            vec!["ix_b".to_string()],
            "an index dropped while the range catalogue was read is still planned by the statements after it: the \
             catalogue read before the drop was kept"
        );
    }

    /// THE PLANNER'S TRIGRAM CATALOGUE READ ACROSS AN INDEX'S DECLARATION OR
    /// DROP IS NOT KEPT (ledger L-2145), as the range catalogue's is not.
    #[test]
    fn the_trigram_catalogue_read_across_an_index_declaration_or_drop_is_not_kept() {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let texts = |g: &Graph| -> Vec<(String, String)> { g.declared_trigram_indexes().iter().cloned().collect() };
        let pair = |l: &str, p: &str| (l.to_string(), p.to_string());
        race(CatalogueRead::Trigram, |g: &Graph| declare_text(g, "tx_a", "A", "body"));
        assert!(texts(&g).is_empty(), "the fixture: the read across the declaration");
        assert!(raced(), "the premise: the declaration landed inside the catalogue's read");
        assert_eq!(
            texts(&g),
            vec![pair("A", "body")],
            "a text index declared while the trigram catalogue was read is planned by no statement after it"
        );
        assert!(g.any_trigram_index(), "the planner's gate finds the text index");
        race(CatalogueRead::Trigram, |g: &Graph| drop_index(g, "tx_a"));
        declare_text(&g, "tx_b", "B", "body");
        assert_eq!(texts(&g), vec![pair("A", "body"), pair("B", "body")], "the fixture: the read across the drop");
        assert!(raced(), "the premise: the drop landed inside the catalogue's read");
        assert_eq!(
            texts(&g),
            vec![pair("B", "body")],
            "a text index dropped while the trigram catalogue was read is still planned by the statements after it"
        );
    }
}

#[cfg(test)]
mod constraint_list_cache_tests {
    use std::sync::Arc;

    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::*;

    fn graph() -> Arc<Graph> {
        Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)))
    }

    /// The epoch of the list the graph keeps, `None` when it keeps none.
    fn kept(g: &Graph) -> Option<u64> {
        g.constraint_cache.borrow().as_ref().map(|(epoch, _)| *epoch)
    }

    /// A read of the list on another thread, as another session's write
    /// makes it: the epoch it read. A thread of the test's own, where the
    /// engine's code spawns through its runtime.
    #[allow(clippy::disallowed_methods)]
    fn read_elsewhere(g: &Arc<Graph>) -> u64 {
        let g = Arc::clone(g);
        std::thread::spawn(move || {
            g.constraints_snapshot().expect("the list");
            g.constraint_epoch_recorded()
        })
        .join()
        .expect("the reader")
    }

    /// A LIST READ BETWEEN A DECLARATION'S BUMP AND ITS COMMIT IS NOT KEPT
    /// (ledger L-2239). Kept, it was the list of every write after the
    /// commit, until the next constraint DDL: the whole of an online build's
    /// backfill enforced against the list from before the declaration.
    #[test]
    fn a_list_read_before_a_declarations_commit_is_not_kept() {
        let g = graph();
        g.constraints_snapshot().expect("the list");
        assert_eq!(kept(&g), Some(0), "the premise: a list is kept");
        let txn = g.open_txn();
        let (txn, bumped) = g.with_txn(txn, || g.bump_constraint_epoch());
        bumped.expect("the bump");
        assert_eq!(kept(&g), None, "the bump clears the kept list");
        assert_eq!(read_elsewhere(&g), 0, "the premise: read before the commit, the epoch is the old one");
        assert_eq!(
            kept(&g),
            None,
            "a list read between a declaration's bump and its commit was kept: every write after the commit finds \
             it, and is enforced against the constraints from before the declaration"
        );
        g.commit_owned(txn).expect("the commit");
        assert_eq!(kept(&g), None, "the commit leaves no list from before it");
        assert_eq!(read_elsewhere(&g), 1);
        assert_eq!(kept(&g), Some(1), "after the commit a list is kept again, the committed one");
    }

    /// A DECLARATION ROLLED BACK, or abandoned with its session, counts no
    /// longer: lists are kept again, at the epoch that stands.
    #[test]
    fn a_declaration_rolled_back_leaves_lists_kept_again() {
        let g = graph();
        let txn = g.open_txn();
        let (txn, bumped) = g.with_txn(txn, || g.bump_constraint_epoch());
        bumped.expect("the bump");
        assert_eq!(read_elsewhere(&g), 0);
        assert_eq!(kept(&g), None, "the premise: nothing is kept while the declaration is open");
        g.rollback_owned(txn);
        assert_eq!(read_elsewhere(&g), 0);
        assert_eq!(kept(&g), Some(0), "a rolled-back declaration left the graph keeping no list");
        // Dropped without a word, as a session that went away drops it.
        let txn = g.open_txn();
        let (txn, bumped) = g.with_txn(txn, || g.bump_constraint_epoch());
        bumped.expect("the bump");
        drop(txn);
        assert_eq!(read_elsewhere(&g), 0);
        assert_eq!(kept(&g), Some(0));
    }

    /// A READER WHOSE SNAPSHOT IS BEHIND A COMMITTED DECLARATION KEEPS
    /// NOTHING: a transaction opened before it, reading the list after it,
    /// reads the list from before, which no later write may find.
    #[test]
    fn a_reader_behind_a_committed_declaration_keeps_nothing() {
        let g = graph();
        // Opened, and its snapshot taken by a read, before the declaration.
        let old = g.open_txn();
        let (old, epoch) = g.with_txn(old, || g.constraint_epoch_recorded());
        assert_eq!(epoch, 0);
        let ddl = g.open_txn();
        let (ddl, bumped) = g.with_txn(ddl, || g.bump_constraint_epoch());
        bumped.expect("the bump");
        g.commit_owned(ddl).expect("the commit");
        let (old, epoch) = g.with_txn(old, || {
            g.constraints_snapshot().expect("the list");
            g.constraint_epoch_recorded()
        });
        assert_eq!(epoch, 0, "the premise: the older transaction still reads the epoch from before");
        assert_eq!(kept(&g), None, "a transaction behind a committed declaration left its list for later writes");
        g.rollback_owned(old);
        assert_eq!(read_elsewhere(&g), 1);
        assert_eq!(kept(&g), Some(1));
    }
}

#[cfg(test)]
mod constraint_markers_check_tests {
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::*;

    /// A MARKER KEPT AT THE INSTANT'S KEY (ledger L-2254, step 2), as a store
    /// written before every field was held keeps a datetime under an offset
    /// other than zero: placed by hand there and nowhere else. The member is
    /// held marked; its true duplicate is refused through it; the same
    /// instant at offset zero, another value now, takes that key, and the
    /// member is given its own marker first, so its duplicate is still
    /// refused after.
    #[test]
    fn a_marker_kept_at_the_instants_key_still_holds_its_member() {
        let g = graph();
        run(&g, "CREATE CONSTRAINT u_at FOR (u:U) REQUIRE u.at IS UNIQUE");
        run(&g, "CREATE (:U {ext: 'b', at: datetime('2026-06-01T13:00:00+01:00')})");
        let c = g.load_constraints_named().expect("the constraints").remove(0);
        let b = id_of(&g, "b");
        let Some(Value::Node { props, .. }) = g.node(b).expect("b") else {
            panic!("b is a node");
        };
        let own = g.marker_key(&c.digest, &Graph::marker_canon(&c, &props).expect("encodable")).expect("own key");
        let old = g
            .marker_key(&c.digest, &Graph::marker_instant_canon(&c, &props).expect("an instant's form"))
            .expect("old key");
        assert_ne!(own, old);
        g.store_delete_w(&g.index, &own);
        g.store_put(&g.index, &old, StoredValue::Plain(b.to_be_bytes().to_vec())).expect("the old marker");
        assert!(g.verify_constraint_markers().expect("fsck").is_empty(), "the old form holds b");
        let refused = |src: &str| {
            let s = engram_cypher::parse_any(src).expect("parses");
            crate::run_stmt(&g, &s, BTreeMap::new()).expect_err(src).to_string()
        };
        let dup = "CREATE (:U {ext: 'c', at: datetime('2026-06-01T13:00:00+01:00')})";
        assert!(refused(dup).contains("already exists"), "b's duplicate through the old form");
        run(&g, "CREATE (:U {ext: 'd', at: datetime('2026-06-01T12:00:00Z')})");
        let d = id_of(&g, "d");
        assert_eq!(marker_owner(g.store.get(&g.index, &old)), Some(d), "d took the instant's key");
        assert_eq!(marker_owner(g.store.get(&g.index, &own)), Some(b), "b was given its own first");
        assert!(refused(dup).contains("already exists"), "b's duplicate through its own key");
        assert!(g.verify_constraint_markers().expect("fsck").is_empty());
        assert_eq!(run(&g, "MATCH (u:U) RETURN count(u)"), vec![vec![Value::Int(2)]]);
    }

    /// THE KEYING STEP TAKES A MARKER IN THE INSTANT'S FORM (ledger L-2254,
    /// step 2): a directory written in the clear before every field was held
    /// keeps a datetime under an offset by its instant, under the unkeyed
    /// digest. Given that row, the step marks its owner under the key the
    /// value has now; taken for a stale row, it was deleted and its owner
    /// left unmarked.
    #[test]
    fn the_keying_step_moves_a_marker_kept_in_the_instants_form() {
        let g = graph();
        run(&g, "CREATE CONSTRAINT u_at FOR (u:U) REQUIRE u.at IS UNIQUE");
        run(&g, "CREATE (:U {ext: 'b', at: datetime('2026-06-01T13:00:00+01:00')})");
        let c = g.load_constraints_named().expect("the constraints").remove(0);
        let b = id_of(&g, "b");
        let Some(Value::Node { props, .. }) = g.node(b).expect("b") else {
            panic!("b is a node");
        };
        let own = g.marker_key(&c.digest, &Graph::marker_canon(&c, &props).expect("encodable")).expect("own key");
        let unkeyed = crate::constraint_key::constraint_digest(&c.name);
        let old = crate::constraint_key::marker_body(&unkeyed, &Graph::marker_instant_canon(&c, &props).expect("an instant's form"));
        assert_ne!(own, old);
        g.store_delete_w(&g.index, &own);
        g.store_put(&g.index, &old, StoredValue::Plain(b.to_be_bytes().to_vec())).expect("the old marker");
        let epoch = g.constraint_epoch_recorded();
        let (moved, deleted) = g
            .in_own_txn(|| g.key_marker_batch(&c, std::slice::from_ref(&old), epoch))
            .expect("the batch")
            .expect("the constraint list unchanged");
        assert_eq!((moved, deleted), (1, 1));
        assert_eq!(marker_owner(g.store.get(&g.index, &own)), Some(b), "b is marked under its value's key");
        assert!(g.store.get(&g.index, &old).is_none(), "and the old row is gone");
        assert!(g.verify_constraint_markers().expect("fsck").is_empty());
        let s = engram_cypher::parse_any("CREATE (:U {ext: 'c', at: datetime('2026-06-01T13:00:00+01:00')})").expect("parses");
        assert!(crate::run_stmt(&g, &s, BTreeMap::new()).is_err(), "b's duplicate is refused");
    }

    fn graph() -> Graph {
        Graph::new(Store::new(), Realm(1), Namespace(1))
    }

    fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
        let s = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        crate::run_stmt(g, &s, BTreeMap::new())
            .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
            .rows
    }

    fn id_of(g: &Graph, ext: &str) -> u64 {
        match run(g, &format!("MATCH (u:U {{ext: '{ext}'}}) RETURN id(u) ORDER BY id(u) LIMIT 1"))[0][0] {
            Value::Int(i) => i as u64,
            ref other => panic!("not an id: {other:?}"),
        }
    }

    /// The key of the marker `ext`'s tuple owes under the graph's one
    /// constraint.
    fn marker_of(g: &Graph, ext: &str) -> Vec<u8> {
        let c = g.load_constraints_named().expect("the constraints").remove(0);
        let props = BTreeMap::from([("ext".to_string(), Value::Str(ext.into()))]);
        let canon = Graph::marker_canon(&c, &props).expect("an encodable tuple");
        g.marker_key(&c.digest, &canon).expect("the marker's key")
    }

    /// A STORE WHOSE MARKERS ARE WHOLE COUNTS NOTHING, AND ONE WHOSE ARE NOT
    /// IS COUNTED BY WHAT IS WRONG (ledger L-2245). Each fault is made by
    /// hand, as the race of ledger L-2239 and what followed it would leave
    /// them: a member with no marker; that member and a second one written
    /// since with its tuple, the marker the second's; and a marker naming
    /// an owner that is gone.
    #[test]
    fn a_check_counts_unmarked_shared_and_mismatched_members_by_constraint() {
        let g = graph();
        run(&g, "CREATE CONSTRAINT u_ext FOR (u:U) REQUIRE u.ext IS UNIQUE");
        run(&g, "UNWIND ['a', 'b', 'c', 'd'] AS e CREATE (:U {ext: e})");
        run(&g, "CREATE (:U {other: 1})");
        let whole = g.check_constraint_markers().expect("a check");
        assert_eq!(whole.len(), 1, "{whole:?}");
        assert_eq!(
            (whole[0].constraint.as_str(), whole[0].state, whole[0].members, whole[0].no_marker_owed),
            ("u_ext", MarkersState::Checked, 5, 1)
        );
        assert_eq!((whole[0].unmarked, whole[0].shared, whole[0].mismatched), (0, 0, 0), "{whole:?}");
        assert!(whole[0].sample.is_empty());
        assert!(g.verify_constraint_markers().expect("fsck").is_empty());

        // `a` loses its marker: unmarked.
        let (a, b) = (id_of(&g, "a"), id_of(&g, "b"));
        g.store_delete_w(&g.index, &marker_of(&g, "a"));
        // `b` loses its marker and a second `b` is written, which nothing
        // stops and whose marker is its own: the first shares its tuple.
        g.store_delete_w(&g.index, &marker_of(&g, "b"));
        run(&g, "CREATE (:U {ext: 'b'})");
        // `c`'s marker names an owner that is not there.
        let c = id_of(&g, "c");
        g.store_put(&g.index, &marker_of(&g, "c"), StoredValue::Plain(u64::MAX.to_be_bytes().to_vec()))
            .expect("the marker written over");

        let found = g.check_constraint_markers().expect("a check");
        assert_eq!(found[0].members, 6);
        assert_eq!((found[0].unmarked, found[0].shared, found[0].mismatched), (1, 1, 1), "{found:?}");
        let mut sample = found[0].sample.clone();
        sample.sort_unstable();
        let mut want = vec![a, b, c];
        want.sort_unstable();
        assert_eq!(sample, want, "the members counted are the ones named");
        // The older check says two of the three, and passes the pair over.
        assert_eq!(g.verify_constraint_markers().expect("fsck").len(), 2);
    }

    /// A constraint of another kind is not a marker's, and is not listed.
    #[test]
    fn a_constraint_that_owes_no_marker_is_not_listed() {
        let g = graph();
        run(&g, "CREATE CONSTRAINT u_name FOR (u:U) REQUIRE u.name IS NOT NULL");
        run(&g, "CREATE (:U {name: 'n'})");
        assert!(g.check_constraint_markers().expect("a check").is_empty());
    }
}
