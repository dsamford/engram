//! The columns of `SHOW INDEXES` and `SHOW CONSTRAINTS`: Neo4j 5.26's, in its
//! order, every one of them. Which of them a `SHOW` without a `YIELD` answers is
//! the parser's to say (`engram_cypher`'s `clause/catalogue.rs`).
//!
//! WHAT ISN'T KNOWN IS NULL: an index has no number here (`id`), and when one was
//! last read, how often and since when is not counted.
//!
//! `createStatement` is a statement that makes the same rule again: run on an
//! empty graph of this server it declares one that is equal in every setting. It
//! is made of what the row beside it says, so a session that is not shown the row
//! is not told by it either. Null where no statement makes the rule again.

use engram_cypher::Value;
use engram_cypher::stmt::ConstraintKind;

use crate::schema::{ConstraintDef, IndexDef, Scoring, SparseConfig, VectorConfig};

/// Every column of `SHOW INDEXES`.
pub(crate) const OF_INDEXES: [&str; 16] = [
    "id",
    "name",
    "state",
    "populationPercent",
    "type",
    "entityType",
    "labelsOrTypes",
    "properties",
    "indexProvider",
    "owningConstraint",
    "lastRead",
    "readCount",
    "trackedSince",
    "options",
    "failureMessage",
    "createStatement",
];

/// Every column of `SHOW CONSTRAINTS`.
pub(crate) const OF_CONSTRAINTS: [&str; 10] = [
    "id",
    "name",
    "type",
    "entityType",
    "labelsOrTypes",
    "properties",
    "ownedIndex",
    "propertyType",
    "options",
    "createStatement",
];

/// An index as the listing has it.
pub(crate) struct ListedIndex {
    pub(crate) name: String,
    /// Its type's name.
    pub(crate) kind: &'static str,
    pub(crate) on_relationships: bool,
    pub(crate) labels: Vec<String>,
    pub(crate) props: Vec<String>,
    /// Its constraint still marks its population.
    pub(crate) building: bool,
    /// `{indexProvider, indexConfig}`.
    pub(crate) options: Value,
    /// The constraint whose own index it is.
    pub(crate) owner: Option<String>,
    pub(crate) create: Option<String>,
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn texts(of: Vec<String>) -> Value {
    Value::List(of.into_iter().map(Value::Str).collect::<Vec<_>>().into())
}

fn or_null(s: Option<String>) -> Value {
    s.map_or(Value::Null, Value::Str)
}

fn entity(on_relationships: bool) -> Value {
    text(if on_relationships { "RELATIONSHIP" } else { "NODE" })
}

impl ListedIndex {
    /// Its row, under [`OF_INDEXES`].
    pub(crate) fn row(self) -> Vec<Value> {
        let provider = match &self.options {
            Value::Map(m) => m.get("indexProvider").cloned().unwrap_or(Value::Null),
            _ => Value::Null,
        };
        vec![
            Value::Null,
            Value::Str(self.name),
            // Population is synchronous: a stored index is a usable one. One
            // whose constraint still marks its population is populating.
            text(if self.building { "POPULATING" } else { "ONLINE" }),
            Value::Float(if self.building { 0.0 } else { 100.0 }),
            text(self.kind),
            entity(self.on_relationships),
            texts(self.labels),
            texts(self.props),
            provider,
            or_null(self.owner),
            Value::Null,
            Value::Null,
            Value::Null,
            self.options,
            // An index that can't be built is refused and not declared: none
            // that is listed has failed.
            text(""),
            or_null(self.create),
        ]
    }
}

/// Whether `def` is of the kind `asked` names, a `SHOW`'s before `CONSTRAINTS`
/// (`engram_cypher`'s `clause/show_kinds.rs`). A kind nobody knows is nobody's.
pub(crate) fn is_of_kind(def: &ConstraintDef, asked: &str) -> bool {
    let (of, what) = asked.split_once(' ').unwrap_or(("", asked));
    let its_entity = match of {
        "" => true,
        "NODE" => !def.on_relationships,
        "RELATIONSHIP" => def.on_relationships,
        _ => false,
    };
    its_entity
        && match def.kind {
            ConstraintKind::Unique => what == "UNIQUENESS",
            ConstraintKind::NodeKey => what == "KEY",
            ConstraintKind::NotNull => what == "EXISTENCE",
            ConstraintKind::Typed => what == "TYPE",
        }
}

/// The row of the constraint `name`, under [`OF_CONSTRAINTS`]. `kind`: its type's
/// name; `options`: of the index it owns, null for one that owns none.
pub(crate) fn constraint_row(name: String, def: ConstraintDef, kind: &'static str, options: Value) -> Vec<Value> {
    let create = create_constraint(&name, &def);
    let owned = if matches!(options, Value::Null) { Value::Null } else { text(&name) };
    vec![
        Value::Null,
        Value::Str(name),
        text(kind),
        entity(def.on_relationships),
        texts(vec![def.label]),
        texts(def.props),
        owned,
        crate::property_types::listed(def.of_type.as_ref()),
        options,
        or_null(create),
    ]
}

/// A name as a statement writes one, whatever it holds.
fn ticked(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// A text as a statement writes one.
fn quoted(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// What a rule is over, as its `FOR` names it, and the variable it gives.
fn over(on_relationships: bool, labels: &[String]) -> (&'static str, String) {
    let names: Vec<String> = labels.iter().map(|l| ticked(l)).collect();
    let names = names.join("|");
    if on_relationships { ("r", format!("()-[r:{names}]-()")) } else { ("n", format!("(n:{names})")) }
}

/// The properties `props` of `var`, with commas between them.
fn of(var: &str, props: &[String]) -> String {
    props.iter().map(|p| format!("{var}.{}", ticked(p))).collect::<Vec<_>>().join(", ")
}

/// ` OPTIONS {…}` with the settings `config`, each by its name and as written.
fn options(config: &[(&str, String)], provider: &str) -> String {
    let config: Vec<String> = config.iter().map(|(k, v)| format!("`{k}`: {v}")).collect();
    format!(" OPTIONS {{indexConfig: {{{}}}, indexProvider: '{provider}'}}", config.join(", "))
}

/// ` WITH [n.a, …]`, the properties a search may filter on, where there are any.
fn with(var: &str, filters: &[String]) -> String {
    if filters.is_empty() { String::new() } else { format!(" WITH [{}]", of(var, filters)) }
}

/// A factor held in hundredths, as an option gives it.
fn factor(hundredths: u32) -> String {
    format!("{:?}", f64::from(hundredths) / 100.0)
}

/// The statement that makes the index `name` again. `by_default`: how a full-text
/// index declared now would score. One that scores another way is made by no
/// statement, since none names a scoring.
pub(crate) fn create_index(name: &str, def: &IndexDef, by_default: Scoring) -> Option<String> {
    let name = ticked(name);
    Some(match def {
        IndexDef::Range { label, props, on_relationships } => {
            let (var, target) = over(*on_relationships, std::slice::from_ref(label));
            format!("CREATE RANGE INDEX {name} FOR {target} ON ({})", of(var, props))
        }
        IndexDef::Trigram { label, prop } => {
            let (var, target) = over(false, std::slice::from_ref(label));
            format!("CREATE TEXT INDEX {name} FOR {target} ON ({})", of(var, std::slice::from_ref(prop)))
        }
        IndexDef::Point { label, prop } => {
            let (var, target) = over(false, std::slice::from_ref(label));
            format!("CREATE POINT INDEX {name} FOR {target} ON ({})", of(var, std::slice::from_ref(prop)))
        }
        IndexDef::Fulltext { labels, props, scoring, analyzer, on_relationships } => {
            // Over relationships there is one scoring.
            if !on_relationships && *scoring != by_default {
                return None;
            }
            let (var, target) = over(*on_relationships, labels);
            let config = [
                ("fulltext.analyzer", quoted(analyzer.name())),
                ("fulltext.eventually_consistent", "false".to_string()),
            ];
            format!(
                "CREATE FULLTEXT INDEX {name} FOR {target} ON EACH [{}]{}",
                of(var, props),
                options(&config, "fulltext-1.0")
            )
        }
        IndexDef::Vector { labels, prop, config } => {
            let (var, target) = over(config.on_relationships, labels);
            format!(
                "CREATE VECTOR INDEX {name} FOR {target} ON ({}){}{}",
                of(var, std::slice::from_ref(prop)),
                with(var, &config.filter_props),
                options(&vector_settings(config), "vector-2.0")
            )
        }
        IndexDef::Sparse { label, prop, config } => {
            let (var, target) = over(false, std::slice::from_ref(label));
            format!(
                "CREATE SPARSE INDEX {name} FOR {target} ON ({}){}{}",
                of(var, std::slice::from_ref(prop)),
                with(var, &config.filter_props),
                options(&sparse_settings(config), "engram-sparse-1.0")
            )
        }
    })
}

/// What the statement that made a vector index set, and its similarity. A setting
/// it left out is left out again: it is what the server gives such an index.
fn vector_settings(config: &VectorConfig) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(n) = config.dimensions {
        out.push(("vector.dimensions", n.to_string()));
    }
    out.push(("vector.similarity_function", quoted(config.similarity.as_str())));
    if let Some(on) = config.quantization {
        out.push(("vector.quantization.enabled", on.to_string()));
    }
    if let Some(codes) = config.quantization_type {
        out.push(("vector.quantization.type", quoted(codes.as_str())));
    }
    if let Some(p) = config.expansion_pct {
        out.push(("vector.default_search_expansion_factor", factor(p)));
    }
    if let Some(n) = config.hnsw_m {
        out.push(("vector.hnsw.m", n.to_string()));
    }
    if let Some(n) = config.hnsw_ef_construction {
        out.push(("vector.hnsw.ef_construction", n.to_string()));
    }
    if let Some(space) = &config.space {
        out.push(("engram.space", quoted(space)));
    }
    out
}

/// The same of a sparse index.
fn sparse_settings(config: &SparseConfig) -> Vec<(&'static str, String)> {
    let mut out = vec![("sparse.quantization.enabled", config.quantized.to_string())];
    if let Some(p) = config.expansion_pct {
        out.push(("sparse.default_search_expansion_factor", factor(p)));
    }
    out
}

/// The statement that makes the constraint `name` again; an index it owns comes
/// with it.
pub(crate) fn create_constraint(name: &str, def: &ConstraintDef) -> Option<String> {
    let asks = match (def.kind, &def.of_type) {
        (ConstraintKind::Unique, _) => "UNIQUE".to_string(),
        (ConstraintKind::NodeKey, _) if def.on_relationships => "RELATIONSHIP KEY".to_string(),
        (ConstraintKind::NodeKey, _) => "NODE KEY".to_string(),
        // Of two properties: the row of a type a later version knows, which
        // is no statement's of this one.
        (ConstraintKind::NotNull, _) if def.props.len() != 1 => return None,
        (ConstraintKind::NotNull, _) => "NOT NULL".to_string(),
        (ConstraintKind::Typed, asked) => format!(":: {}", asked.as_ref()?.text()),
    };
    let (var, target) = over(def.on_relationships, std::slice::from_ref(&def.label));
    Some(format!("CREATE CONSTRAINT {} FOR {target} REQUIRE ({}) IS {asks}", ticked(name), of(var, &def.props)))
}
