//! The `engram.algo.*` procedure surface.
//!
//! # The namespace, and why not `gds.*`
//!
//! `gds.*` names promise a graph catalogue — `gds.graph.project`, named
//! graphs, `gds.graph.drop` — which this engine deliberately does not have: a
//! projection here is built from a config map and thrown away. One built from
//! ROWS by `engram.algo.project` is thrown away too, when the statement that
//! built it ends — it has a name only so the same statement can read it back,
//! and nothing outlives the statement. Squatting the
//! namespace while diverging on semantics is worse than a distinct name, so
//! these live under `engram.*`, which is already reserved and already occupied
//! by `engram.checkpoint`.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_observe::{counted, sometimes};

use super::astar::Coordinates;
use super::calls::made_bytes;
use super::kept::{EARLIER, as_of_value};
use super::modes::{AlgoConfig, AlgoResult, AlgoValues, Mode, distribution};
use super::pairs::{self, PairConfig};
use super::run::{Algorithm, mode_of};
use super::{ProjectionKey, Refusal, kernels, knn};
use crate::cancel::{check, every};
use crate::scoped_exec::ScopedExec;
use crate::stmt_memory::Charge;
use crate::{Dir, Graph};

/// A test's step, run once where a race lands (none in a build that serves).
pub type AlgoPublishRaceHook = Box<dyn FnOnce(&Graph)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static PUBLISH_RACE_HOOK: std::cell::RefCell<Option<AlgoPublishRaceHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, where the next `mutate` has computed its
/// result and not yet taken the cache's lock to publish it: where an
/// `ENCRYPT` of a property the result was computed from, or another
/// session's `mutate` under its key, lands unseen. Only in a build with the
/// `race-hooks-for-test` feature — this crate's tests and the simulation: a
/// build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_algo_publish_race_hook_for_test(hook: Option<AlgoPublishRaceHook>) {
    PUBLISH_RACE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_publish_race_hook() -> Option<AlgoPublishRaceHook> {
    PUBLISH_RACE_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_publish_race_hook() -> Option<AlgoPublishRaceHook> {
    None
}

/// The configuration keys an algorithm accepts that name no property: labels,
/// relationship types, numbers, a cache key, a projection handle.
const NAMES_NO_PROPERTY: &[&str] = &[
    "nodeLabels",
    "relationshipTypes",
    "orientation",
    "maxIterations",
    "tolerance",
    "dampingFactor",
    "resolution",
    "sourceNode",
    "targetNode",
    "k",
    "mutateKey",
    "keep",
    "writeBatchSize",
    "concurrency",
    "graphalytics",
    "projection",
    "samplingSize",
    "samplingSeed",
    "similarityMetric",
    "topK",
    "bottomK",
    "topN",
    "bottomN",
    "similarityCutoff",
    "degreeCutoff",
    "upperDegreeCutoff",
    "sampleRate",
    "deltaThreshold",
    "randomJoins",
    "randomSeed",
    "writeRelationshipType",
];

/// Every configuration key an algorithm accepts: those above, and those the
/// catalogue declares name a property. There is no third list, so a key is
/// accepted only once it is said which of the two it is, and one that names a
/// property is held to the session by where it stands (`access::hold_call`).
fn accepted_keys() -> impl Iterator<Item = &'static str> {
    NAMES_NO_PROPERTY.iter().chain(engram_proc::ALGO_PROPERTY_KEYS).copied()
}

/// A key that means something to one procedure alone, given to another: it
/// would change nothing there and look as if it had.
fn refuse_keys_of_another(name: &str, cfg: &AlgoConfig) -> Result<(), String> {
    if cfg.keep && !name.ends_with(".mutate") {
        return Err(format!("`keep` is `mutate`'s: `{name}` publishes no result that could stay"));
    }
    if cfg.sampling_size.is_none() && cfg.sampling_seed.is_some() {
        return Err("`samplingSeed` says which sources are drawn, and `samplingSize` how many: it is lacking".into());
    }
    if cfg.sampling_size.is_some() && !name.starts_with("engram.algo.betweenness.") {
        return Err(format!("`samplingSize` is engram.algo.betweenness's; `{name}` draws no sources"));
    }
    if cfg.coordinates.is_some() && name != "engram.algo.astar.stream" {
        return Err(format!(
            "`latitudeProperty`, `longitudeProperty` and `pointProperty` are engram.algo.astar.stream's; `{name}` \
             reads no node's place"
        ));
    }
    Ok(())
}

/// The whole number under `key`, if there is one: an integer, or a float with
/// nothing after its point, which is how a client without integers sends one.
pub(super) fn whole(key: &str, v: Option<&Value>) -> Result<Option<i64>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(i)) => Ok(Some(*i)),
        Some(Value::Float(f)) if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_992.0 => Ok(Some(*f as i64)),
        Some(other) => Err(format!("`{key}` must be a whole number, got {other:?}")),
    }
}

/// Parse a configuration map.
///
/// **AN UNKNOWN KEY IS AN ERROR, WITH A SUGGESTION.** A misspelled `tolerance`
/// that is silently ignored is a wrong answer that looks right — the algorithm
/// runs to a different convergence than the one asked for and says nothing.
/// This is "refuse rather than guess" applied to configuration.
pub(crate) fn parse_config(v: Option<&Value>) -> Result<AlgoConfig, String> {
    let mut cfg = AlgoConfig::default();
    let Some(Value::Map(m)) = v else {
        if v.is_none() || matches!(v, Some(Value::Null)) {
            return Ok(cfg);
        }
        return Err("the configuration must be a map".into());
    };
    for k in m.keys() {
        if !accepted_keys().any(|key| key == k.as_str()) {
            if let Some(why) = pairs::not_offered(k) {
                return Err(why);
            }
            let hint = nearest(k);
            return Err(match hint {
                Some(h) => format!("unknown config key `{k}`; did you mean `{h}`?"),
                None => format!(
                    "unknown config key `{k}`; accepted keys are {}",
                    accepted_keys().collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }
    let strs = |key: &str| -> Result<Vec<String>, String> {
        match m.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::List(items)) => items
                .iter()
                .map(|i| match i {
                    Value::Str(s) => Ok(s.clone()),
                    other => Err(format!("`{key}` must be a list of strings, got {other:?}")),
                })
                .collect(),
            Some(Value::Str(s)) => Ok(vec![s.clone()]),
            Some(other) => Err(format!("`{key}` must be a list of strings, got {other:?}")),
        }
    };
    let num = |key: &str| -> Result<Option<f64>, String> {
        match m.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Int(i)) => Ok(Some(*i as f64)),
            Some(Value::Float(f)) => Ok(Some(*f)),
            Some(other) => Err(format!("`{key}` must be a number, got {other:?}")),
        }
    };
    let text = |key: &str| -> Result<Option<String>, String> {
        match m.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Str(s)) => Ok(Some(s.clone())),
            Some(other) => Err(format!("`{key}` must be a string, got {other:?}")),
        }
    };

    cfg.projection = ProjectionKey {
        labels: strs("nodeLabels")?,
        types: strs("relationshipTypes")?,
        dir: match text("orientation")?.as_deref() {
            None | Some("NATURAL") => Dir::Out,
            Some("REVERSE") => Dir::In,
            Some("UNDIRECTED") => Dir::Both,
            Some(other) => {
                return Err(format!(
                    "`orientation` must be NATURAL, REVERSE or UNDIRECTED, got `{other}`"
                ));
            }
        },
        weight: text("relationshipWeightProperty")?,
    };
    // A ROW-BUILT projection already fixed its vertices, edges, weights and
    // orientation; naming it beside any of those would be two answers to one
    // question, and choosing one silently would be a wrong answer that looks
    // right.
    cfg.named = text("projection")?;
    if cfg.named.is_some()
        && (!cfg.projection.labels.is_empty()
            || !cfg.projection.types.is_empty()
            || cfg.projection.weight.is_some()
            || m.contains_key("orientation"))
    {
        return Err(
            "`projection` names a graph engram.algo.project built, which already fixed its \
             nodes, edges, weights and orientation; it cannot be combined with `nodeLabels`, \
             `relationshipTypes`, `relationshipWeightProperty` or `orientation`"
                .into(),
        );
    }
    // LDBC Graphalytics semantics — see `AlgoConfig::graphalytics`.
    if let Some(Value::Bool(b)) = m.get("graphalytics") {
        cfg.graphalytics = *b;
    }
    if let Some(n) = num("maxIterations")? {
        cfg.max_iterations = n.max(1.0) as u32;
    }
    if let Some(n) = num("tolerance")? {
        cfg.tolerance = n;
    }
    if let Some(n) = num("dampingFactor")? {
        if !(0.0..1.0).contains(&n) {
            return Err(format!("`dampingFactor` must be in [0, 1), got {n}"));
        }
        cfg.damping = n;
    }
    if let Some(n) = num("resolution")? {
        cfg.resolution = n;
    }
    // An id is taken as it stands: past 2^53 a float is some other node's.
    cfg.source = whole("sourceNode", m.get("sourceNode"))?;
    cfg.target = whole("targetNode", m.get("targetNode"))?;
    if let Some(n) = num("k")? {
        if n < 1.0 {
            return Err(format!("`k` must be at least 1, got {n}"));
        }
        cfg.k = n as usize;
    }
    if let Some(n) = whole("samplingSize", m.get("samplingSize"))? {
        if n < 1 {
            return Err(format!("`samplingSize` must be at least 1, got {n}"));
        }
        cfg.sampling_size = Some(n as usize);
    }
    cfg.sampling_seed = whole("samplingSeed", m.get("samplingSeed"))?;
    cfg.coordinates =
        Coordinates::named(text("latitudeProperty")?, text("longitudeProperty")?, text("pointProperty")?)?;
    cfg.pairs = PairConfig::parse(m)?;
    cfg.node_properties = knn::parse(m)?;
    if let Some(n) = num("writeBatchSize")? {
        cfg.write_batch_size = (n.max(1.0)) as usize;
    }
    if let Some(n) = num("concurrency")? {
        if n < 1.0 {
            return Err(format!("`concurrency` must be at least 1, got {n}"));
        }
        cfg.concurrency = Some(n as usize);
    }
    cfg.mutate_key = text("mutateKey")?;
    cfg.keep = match m.get("keep") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(keep)) => *keep,
        Some(_) => return Err("`keep` must be true or false".into()),
    };
    cfg.write_property = text("writeProperty")?;
    Ok(cfg)
}

/// The accepted key closest to `k`, by edit distance.
fn nearest(k: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for cand in accepted_keys() {
        let d = edit_distance(k, cand);
        if d <= 3 && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, c)| c)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let sub = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            cur[j] = sub.min(prev[j] + 1).min(cur[j - 1] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Split `engram.algo.<algorithm>.<mode>` into its parts.
#[must_use]
pub(crate) fn split_name(name: &str) -> Option<(Algorithm, Mode)> {
    let rest = name.strip_prefix("engram.algo.")?;
    let (alg, mode) = rest.rsplit_once('.')?;
    let mode = mode_of(mode)?;
    let alg = match alg {
        "pagerank" => Algorithm::PageRank,
        "wcc" => Algorithm::Wcc,
        "degree" => Algorithm::Degree,
        "bfs" => Algorithm::Bfs,
        "sssp" => Algorithm::Sssp,
        "trianglecount" => Algorithm::TriangleCount,
        "localclusteringcoefficient" => Algorithm::LocalClustering,
        "labelpropagation" => Algorithm::LabelPropagation,
        "louvain" => Algorithm::Louvain,
        "betweenness" => Algorithm::Betweenness,
        "scc" => Algorithm::Scc,
        "closeness" => Algorithm::Closeness,
        "articlerank" => Algorithm::ArticleRank,
        "eigenvector" => Algorithm::Eigenvector,
        "nodesimilarity" => Algorithm::NodeSimilarity,
        "knn" => Algorithm::Knn,
        _ => return None,
    };
    Some((alg, mode))
}

/// One produced row, as `(field, value)` pairs.
pub(crate) type Row = Vec<(&'static str, Value)>;

/// The one row `mutate` answers of a result that is a value a node.
fn values_receipt(key: String, nodes: i64, iterations: u32, converged: bool, as_of: u64) -> Row {
    vec![
        ("mutateKey", Value::Str(key)),
        ("nodeCount", Value::Int(nodes)),
        ("iterations", Value::Int(i64::from(iterations))),
        ("converged", Value::Bool(converged)),
        ("asOf", Value::Int(as_of as i64)),
    ]
}

/// Why an algorithm procedure call failed: its call was wrong, or the write
/// choke point refused its write-back (remediation plan H3) — which the
/// client hears as `Forbidden`, naming the property or label, as it would
/// from a `SET`.
#[derive(Debug)]
pub(crate) enum CallError {
    /// The configuration, the request or the run.
    Semantic(String),
    /// The write-back, refused by the statement's scope.
    Forbidden(String),
    /// A relationship `write` could not make, as the write path refused it.
    Write(crate::GraphError),
    /// The run held more than its statement's share of what the server
    /// allows statements while it is short of memory.
    StatementMemory {
        /// What the statement held, in MB.
        held_mb: u64,
    },
}

impl From<String> for CallError {
    fn from(m: String) -> Self {
        CallError::Semantic(m)
    }
}

impl From<&str> for CallError {
    fn from(m: &str) -> Self {
        CallError::Semantic(m.to_string())
    }
}

impl Graph {
    /// Run an algorithm procedure and produce its rows, charged to `held` as
    /// they grow: the caller lets go of it with them.
    pub(crate) fn algo_procedure(
        &self,
        name: &str,
        config: Option<&Value>,
        // Whether the statement's `YIELD` actually names the `node` column.
        // A stream row carried the whole node whether or not anyone asked for
        // it — see [`Graph::algo_stream_rows`].
        wants_node: bool,
        held: &mut Charge,
    ) -> Result<Vec<Row>, CallError> {
        if name == "engram.algo.result.list" {
            return self.algo_result_list();
        }
        if name == "engram.algo.project" {
            return self.algo_project(config);
        }
        let cfg = parse_config(config)?;
        refuse_keys_of_another(name, &cfg)?;
        pairs::refuse_keys(name, config)?;
        if name == "engram.algo.astar.stream" {
            return self.algo_astar(&cfg);
        }
        if name == "engram.algo.result.drop" {
            let key = cfg
                .mutate_key
                .ok_or("`engram.algo.result.drop` needs a `mutateKey`")?;
            // A result the session would not be streamed is answered as one
            // not cached, and left in place: dropped, `dropped` would say it
            // existed (as `result.stream` below).
            let mut cache = self.results()?;
            let dropped = cache.source(&key).is_some() && !self.withholds(&cache, &key);
            if dropped {
                self.let_go_of_kept(&mut cache, &key)?;
                cache.drop_key(&key);
            }
            drop(cache);
            return Ok(vec![vec![
                ("mutateKey", Value::Str(key)),
                ("dropped", Value::Bool(dropped)),
            ]]);
        }
        if name == "engram.algo.kshortestpaths.stream" {
            return self.algo_k_shortest_paths(&cfg);
        }
        let of_pairs = name == "engram.algo.result.pairs";
        if of_pairs || name == "engram.algo.result.stream" {
            let key = cfg
                .mutate_key
                .ok_or_else(|| format!("`{name}` needs a `mutateKey`"))?;
            // AN ERROR, NOT AN EMPTY ANSWER. A result that was evicted for
            // budget, or never published, must not read as "the algorithm
            // found nothing" — those are different facts and only one of
            // them is about the graph.
            let missing = || -> CallError {
                format!(
                    "no cached result under `{key}`. It was never published, or it was dropped, or it is gone: a \
                     result is held in memory, and goes when the graph's results together pass {} bytes (raise \
                     ENGRAM_ALGO_CACHE_BYTES), when the server lets go of a graph nobody uses, and when it stops, \
                     unless its `mutate` said `keep: true`. Run the algorithm again.",
                    self.algo_cache_bytes()
                )
                .into()
            };
            // Read from its file where it was kept and is not in memory: then
            // the statement is charged for it until its rows are made.
            let Some((result, _read)) = self.result_under(&key)? else {
                return Err(missing());
            };
            // Cached for the graph, so perhaps computed by a session that
            // could read what this one may not (remediation plan M10). One
            // withheld from it is answered as one not cached: refused by
            // name, a guessed key confirmed that a result exists, as a hidden
            // index refused as forbidden confirmed that the index did.
            if crate::access::hold_result(self, &key, &result.computed_from).is_err() {
                return Err(missing());
            }
            counted!("algo.result served from the cache");
            return match &result.values {
                AlgoValues::Pairs(pairs) if of_pairs => self.algo_pair_rows(&result, pairs, held),
                AlgoValues::Pairs(_) => {
                    Err(format!("the result under `{key}` is pairs of nodes: read it by `engram.algo.result.pairs`").into())
                }
                _ if of_pairs => {
                    Err(format!("the result under `{key}` is a value a node: read it by `engram.algo.result.stream`").into())
                }
                _ => self.algo_stream_rows(&result, "value", wants_node, held),
            };
        }

        let Some((alg, mode)) = split_name(name) else {
            return Err(format!("`{name}` is not an algorithm procedure").into());
        };
        // A result is every session's from the moment it is in the graph's
        // cache, and no ROLLBACK takes one out: it is computed from what is
        // committed. A projection from rows is too, where nothing is written
        // now: one built over writes that were undone went with them
        // (`algo::graph::settle_projections_over_writes`).
        if mode == Mode::Mutate && self.in_txn_with_writes() {
            return Err("an algorithm's `mutate` mode cannot run in a transaction that has written: every session is \
                        served its result at once, so it is computed from what is committed. Use `stream` or `stats` \
                        here, and `mutate` before the first write or after the commit."
                .into());
        }
        if mode == Mode::Write && matches!(alg, Algorithm::NodeSimilarity | Algorithm::Knn) {
            self.algo_pairs_writable(&cfg)?;
        }
        self.may_keep(&cfg)?;
        // The morsel seam, reached from the ONLY surface a user has. It was
        // hard-wired to `serial()` for a revision: the fixpoint driver's
        // parallel lane was correct, tested and unreachable, which makes it
        // dead code however green its tests are. A lever that production
        // cannot pull measures nothing, and so does a lane production cannot
        // enter.
        //
        // Gated on an INSTALLED executor and on the lever, but deliberately
        // NOT on `in_txn` as `expand`'s dispatch is: the morsel body here
        // calls `VertexProgram::pull`, which reads the already-materialised
        // CSR and nothing else — no store, no overlay, no thread-local. The
        // transaction hazard that gate exists for cannot arise, and copying
        // the condition anyway would suggest a risk that had been considered
        // and found real.
        let serial = super::run::serial();
        let installed = self.exec();
        let parallel = self.algo_parallel_enabled();
        // `concurrency` NARROWS the installed width and can never widen it:
        // the engine spawns nothing, so the workers available are whatever the
        // server installed. A capped view is the honest way to honour the key
        // without promising threads that do not exist.
        let capped;
        let exec: &dyn ScopedExec = match installed.as_deref() {
            Some(e) if parallel => {
                counted!("algo.fixpoint parallel");
                match cfg.concurrency {
                    Some(c) if c < e.width() => {
                        counted!("algo.concurrency narrowed the executor");
                        capped = Capped {
                            inner: e,
                            width: c.max(1),
                        };
                        &capped
                    }
                    _ => e,
                }
            }
            _ => &serial,
        };
        let result = self.algo_run(alg, &cfg, exec).map_err(|e| match e {
            super::run::AlgoError::StatementMemory { held_mb } => CallError::StatementMemory { held_mb },
            e => CallError::Semantic(e.to_string()),
        })?;
        // The run gave back what it held as it returned, and its result stands
        // while the rows are made of it.
        let mut of_result = Charge::new();
        of_result.set(result.bytes() as u64)?;

        match mode {
            Mode::Stream => match &result.values {
                AlgoValues::Pairs(pairs) => self.algo_pair_rows(&result, pairs, held),
                _ => self.algo_stream_rows(&result, alg.value_column(), wants_node, held),
            },
            Mode::Stats => {
                if let AlgoValues::Pairs(pairs) = &result.values {
                    return self.algo_pair_stats(&result, pairs, held);
                }
                let mut row: Row = vec![
                    ("nodeCount", Value::Int(result.ids.len() as i64)),
                    ("relationshipCount", Value::Int(result.relationships as i64)),
                    ("iterations", Value::Int(i64::from(result.iterations))),
                    ("converged", Value::Bool(result.converged)),
                    ("asOf", Value::Int(result.as_of as i64)),
                    (
                        "distribution",
                        Value::Map(
                            distribution(&result.values.as_floats())
                                .into_iter()
                                .chain(result.extra.iter().cloned())
                                .collect::<BTreeMap<String, Value>>(),
                        ),
                    ),
                    ("outsideProjection", Value::Int(result.outside as i64)),
                ];
                row.truncate(7);
                Ok(vec![row])
            }
            Mode::Mutate => {
                let key = cfg
                    .mutate_key
                    .clone()
                    .ok_or("`mutate` needs a `mutateKey` in its configuration")?;
                let receipt = pairs::receipt(&key, &result);
                let n = result.ids.len() as i64;
                let (iters, conv, as_of) = (result.iterations, result.converged, result.as_of);
                // Computed while the statement's key view refused a read
                // (remediation plan NEW-1), the result counts what it was not
                // shown as absent: it answers this statement's failure, and
                // is never stored for a later `result.stream`, which reads no
                // store and so meets no refusal — a misrouted mutate once
                // left a result the next stream answered, unrefused, as an
                // empty list.
                if crate::statement_view::view_refusal().is_some() {
                    counted!("algo.result not kept: a read under its view was refused");
                } else {
                    if let Some(hook) = take_publish_race_hook() {
                        hook(self);
                    }
                    if cfg.keep {
                        self.keep_result(&key, result)?;
                        return Ok(vec![receipt.unwrap_or_else(|| values_receipt(key, n, iters, conv, as_of))]);
                    }
                    let mut cache = self.results()?;
                    if cache.forgotten_since(&result.computed_from, crate::interp::statement_gen()) {
                        // Computed from a property an ENCRYPT, or a shred,
                        // took the results of while it ran: it read the
                        // plaintext before, and published now it would
                        // outlive the drop that was to take it, served to
                        // a session holding DECRYPT (the review of the
                        // follow-up L-1329). Decided under the lock the drop
                        // takes, so a drop is either seen here or comes after
                        // the publish and takes it. As KEPT is re-checked
                        // (`algo::graph`), it is not kept, and not refused.
                        counted!("algo.result not kept: a property it may be computed from was encrypted while it ran");
                    } else if self.withholds(&cache, &key) {
                        // The result under the key is one this session is
                        // not served: replaced, it would be gone for the
                        // session it is served to, or a result of this
                        // session's streamed to that one as its own (the
                        // review of L-1108). Left in place, and the mutate
                        // answered as any is: a refusal would say the key
                        // holds a result, as `result.stream` answers the
                        // withheld one as one not cached.
                        counted!("algo.result not kept: the result under its key is withheld from the session");
                    } else {
                        // Refused while the result under the key stands whole.
                        super::cache::ResultCache::takes(&result, self.algo_cache_bytes())?;
                        // The file of a result kept under the key goes first:
                        // left, a restart would bring back what this replaced.
                        self.let_go_of_kept(&mut cache, &key)?;
                        cache.publish(&key, std::sync::Arc::new(result), self.algo_cache_bytes())?;
                    }
                }
                if let Some(row) = receipt {
                    return Ok(vec![row]);
                }
                Ok(vec![values_receipt(key, n, iters, conv, as_of)])
            }
            Mode::Write => {
                if let AlgoValues::Pairs(pairs) = &result.values {
                    return self.algo_write_pairs(&result, pairs, &cfg);
                }
                let prop = cfg
                    .write_property
                    .clone()
                    .ok_or("`write` needs a `writeProperty` in its configuration")?;
                let (written, committed) =
                    self.algo_write_back(&result, &prop, cfg.write_batch_size).map_err(|e| match e {
                        crate::GraphError::Forbidden(why) => CallError::Forbidden(why),
                        e => CallError::Semantic(e.to_string()),
                    })?;
                Ok(vec![vec![
                    ("writeProperty", Value::Str(prop)),
                    ("nodesWritten", Value::Int(written as i64)),
                    ("iterations", Value::Int(i64::from(result.iterations))),
                    ("converged", Value::Bool(result.converged)),
                    // BOTH STAMPS. The values describe `asOf`; they landed at
                    // `committedAt`. GDS reports one summary and never says
                    // that the scores describe a graph that no longer exists.
                    ("asOf", Value::Int(result.as_of as i64)),
                    ("committedAt", Value::Int(committed as i64)),
                ]])
            }
        }
    }

    /// One row per vertex: its id, the node itself, the algorithm's value,
    /// and the vintage.
    ///
    /// THE NODE IS READ ONLY IF THE STATEMENT ASKS FOR IT. This materialised
    /// every vertex's record unconditionally — a store get and a full decode
    /// per vertex — even for `YIELD depth RETURN count(*)`, which never looks
    /// at a node. On the SF3 friendship graph (24,328 people) that is 24,328
    /// gets the query did not ask for, and on a cold cache they are 343,686
    /// block reads against 326,771 evictions: 35 s for a BFS whose kernel is
    /// milliseconds over 1.13M edges. Warm it measured 0 s, doing exactly the
    /// same work — which is why this hid: the reads are only expensive when
    /// the blocks are not already resident.
    ///
    /// An empty `YIELD` binds every declared column, so a bare `CALL` still
    /// gets its nodes; this skips the read only where the field is genuinely
    /// unbound.
    fn algo_stream_rows(
        &self,
        result: &AlgoResult,
        column: &'static str,
        wants_node: bool,
        held: &mut Charge,
    ) -> Result<Vec<Row>, CallError> {
        if !wants_node {
            counted!("algo.stream skipped the node column nobody yielded");
        }
        let mut out = Vec::with_capacity(result.ids.len());
        for (i, id) in result.ids.iter().enumerate() {
            if every(i as u32) {
                check()?;
            }
            let node = if wants_node {
                self.node(*id).ok().flatten().unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            out.push(vec![
                ("nodeId", Value::Int(*id as i64)),
                ("node", node),
                (
                    column,
                    if result.graphalytics {
                        result.values.at_conformant(i)
                    } else {
                        result.values.at(i)
                    },
                ),
                // Constant per row, and reported anyway: the alternative is a
                // user joining a stream result to a stats result to learn its
                // vintage.
                ("asOf", result.as_of_value()),
            ]);
            held.rows(out.len(), || out.last().map_or(0, made_bytes))?;
        }
        Ok(out)
    }

    fn algo_result_list(&self) -> Result<Vec<Row>, CallError> {
        // Stale against the graph's OWN commits, the unit `asOf` is in: the
        // store's clock would call a result stale because another tenant
        // wrote, and tell this one so.
        let now = self.commit_seq();
        let cache = self.results()?;
        Ok(cache
            .known()
            .into_iter()
            // Only what `engram.algo.result.stream` would serve this
            // statement (remediation plan M10): a result is cached for the
            // graph, whoever computed it, from whatever it could read.
            .filter(|(_, c)| crate::access::serves_result(self, c.from))
            .map(|(k, c)| {
                let stale = c.as_of == EARLIER || c.as_of < now;
                if stale {
                    sometimes!("algo.a cached result was served stale", true);
                }
                vec![
                    ("mutateKey", Value::Str(k.clone())),
                    ("algorithm", Value::Str(c.algorithm.to_string())),
                    ("asOf", as_of_value(c.as_of)),
                    ("nodeCount", Value::Int(c.nodes as i64)),
                    ("bytes", Value::Int(c.bytes as i64)),
                    // REPORTED, NEVER ACTED ON. A cached result is a
                    // measurement of a past graph; deleting it because the
                    // graph moved would be destroying evidence rather than
                    // maintaining a cache.
                    ("stale", Value::Bool(stale)),
                    ("kept", Value::Bool(c.kept)),
                ]
            })
            .collect())
    }

    /// `engram.algo.project` — build an in-memory projection from rows.
    ///
    /// SNB BI bi15 weights each KNOWS pair by a computed interaction score.
    /// With only stored weights to read, it had to CREATE a weighted
    /// relationship per pair inside its timed statement — at SF10 that is a
    /// join inside a writing statement, the shape that reached 109 GB for one
    /// slice of bi20's precomputation. LDBC's own bi15 writes nothing: GDS
    /// builds the graph in memory. This is that, scoped to the statement.
    fn algo_project(&self, config: Option<&Value>) -> Result<Vec<Row>, CallError> {
        const KEYS: &[&str] = &["name", "nodeLabels", "edges", "orientation"];
        let Some(Value::Map(m)) = config else {
            return Err("`engram.algo.project` needs a configuration map: \
                 {name, nodeLabels, edges, orientation}"
                .into());
        };
        for k in m.keys() {
            if !KEYS.contains(&k.as_str()) {
                return Err(format!(
                    "`engram.algo.project` does not accept `{k}`; it takes `name`, \
                     `nodeLabels`, `edges` and `orientation`"
                )
                .into());
            }
        }
        let name = match m.get("name") {
            Some(Value::Str(s)) if !s.is_empty() && !s.contains('#') => s.clone(),
            Some(Value::Str(_)) => {
                return Err("`name` must be non-empty and must not contain `#`, which \
                     separates the name from its index in the handle"
                    .into());
            }
            _ => return Err("`engram.algo.project` needs a string `name`".into()),
        };
        let labels: Vec<String> = match m.get("nodeLabels") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Str(s)) => vec![s.clone()],
            Some(Value::List(l)) => l
                .iter()
                .map(|v| match v {
                    Value::Str(s) => Ok(s.clone()),
                    other => Err(format!("`nodeLabels` must be strings, got {other:?}")),
                })
                .collect::<Result<_, _>>()?,
            Some(other) => {
                return Err(format!("`nodeLabels` must be a list of strings, got {other:?}").into());
            }
        };
        let dir = match m.get("orientation") {
            None | Some(Value::Null) => Dir::Out,
            Some(Value::Str(s)) => match s.as_str() {
                "NATURAL" => Dir::Out,
                "REVERSE" => Dir::In,
                "UNDIRECTED" => Dir::Both,
                other => {
                    return Err(format!(
                        "`orientation` must be NATURAL, REVERSE or UNDIRECTED, got `{other}`"
                    )
                    .into());
                }
            },
            Some(other) => return Err(format!("`orientation` must be a string, got {other:?}").into()),
        };
        let Some(Value::List(list)) = m.get("edges") else {
            return Err("`engram.algo.project` needs `edges`: a list of \
                 {source, target, weight}, typically from collect()"
                .into());
        };
        let node_id = |v: Option<&Value>, what: &str, i: usize| -> Result<u64, String> {
            match v {
                Some(Value::Int(n)) if *n >= 0 => Ok(*n as u64),
                Some(Value::Node { id, .. }) => Ok(*id),
                other => Err(format!(
                    "edge {i}: `{what}` must be a node or a node id, got {other:?}"
                )),
            }
        };
        // The rows as the build reads them, on the meter while it does.
        let mut of_rows = Charge::new();
        of_rows.set((list.len() * std::mem::size_of::<(u64, u64, f64)>()) as u64)?;
        let mut edges = Vec::with_capacity(list.len());
        for (i, e) in list.iter().enumerate() {
            if every(i as u32) {
                check()?;
            }
            let Value::Map(em) = e else {
                return Err(format!("edge {i} must be a map {{source, target, weight}}, got {e:?}").into());
            };
            let s = node_id(em.get("source"), "source", i)?;
            let t = node_id(em.get("target"), "target", i)?;
            // REFUSED, NEVER DEFAULTED. A stored projection counts a missing
            // weight and uses 1.0; a projection whose every weight the caller
            // computed has no business guessing one.
            let w = match em.get("weight") {
                Some(Value::Float(f)) if f.is_finite() => *f,
                Some(Value::Int(n)) => *n as f64,
                other => {
                    return Err(format!(
                        "edge {i}: `weight` must be a finite number, got {other:?}. A \
                         projection's weight is never defaulted."
                    )
                    .into());
                }
            };
            edges.push((s, t, w));
        }
        let generation = crate::interp::statement_gen();
        if generation == 0 {
            return Err("`engram.algo.project` must run on its statement's own thread: call \
                 it once, after an aggregation such as collect(), not per row of a \
                 parallel stage"
                .into());
        }
        let (g, charge_of_it) = self.algo_graph_from_edges(&labels, dir, &edges)?;
        drop((edges, of_rows));
        let (n, rels, outside, as_of) = (g.len(), g.edge_count(), g.outside, g.as_of);
        let bytes = super::graph::row_projection_bytes(n as u64, rels as u64);
        let handle =
            self.register_named_projection(generation, &name, g, bytes, self.algo_byte_ceiling(), charge_of_it)?;
        Ok(vec![vec![
            ("projection", Value::Str(handle)),
            ("nodeCount", Value::Int(n as i64)),
            ("relationshipCount", Value::Int(rels as i64)),
            ("outsideProjection", Value::Int(outside as i64)),
            ("asOf", Value::Int(as_of as i64)),
        ]])
    }
}

impl Graph {
    /// `engram.algo.kshortestpaths.stream` — Yen's `k` shortest loopless
    /// routes between two nodes.
    ///
    /// # Why this is not one of the four modes
    ///
    /// Every other algorithm here answers with one value PER NODE, which is
    /// what makes `stream`, `stats`, `mutate` and `write` all sensible over
    /// one computation. This answers with ROUTES: there is nothing to write
    /// onto a node, no distribution to summarise, and a `mutate` cache keyed
    /// by node would have nowhere to put them. GDS reaches the same
    /// conclusion — `gds.shortestPath.yens` has a stream mode and no others —
    /// and forcing the shape would have produced two modes that error and one
    /// that lies.
    pub(crate) fn algo_k_shortest_paths(&self, cfg: &AlgoConfig) -> Result<Vec<Row>, CallError> {
        /// What a search keeps for each node.
        const PER_NODE: u64 = 32;
        let (Some(src_id), Some(dst_id)) = (cfg.source, cfg.target) else {
            return Err(
                "`engram.algo.kshortestpaths.stream` needs both `sourceNode` and `targetNode`"
                    .into(),
            );
        };
        let full = "engram.algo.kshortestpaths".to_string();
        // k = 1 IS ONE DIJKSTRA. Yen's spur searches — a Dijkstra per node of
        // each accepted route — exist only to find routes 2..k; the first is
        // the plain shortest path, `E + V log V`, the same single-source shape
        // as SSSP. Pricing it `k x V x E` refused SNB BI's bi19 at SF3
        // (27.5e9) and bi19/bi20 at SF10 (254.5e9 / 808.9e9 "work") for a
        // computation that is one pass over the projection.
        let all_pairs = cfg.k > 1;
        let named = match &cfg.named {
            Some(h) => Some(self.named_projection(h)?),
            None => None,
        };
        let (nodes, edges) = match &named {
            // priced when it was built
            Some(g) => (g.len() as u64, g.edge_count() as u64),
            None => self
                .algo_price(&full, &cfg.projection, PER_NODE, all_pairs)
                .map_err(|r| r.to_string())?,
        };
        // From k = 2, Yen runs a Dijkstra per node of each accepted route, so
        // its cost is `k x V x (E + V log V)` — the same all-pairs shape as
        // betweenness and priced against the same ceiling, scaled by `k`.
        let work = if all_pairs {
            nodes
                .saturating_mul(edges)
                .saturating_mul(cfg.k.max(1) as u64)
        } else {
            0
        };
        if work > self.algo_work_ceiling() {
            counted!("algo.refused for all-pairs work");
            return Err(Refusal {
                algorithm: full,
                what: "k x node x edge work",
                measured: work,
                ceiling: self.algo_work_ceiling(),
                lever: "ENGRAM_ALGO_WORK_CEILING",
            }
            .to_string()
            .into());
        }

        let g = match named {
            Some(g) => super::graph::AlgoProjection::new(g),
            None => self
                .algo_graph(&cfg.projection)
                .map_err(super::build::unread)?,
        };
        let mut held = Charge::new();
        held.set((g.len() as u64).saturating_mul(PER_NODE))?;
        // An endpoint outside the projection is a REFUSAL and not an empty
        // answer: "no route" and "you named a node this projection does not
        // contain" are different facts, and returning nothing for both leaves
        // a caller unable to tell a typo from a disconnection.
        let offset_of = |id: i64| -> Result<u32, String> {
            let id = u64::try_from(id).map_err(|_| format!("node id {id} is negative"))?;
            g.ids
                .binary_search(&id)
                .map(|i| i as u32)
                .map_err(|_| format!("node {id} is not in this projection"))
        };
        let src = offset_of(src_id)?;
        let dst = offset_of(dst_id)?;

        let routes = kernels::yen_k_shortest(&g, src, dst, cfg.k.max(1));
        let as_of = g.as_of;
        Ok(routes
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                let ids: Vec<Value> = r
                    .nodes
                    .iter()
                    .map(|o| Value::Int(g.id_of(*o) as i64))
                    .collect();
                vec![
                    ("index", Value::Int(i as i64)),
                    ("sourceNode", Value::Int(src_id)),
                    ("targetNode", Value::Int(dst_id)),
                    ("totalCost", Value::Float(r.cost)),
                    ("nodeIds", Value::List((ids).into())),
                    ("asOf", Value::Int(as_of as i64)),
                ]
            })
            .collect())
    }
}

/// An executor narrowed to at most `width` workers.
///
/// Wrapping rather than reconfiguring, because the installed executor is
/// shared by every session on the worker and a run's `concurrency` must not
/// change what anybody else gets. `for_each` is forwarded untouched: the
/// operator sizes its morsels from `width()`, so narrowing the reported width
/// is the whole of the mechanism.
struct Capped<'a> {
    inner: &'a dyn ScopedExec,
    width: usize,
}

impl ScopedExec for Capped<'_> {
    fn width(&self) -> usize {
        self.width
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.inner.for_each(n, f);
    }
}

#[cfg(test)]
mod tests {
    use super::{NAMES_NO_PROPERTY, accepted_keys, parse_config};
    use engram_cypher::Value;

    /// Every key the configuration parser accepts is either one the catalogue
    /// declares names a property — so a session that may not read it is
    /// refused the call (remediation plan M10) — or one listed as naming none:
    /// it accepts what stands in one of the two lists and nothing else. None
    /// stands in both, and none that says by its own name that it names a
    /// property stands in the second.
    #[test]
    fn every_configuration_key_is_declared_to_name_a_property_or_to_name_none() {
        for k in accepted_keys() {
            let names = engram_proc::ALGO_PROPERTY_KEYS.contains(&k);
            assert_ne!(
                names,
                NAMES_NO_PROPERTY.contains(&k),
                "`{k}` must be in exactly one of engram_proc::ALGO_PROPERTY_KEYS and NAMES_NO_PROPERTY"
            );
            assert!(
                names || !k.to_ascii_lowercase().contains("propert"),
                "`{k}` names a property by its own name: declare it in engram_proc::ALGO_PROPERTY_KEYS"
            );
            // Null is no value of any key, so what is said of it is said of
            // the key.
            let config = Value::Map([(k.to_string(), Value::Null)].into());
            if let Err(e) = parse_config(Some(&config)) {
                panic!("`{k}` is listed, and the parser does not accept it: {e}");
            }
        }
        let undecided = Value::Map([("tieBreakerProperty".to_string(), Value::Str("w".into()))].into());
        let e = parse_config(Some(&undecided)).err().unwrap_or_default();
        assert!(e.contains("unknown config key"), "a key in neither list is accepted: {e}");
    }
}
