#![allow(clippy::disallowed_methods)]
//! `vecrecall` — Engram's vector index, MEASURED: recall, latency, build time
//! and memory, so that every vector-search arm is a measurement rather than an
//! assumption.
//!
//! # What it runs
//!
//! In process, against an [`engram_graph::Graph`] over an in-memory store: no
//! server and no wire, so what is timed is the index and the query path that
//! reads it, `Graph::vector_query`, and nothing between them. The corpus is
//! loaded as `:V {i, e}` nodes under `CREATE VECTOR INDEX vi FOR (v:V) ON v.e`,
//! declared BEFORE the load so any cost the index puts on a write is inside
//! `load_ms`. The first query builds the index; it is timed on its own as the
//! build and never counted as a query.
//!
//! Two arms are measured over the same held-out queries, at every `k` asked:
//!
//! - the ANN arm, with `set_vector_exact_max` below the population (0 by
//!   default, `--exact-max` to measure another crossover), so the HNSW answers;
//! - the exact arm, with `set_vector_exact_max(usize::MAX)`, so every live
//!   vector is scored.
//!
//! Per arm and `k`: recall@k (`|engine ∩ truth| / k`, averaged over the
//! queries, with the worst query beside it), p50 and p99 latency (nearest
//! rank), and the arm the PLAN reported for every query (`VectorPlan.arm`).
//!
//! # The ground truth is not the engine's
//!
//! The truth is the exact top-k by cosine, `dot / (|v| |q|)`, computed in `f64`
//! over the vectors exactly as they were loaded, by this binary, with no engine
//! call anywhere near it; ties go to the smaller `i`. The trap it avoids: a
//! truth taken from the engine's own exact arm scores that arm 1.0 BY
//! CONSTRUCTION, and then the ANN arm is measured against whatever the exact
//! arm got wrong — the instrument agreeing with itself. `--truth-out` writes
//! the truth the run scored against, so it can be audited, and the tests hold
//! it to a brute force of their own.
//!
//! The engine breaks its own ties by node id. Nodes are created in `i` order,
//! so the two tie-breaks agree — and the load CHECKS that the ids it was handed
//! ascend, and fails the run if they do not, rather than assume it. What no
//! tie-break can reconcile is a pair of DIFFERENT vectors whose cosines differ
//! by less than the engine's score scale, `(1 + cos) / 2`, can hold; for any
//! corpus that is not degenerate (a one-dimensional one, say) that is a
//! sub-ulp event, and it would show as an exact-arm miss, not be hidden.
//!
//! # Every arm is REPORTED, never assumed
//!
//! An "ANN" query the planner answered exactly scores recall 1.0 and measures
//! nothing approximate: an absent signal read as a good one. So each query's
//! plan is counted, and an ANN row with any exact answer FAILS, as does an
//! exact row with any HNSW answer, and an ANN row whose index was rebuilt
//! inside a measured query (its latency is a build's). The warm-up must report
//! the build (`Ann { rebuilt: true }`), or `build_ms` timed no build.
//!
//! # PASS and FAIL
//!
//! The exact arm's recall must be 1.0 on EVERY query at every `k`; the ANN
//! arm's mean recall@k must reach `--min-recall` (0.95 by default). The
//! document names each failure, and the exit code is 1 on any. A refusal (a
//! missing stamp, a malformed argument) is exit 2 and writes no document.
//!
//! # A result document like every lane's
//!
//! `--rig`, `--thread-cap` and `--cache-mb` are REQUIRED. The rig is checked
//! with `RigCheck::observe`; the fairness block is checked against what this
//! process APPLIED to the engine it built: no morsel executor, so the thread
//! cap is 1 and any other stamp is refused as a contradiction, and an
//! in-memory store with no block cache, which the check records as a figure
//! describing no knob. The document is written with the engine's own JSON
//! writer and carries the rig, fairness and catalogue stamps a harness
//! document carries. It drives no catalogue family — its one statement is the
//! index DDL and its query path is a Rust call — so `catalogue_family` is
//! `null`, and, as on every harness document, every family the binary holds is
//! stamped anyway.

// The PRODUCTION allocator, as portbench and portserve declare it: on a musl
// build (the benchmark machine's static binaries) the default is musl's single-arena
// mallocng, which the server never runs on. Found on the bench, 2026-09-29:
// without this line vecrecall measured a 20k x 1024 rank-32 build at 18.8 s
// and a query at 7.2 ms p50, where a glibc test build on the same node, over a
// corpus of the same shape, took 14.5 s and 4.8 ms (the A/B that confirms it
// is recorded in the remediation plan). On every non-musl target this
// compiles away.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::PathBuf;
use std::time::Instant;

use engram_bench::fairness::{
    EngineFairness, FairnessCheck, FairnessStatus, Figure, Provenance,
};
use engram_bench::plan::Fairness;
use engram_bench::report::{KNOWN_RIGS, Rig, RigCheck, RigStatus};
use engram_cypher::json::{from_json, to_json};
use engram_cypher::{Value, parse_any};
use engram_graph::{FilterOp, Graph, VectorArm, VectorFilter, VectorIndexStats, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The index every run declares.
const INDEX: &str = "vi";
/// Its DDL — the one schema statement this binary sends.
const INDEX_DDL: &str = "CREATE VECTOR INDEX vi FOR (v:V) ON v.e";

/// The DDL a run executes: [`INDEX_DDL`], declaring the filter columns
/// (`WITH [v.r, v.c]`) when the run measures filtered searches, with
/// `OPTIONS <options>` when given.
fn index_ddl_with(options: Option<&str>, filtered: bool) -> String {
    let base = if filtered {
        format!("{INDEX_DDL} WITH [v.r, v.c]")
    } else {
        INDEX_DDL.to_string()
    };
    match options {
        Some(o) => format!("{base} OPTIONS {o}"),
        None => base,
    }
}

/// A pool of `n` workers over `std::thread::scope` — the shape of the
/// server's thread-scope executor — installed by `--build-threads`.
struct ThreadScope(usize);

impl engram_graph::ScopedExec for ThreadScope {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        std::thread::scope(|s| {
            for w in 0..self.0 {
                s.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}
/// The ANN arm's recall floor when `--min-recall` is not given.
const DEFAULT_MIN_RECALL: f64 = 0.95;
/// SplitMix64's increment, the golden-ratio gamma.
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// Flags that take a value.
const VALUE_FLAGS: &[&str] = &[
    "--dataset",
    "--queries",
    "--k",
    "--rig",
    "--thread-cap",
    "--cache-mb",
    "--exact-max",
    "--min-recall",
    "--json",
    "--truth-out",
    "--index-options",
    "--build-threads",
    "--filtered",
];

const USAGE: &str = "usage: vecrecall --dataset synthetic:<n>:<dim>:<seed> | lowrank:<n>:<dim>:<seed>:<rank> | jsonl:<path>
                 --queries Q --k 10,100 --rig RIG --thread-cap 1 --cache-mb N
                 [--exact-max N] [--min-recall 0.95] [--json OUT] [--truth-out OUT]
                 [--index-options MAP] [--build-threads N]
                 [--allow-rig-mismatch] [--allow-fairness-mismatch]

Measures Engram's vector index IN PROCESS: loads the corpus as :V {i, e} under
`CREATE VECTOR INDEX vi FOR (v:V) ON v.e`, times the first query as the build,
then measures the ANN arm (set_vector_exact_max below n; --exact-max, default 0)
and the exact arm (usize::MAX) at every k: recall@k against an f64 ground truth
computed OUTSIDE the engine, p50/p99 latency, and the arm the plan reported.

  synthetic:<n>:<dim>:<seed>  n vectors uniform in [-1,1) from a SplitMix64
                              stream; the Q queries come from a different seed.
                              The ADVERSARIAL regime: in high dimension every
                              point is nearly equidistant from every other
  lowrank:<n>:<dim>:<seed>:<rank>
                              n vectors of intrinsic dimension <rank>: a latent
                              uniform in [-1,1)^rank through one fixed random
                              dim x rank map, plus 5% isotropic noise. A
                              stand-in for embeddings, whose neighbourhoods
                              live in a few dozen dimensions; a real corpus
                              (jsonl) is the measurement it stands in for
  jsonl:<path>                one {\"id\": ..., \"embedding\": [...]} per line; the
                              LAST Q lines are the queries and are not indexed

--index-options MAP is appended to the DDL as `OPTIONS MAP`, verbatim: e.g.
{indexConfig: {`vector.quantization.type`: 'binary'}}. The document records
the DDL run and the configuration the index APPLIED, read back from it.

--build-threads N installs a thread-scope executor of N workers, which the
HNSW build runs its batched neighbour searches across; queries stay on the
calling thread. Default 1: no executor, the one-at-a-time build.

--filtered S,S,... (e.g. 0.001,0.01,0.1) adds the FILTERED battery: every node
also carries r (a random bucket, 0..999) and c (a bucket of its first
component by quantile, so a filter on it passes rows in one region of the
space), the index declares WITH [v.r, v.c], and at each selectivity S the
queries run once under r < S x 1000 and once under c < S x 1000, at the
engine's DEFAULT crossover (the arm the engine itself chooses), scored at the
smallest k against an exact filtered truth. PASS also needs a filtered recall
of at least 0.98 (the ANN floor for sign bits) and never fewer than
min(k, passing) rows.

--rig, --thread-cap and --cache-mb are REQUIRED, as on every lane. The engine's
applied thread cap is --build-threads, so --thread-cap must equal it; the store
is in memory with no block cache, and the document records that --cache-mb
describes no knob.

PASS: the exact arm's recall@k is 1.0 on every query, and the ANN arm's mean
recall@k reaches --min-recall. Exit 1 on a failure, 2 on a refusal.
--truth-out writes the ground truth the run scored against, one JSON line per
query. Runs at scale belong on the bench node.";

// ─── Datasets ────────────────────────────────────────────────────────────────

/// `--dataset`, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DatasetSpec {
    /// `n` seeded vectors of `dim` components.
    Synthetic { n: usize, dim: usize, seed: u64 },
    /// `n` seeded vectors of intrinsic dimension `rank` in `dim` components.
    LowRank {
        n: usize,
        dim: usize,
        seed: u64,
        rank: usize,
    },
    /// A JSONL corpus.
    Jsonl { path: PathBuf },
}

/// Parse `--dataset`. Anything that is not exactly one of the two forms is
/// refused, never read as the nearest thing it resembles.
fn parse_dataset(spec: &str) -> Result<DatasetSpec, String> {
    if let Some(rest) = spec.strip_prefix("synthetic:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 3 {
            return Err(format!(
                "--dataset `{spec}`: a synthetic set is synthetic:<n>:<dim>:<seed>"
            ));
        }
        let positive = |what: &str, tok: &str| -> Result<usize, String> {
            tok.parse::<usize>()
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| format!("--dataset `{spec}`: {what} `{tok}` is not a positive whole number"))
        };
        let n = positive("n", parts[0])?;
        let dim = positive("dim", parts[1])?;
        let seed = parts[2]
            .parse::<u64>()
            .map_err(|_| format!("--dataset `{spec}`: seed `{}` is not a whole number", parts[2]))?;
        if n.checked_mul(dim).is_none() {
            return Err(format!("--dataset `{spec}`: n x dim overflows"));
        }
        return Ok(DatasetSpec::Synthetic { n, dim, seed });
    }
    if let Some(rest) = spec.strip_prefix("lowrank:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 4 {
            return Err(format!(
                "--dataset `{spec}`: a low-rank set is lowrank:<n>:<dim>:<seed>:<rank>"
            ));
        }
        let positive = |what: &str, tok: &str| -> Result<usize, String> {
            tok.parse::<usize>()
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| format!("--dataset `{spec}`: {what} `{tok}` is not a positive whole number"))
        };
        let n = positive("n", parts[0])?;
        let dim = positive("dim", parts[1])?;
        let seed = parts[2]
            .parse::<u64>()
            .map_err(|_| format!("--dataset `{spec}`: seed `{}` is not a whole number", parts[2]))?;
        let rank = positive("rank", parts[3])?;
        if rank > dim {
            return Err(format!("--dataset `{spec}`: rank {rank} exceeds dim {dim}"));
        }
        if n.checked_mul(dim).and_then(|x| x.checked_mul(rank)).is_none() {
            return Err(format!("--dataset `{spec}`: n x dim x rank overflows"));
        }
        return Ok(DatasetSpec::LowRank { n, dim, seed, rank });
    }
    if let Some(path) = spec.strip_prefix("jsonl:") {
        if path.is_empty() {
            return Err(format!("--dataset `{spec}`: jsonl:<path> names no file"));
        }
        return Ok(DatasetSpec::Jsonl {
            path: PathBuf::from(path),
        });
    }
    Err(format!(
        "--dataset `{spec}` is none of synthetic:<n>:<dim>:<seed>, \
         lowrank:<n>:<dim>:<seed>:<rank> or jsonl:<path>"
    ))
}

/// Vectors, flat, `dim` apart. Row `i` is the node `{i: i}`.
#[derive(Debug, Clone, PartialEq)]
struct Vectors {
    dim: usize,
    data: Vec<f64>,
}

impl Vectors {
    fn len(&self) -> usize {
        self.data.len().checked_div(self.dim).unwrap_or(0)
    }

    fn row(&self, i: usize) -> &[f64] {
        &self.data[i * self.dim..(i + 1) * self.dim]
    }
}

/// SplitMix64's output function, exactly as engram-graph's tests write it:
/// the golden gamma added, then the finaliser.
fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(GOLDEN);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The canonical SplitMix64 STREAM over [`splitmix`]: each draw is
/// `splitmix(state)`, then the state advances by the gamma.
///
/// One stream per set, drawn component after component, rather than the
/// engram-graph tests' per-vector key `seed * 31 + component`: under that
/// keying vector `j + 1` IS vector `j` shifted by 31 components once `dim`
/// passes 31, which is harmless at the 8 and 16 dimensions those tests use and
/// a correlated corpus at 128.
struct Stream(u64);

impl Stream {
    /// Uniform in [-1, 1), mapped as the engram-graph tests map it.
    fn uniform(&mut self) -> f64 {
        let r = splitmix(self.0);
        self.0 = self.0.wrapping_add(GOLDEN);
        ((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
    }
}

/// `n` seeded vectors of `dim` components.
fn synthetic_vectors(n: usize, dim: usize, seed: u64) -> Vectors {
    let mut s = Stream(seed);
    Vectors {
        dim,
        data: (0..n * dim).map(|_| s.uniform()).collect(),
    }
}

/// `n` vectors of intrinsic dimension `rank` in `dim` components: row `i` is
/// `A z_i / sqrt(rank) + 5% e_i`, with `z_i` uniform in [-1,1)^rank from the
/// `latent` stream, `e_i` uniform in [-1,1)^dim from the same stream, and `A`
/// a `dim x rank` matrix uniform in [-1,1) drawn from `seed`'s map stream —
/// so a set and its queries (drawn from another latent stream) share one map.
/// The generator is [`engram_bench::dcpe::lowrank`], so that `encrecall`'s
/// stand-in is this corpus by construction.
fn lowrank_vectors(n: usize, dim: usize, rank: usize, seed: u64, latent: u64) -> Vectors {
    let v = engram_bench::dcpe::lowrank(n, dim, rank, seed, latent);
    Vectors { dim: v.dim, data: v.data }
}

/// The seed a synthetic set's queries are drawn from: a different stream, so
/// no query is a vector of the set it searches. It is
/// [`engram_bench::dcpe::query_seed`], which `encrecall`'s stand-in draws its
/// queries from.
fn query_seed(seed: u64) -> u64 {
    engram_bench::dcpe::query_seed(seed)
}

fn norm(v: &[f64]) -> f64 {
    v.iter().map(|x| x * x).sum::<f64>().sqrt()
}

/// Read a JSONL corpus: one `{"id": ..., "embedding": [...]}` per line, the
/// last `queries` rows held out as the queries.
///
/// Refused rather than skipped: a row with no id or no embedding, a
/// duplicated id, a row whose dimension differs from the first, a component
/// that is not a finite number, and a zero vector. The engine would skip the
/// last three at build time, and a truth computed over rows the index never
/// held would score it for missing them.
fn read_jsonl<R: BufRead>(reader: R, queries: usize) -> Result<(Vectors, Vectors), String> {
    let mut dim = 0usize;
    let mut data: Vec<f64> = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut rows = 0usize;
    for (at, line) in reader.lines().enumerate() {
        let ln = at + 1;
        let line = line.map_err(|e| format!("line {ln}: {e}"))?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Value::Map(m) = from_json(line).map_err(|e| format!("line {ln}: not JSON ({e})"))? else {
            return Err(format!("line {ln}: not a JSON object"));
        };
        let id = match m.get("id") {
            None | Some(Value::Null) => return Err(format!("line {ln}: no `id`")),
            Some(v) => to_json(v),
        };
        if !ids.insert(id.clone()) {
            return Err(format!("line {ln}: id {id} appears twice"));
        }
        let Some(Value::List(items)) = m.get("embedding") else {
            return Err(format!("line {ln}: no `embedding` list"));
        };
        if rows == 0 {
            dim = items.len();
            if dim == 0 {
                return Err(format!("line {ln}: an empty embedding"));
            }
        } else if items.len() != dim {
            return Err(format!(
                "line {ln}: {} components where the first row has {dim}",
                items.len()
            ));
        }
        let start = data.len();
        for item in items.iter() {
            match item {
                Value::Float(f) => data.push(*f),
                Value::Int(i) => data.push(*i as f64),
                other => return Err(format!("line {ln}: a component is not a number: {other:?}")),
            }
        }
        let row = &data[start..];
        if row.iter().any(|x| !x.is_finite()) {
            return Err(format!("line {ln}: a component is not a finite number"));
        }
        if norm(row) <= 0.0 {
            return Err(format!(
                "line {ln}: a zero vector has no direction for cosine; the engine would \
                 skip it and the truth would have to guess"
            ));
        }
        rows += 1;
    }
    if rows <= queries {
        return Err(format!(
            "{rows} row(s) cannot hold out {queries} queries and still index anything"
        ));
    }
    let queries_data = data.split_off((rows - queries) * dim);
    Ok((
        Vectors { dim, data },
        Vectors {
            dim,
            data: queries_data,
        },
    ))
}

/// A corpus, split into what is indexed and what is asked.
struct Dataset {
    /// `synthetic`, `lowrank` or `jsonl`.
    kind: &'static str,
    /// The synthetic seed; `None` for a file.
    seed: Option<u64>,
    /// The indexed vectors, `i` = row.
    base: Vectors,
    /// The held-out queries.
    queries: Vectors,
    /// The rig's scale label: `vec-<corpus>-<n>x<dim>`.
    scale: String,
}

/// A usable scale token (the rig's rule: ASCII alphanumerics, `-`, `_`, `.`).
fn scale_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The scale label a run's rig carries. The prefix does what Graphalytics'
/// `ga-` does: a vector corpus's size is never read as an SNB scale factor.
fn scale_label(corpus: &str, n: usize, dim: usize) -> String {
    let tail = format!("-{n}x{dim}");
    let mut corpus = scale_token(corpus);
    corpus.truncate(64usize.saturating_sub(4 + tail.len()));
    format!("vec-{corpus}{tail}")
}

/// Generate or read the corpus `--dataset` names.
fn dataset(spec: &DatasetSpec, queries: usize) -> Result<Dataset, String> {
    match spec {
        DatasetSpec::Synthetic { n, dim, seed } => Ok(Dataset {
            kind: "synthetic",
            seed: Some(*seed),
            base: synthetic_vectors(*n, *dim, *seed),
            queries: synthetic_vectors(queries, *dim, query_seed(*seed)),
            scale: scale_label("synthetic", *n, *dim),
        }),
        DatasetSpec::LowRank { n, dim, seed, rank } => Ok(Dataset {
            kind: "lowrank",
            seed: Some(*seed),
            base: lowrank_vectors(*n, *dim, *rank, *seed, *seed),
            queries: lowrank_vectors(queries, *dim, *rank, *seed, query_seed(*seed)),
            scale: scale_label(&format!("lowrank{rank}"), *n, *dim),
        }),
        DatasetSpec::Jsonl { path } => {
            let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let (base, queries) = read_jsonl(std::io::BufReader::new(f), queries)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("corpus")
                .to_string();
            let scale = scale_label(&stem, base.len(), base.dim);
            Ok(Dataset {
                kind: "jsonl",
                seed: None,
                base,
                queries,
                scale,
            })
        }
    }
}

// ─── The ground truth ────────────────────────────────────────────────────────

/// The exact top-`k` of every query, as `i`s, best first: cosine in `f64`
/// over the vectors exactly as loaded, ties to the smaller `i`. No engine call
/// is made here, and none may be: see the module documentation.
fn ground_truth(base: &Vectors, queries: &Vectors, k: usize) -> Vec<Vec<usize>> {
    let n = base.len();
    let k = k.min(n);
    let norms: Vec<f64> = (0..n).map(|i| norm(base.row(i))).collect();
    let better = |a: &(f64, usize), b: &(f64, usize)| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1));
    let mut scored: Vec<(f64, usize)> = Vec::with_capacity(n);
    (0..queries.len())
        .map(|qi| {
            let q = queries.row(qi);
            let qn = norm(q);
            scored.clear();
            for (i, vn) in norms.iter().enumerate() {
                let dot: f64 = base.row(i).iter().zip(q).map(|(a, b)| a * b).sum();
                scored.push((dot / (vn * qn), i));
            }
            if k == 0 {
                return Vec::new();
            }
            if k < n {
                scored.select_nth_unstable_by(k - 1, better);
                scored.truncate(k);
            }
            scored.sort_by(better);
            scored.iter().map(|s| s.1).collect()
        })
        .collect()
}

/// recall@k of one answer: `|got ∩ truth[..k]| / k`. A repeated answer
/// counts once — an engine that returned one right id ten times has found one
/// neighbour, not ten.
fn recall_at(got: &[usize], truth: &[usize], k: usize) -> f64 {
    if k == 0 {
        return f64::NAN;
    }
    let want: BTreeSet<usize> = truth.iter().take(k).copied().collect();
    let found: BTreeSet<usize> = got.iter().take(k).copied().collect();
    found.intersection(&want).count() as f64 / k as f64
}

/// The nearest-rank percentile of an ASCENDING sample; NaN when it is empty.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

// ─── The engine ──────────────────────────────────────────────────────────────

fn ms_since(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64() * 1000.0
}

/// A loaded graph.
struct Loaded {
    graph: Graph,
    /// The index DDL and every node, timed together.
    load_ms: f64,
    /// Whether the node ids the engine minted ascend with `i` — what makes
    /// its tie-break (node id) the truth's (`i`).
    ids_ascending: bool,
}

/// Buckets a filter column holds, 0 ..= 999: a selectivity is a whole number
/// of them.
const FILTER_BUCKETS: i64 = 1000;

/// Salt for the random filter column: ASCII `FILTERS!`.
const FILTER_SALT: u64 = 0x4649_4C54_4552_5321;

/// The two filter columns of a filtered run, by row.
#[derive(Debug, Clone, PartialEq)]
struct FilterColumns {
    /// A bucket independent of the vector: a RANDOM filter.
    r: Vec<i64>,
    /// The bucket of the row's first component by quantile: a CORRELATED
    /// filter, whose passing rows lie in one region of the space.
    c: Vec<i64>,
}

impl FilterColumns {
    fn of(base: &Vectors) -> FilterColumns {
        let n = base.len();
        let r = (0..n as u64)
            .map(|i| (splitmix(i ^ FILTER_SALT) % FILTER_BUCKETS as u64) as i64)
            .collect();
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|a, b| base.row(*a)[0].total_cmp(&base.row(*b)[0]).then(a.cmp(b)));
        let mut c = vec![0i64; n];
        for (rank, i) in order.into_iter().enumerate() {
            c[i] = ((rank as i64) * FILTER_BUCKETS) / (n.max(1) as i64);
        }
        FilterColumns { r, c }
    }

    fn column(&self, correlated: bool) -> &[i64] {
        if correlated { &self.c } else { &self.r }
    }
}

/// Build the graph: the index declared, then one `:V {i, e}` node per row,
/// each also carrying the filter columns `r` and `c` when given.
fn load_with(
    base: &Vectors,
    ddl_text: &str,
    build_threads: u32,
    cols: Option<&FilterColumns>,
) -> Result<Loaded, String> {
    let graph = Graph::new(Store::new(), Realm(1), Namespace(1));
    // APPLIED, and what the fairness stamp's thread cap rests on: with one
    // thread no morsel executor, so the build and every query run on this
    // thread; with more, the build's searches run across a pool that wide.
    if build_threads > 1 {
        graph.set_exec(Some(std::sync::Arc::new(ThreadScope(build_threads as usize))));
    } else {
        graph.set_exec(None);
    }
    let t0 = Instant::now();
    let ddl = parse_any(ddl_text).map_err(|e| format!("{ddl_text}: {e}"))?;
    run_stmt(&graph, &ddl, BTreeMap::new()).map_err(|e| format!("{ddl_text}: {e}"))?;
    let labels = vec!["V".to_string()];
    let mut last: Option<u64> = None;
    let mut ids_ascending = true;
    for i in 0..base.len() {
        let mut props = BTreeMap::new();
        props.insert(
            "i".to_string(),
            Value::Int(i64::try_from(i).map_err(|_| format!("row {i} has no i64 id"))?),
        );
        props.insert(
            "e".to_string(),
            Value::List(
                base.row(i)
                    .iter()
                    .map(|x| Value::Float(*x))
                    .collect::<Vec<_>>()
                    .into(),
            ),
        );
        if let Some(cols) = cols {
            props.insert("r".to_string(), Value::Int(cols.r[i]));
            props.insert("c".to_string(), Value::Int(cols.c[i]));
        }
        let id = graph
            .create_node(&labels, &props)
            .map_err(|e| format!("node {i}: {e}"))?;
        if last.is_some_and(|l| id <= l) {
            ids_ascending = false;
        }
        last = Some(id);
    }
    Ok(Loaded {
        graph,
        load_ms: ms_since(t0),
        ids_ascending,
    })
}

/// The engine's own answer for its version: `dbms.components`, which reports
/// the engram-graph crate's version.
fn engine_version(g: &Graph) -> Result<String, String> {
    let src = "CALL dbms.components() YIELD versions RETURN versions[0] AS v";
    let stmt = parse_any(src).map_err(|e| format!("{src}: {e}"))?;
    let r = run_stmt(g, &stmt, BTreeMap::new()).map_err(|e| format!("{src}: {e}"))?;
    match r.rows.first().and_then(|row| row.first()) {
        Some(Value::Str(v)) => Ok(format!("engram-graph/{v}")),
        other => Err(format!("{src} answered {other:?}, not a version")),
    }
}

/// The `i` of every hit, in rank order.
fn ids_of(hits: &[(Value, f64)]) -> Result<Vec<usize>, String> {
    hits.iter()
        .map(|(n, _)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => {
                    usize::try_from(*i).map_err(|_| format!("a hit carries i = {i}"))
                }
                other => Err(format!("a hit carries no integer `i`: {other:?}")),
            },
            other => Err(format!("a hit is not a node: {other:?}")),
        })
        .collect()
}

/// The word a plan's arm is recorded as.
fn arm_word(arm: VectorArm) -> &'static str {
    match arm {
        VectorArm::Exact => "exact",
        VectorArm::Ann { rebuilt: false } => "ann",
        VectorArm::Ann { rebuilt: true } => "ann_rebuilt",
        VectorArm::AnnThenExact { .. } => "ann_then_exact",
    }
}

/// How many queries each arm answered, by the plan's own account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Reported {
    ann: usize,
    ann_rebuilt: usize,
    exact: usize,
}

impl Reported {
    fn count(&mut self, arm: VectorArm) {
        match arm {
            VectorArm::Exact => self.exact += 1,
            VectorArm::Ann { rebuilt: false } => self.ann += 1,
            VectorArm::Ann { rebuilt: true } => self.ann_rebuilt += 1,
            // Only a FILTERED search tops up, and this harness runs none. Were
            // one to, its rows were scored exactly, so it counts as exact: an
            // approximate arm answered that way has not measured the HNSW.
            VectorArm::AnnThenExact { .. } => self.exact += 1,
        }
    }
}

/// One arm at one `k`.
#[derive(Debug, Clone, PartialEq)]
struct KResult {
    k: usize,
    queries: usize,
    recall_mean: f64,
    recall_min: f64,
    p50_ms: f64,
    p99_ms: f64,
    mean_ms: f64,
    max_ms: f64,
    reported: Reported,
}

/// Which arm a measurement asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArmKind {
    Ann,
    Exact,
}

impl ArmKind {
    fn name(self) -> &'static str {
        match self {
            ArmKind::Ann => "ann",
            ArmKind::Exact => "exact",
        }
    }
}

/// One arm over every `k`.
#[derive(Debug, Clone, PartialEq)]
struct ArmResult {
    kind: ArmKind,
    /// The crossover this arm set; `usize::MAX` for the exact arm.
    exact_max: usize,
    per_k: Vec<KResult>,
}

/// Measure one arm: the crossover set, then every query at every `k`, each
/// timed alone and scored against `truth` (one row per query, best first).
fn measure_arm(
    g: &Graph,
    kind: ArmKind,
    exact_max: usize,
    queries: &Vectors,
    ks: &[usize],
    truth: &[Vec<usize>],
) -> Result<ArmResult, String> {
    if truth.len() != queries.len() {
        return Err(format!(
            "{} truth rows for {} queries",
            truth.len(),
            queries.len()
        ));
    }
    g.set_vector_exact_max(exact_max);
    let mut per_k = Vec::with_capacity(ks.len());
    for &k in ks {
        let mut lat = Vec::with_capacity(queries.len());
        let mut recalls = Vec::with_capacity(queries.len());
        let mut reported = Reported::default();
        for (qi, want) in truth.iter().enumerate() {
            let q = queries.row(qi);
            let t0 = Instant::now();
            let (hits, plan) = g
                .vector_query(INDEX, k, q)
                .map_err(|e| format!("{} arm, k={k}, query {qi}: {e}", kind.name()))?;
            lat.push(ms_since(t0));
            reported.count(plan.arm);
            recalls.push(recall_at(&ids_of(&hits)?, want, k));
        }
        let n = recalls.len().max(1) as f64;
        let recall_mean = recalls.iter().sum::<f64>() / n;
        let recall_min = recalls.iter().copied().fold(f64::INFINITY, f64::min);
        let mean_ms = lat.iter().sum::<f64>() / n;
        lat.sort_by(f64::total_cmp);
        per_k.push(KResult {
            k,
            queries: recalls.len(),
            recall_mean,
            recall_min,
            p50_ms: percentile(&lat, 50.0),
            p99_ms: percentile(&lat, 99.0),
            mean_ms,
            max_ms: lat.last().copied().unwrap_or(f64::NAN),
            reported,
        });
    }
    Ok(ArmResult {
        kind,
        exact_max,
        per_k,
    })
}

/// The first query: the index built, and one answer.
#[derive(Debug, Clone, PartialEq)]
struct Build {
    ms: f64,
    arm: VectorArm,
    eligible: usize,
    skipped: usize,
}

/// The cold adopt (D3): the built index persisted beside the store, and a
/// second graph over the same store — a restart's — adopting it at its first
/// query instead of building its graph.
#[derive(Debug, Clone, PartialEq)]
struct Adopt {
    /// Writing the sidecar.
    persist_ms: f64,
    /// Its size.
    sidecar_bytes: u64,
    /// The second graph's first query: the adopt, and one answer.
    ms: f64,
    /// Whether that query adopted the sidecar (the engine's own counter).
    adopted: bool,
    /// Whether every query answers the same on both graphs.
    identical: bool,
}

/// Everything one run measured.
#[derive(Debug, Clone, PartialEq)]
struct Measured {
    load_ms: f64,
    ids_ascending: bool,
    truth_ms: f64,
    /// The truth the run SCORED against — the same rows `--truth-out` writes.
    truth: Vec<Vec<usize>>,
    engine_version: String,
    /// The DDL the run executed.
    index_ddl: String,
    /// What the index APPLIED, read back from its definition.
    applied: Applied,
    build: Build,
    adopt: Adopt,
    memory: Option<VectorIndexStats>,
    arms: Vec<ArmResult>,
    /// The filtered battery; empty unless `--filtered`.
    filtered: Vec<FilteredResult>,
}

/// One filter at one selectivity, at the smallest `k`.
#[derive(Debug, Clone, PartialEq)]
struct FilteredResult {
    /// `random` or `correlated`.
    filter: &'static str,
    selectivity: f64,
    /// The rows passing, exactly.
    passing: usize,
    k: usize,
    recall_mean: f64,
    recall_min: f64,
    p50_ms: f64,
    p99_ms: f64,
    /// Searches that returned fewer than `min(k, passing)` rows.
    short: usize,
    exact: usize,
    ann: usize,
    ann_then_exact: usize,
}

/// The mean recall a filtered search is held to: the plan's D2 budget.
const FILTERED_MIN_RECALL: f64 = 0.98;

/// The filtered battery: each filter at each selectivity, at the engine's
/// DEFAULT crossover so the engine chooses its own arm, every query scored at
/// `k` against the exact top `min(k, passing)` of the passing rows.
fn measure_filtered(
    g: &Graph,
    base: &Vectors,
    queries: &Vectors,
    cols: &FilterColumns,
    selectivities: &[f64],
    k: usize,
) -> Result<Vec<FilteredResult>, String> {
    g.set_vector_exact_max(engram_graph::VECTOR_EXACT_MAX_DEFAULT);
    let norms: Vec<f64> = (0..base.len()).map(|i| norm(base.row(i))).collect();
    let mut out = Vec::new();
    for correlated in [false, true] {
        let col = cols.column(correlated);
        for &s in selectivities {
            let below = (s * FILTER_BUCKETS as f64).round() as i64;
            let passing: Vec<usize> = (0..base.len()).filter(|i| col[*i] < below).collect();
            let want = k.min(passing.len());
            let filter = [VectorFilter {
                prop: if correlated { "c" } else { "r" }.to_string(),
                op: FilterOp::Lt,
                operand: Value::Int(below),
            }];
            let (mut recalls, mut lat, mut short) = (Vec::new(), Vec::new(), 0usize);
            let (mut exact, mut ann, mut topped) = (0usize, 0usize, 0usize);
            for qi in 0..queries.len() {
                let q = queries.row(qi);
                let qn = norm(q);
                let mut scored: Vec<(f64, usize)> = passing
                    .iter()
                    .map(|&i| {
                        let dot: f64 = base.row(i).iter().zip(q).map(|(a, b)| a * b).sum();
                        (dot / (norms[i] * qn), i)
                    })
                    .collect();
                scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
                scored.truncate(want);
                let truth: Vec<usize> = scored.into_iter().map(|(_, i)| i).collect();
                let t0 = Instant::now();
                let (hits, plan) = g
                    .vector_search(INDEX, k, q, &filter)
                    .map_err(|e| format!("filtered search, query {qi}: {e}"))?;
                lat.push(ms_since(t0));
                match plan.arm {
                    VectorArm::Exact => exact += 1,
                    VectorArm::Ann { .. } => ann += 1,
                    VectorArm::AnnThenExact { .. } => topped += 1,
                }
                let got = ids_of(&hits)?;
                if got.len() < want {
                    short += 1;
                }
                recalls.push(if want == 0 { 1.0 } else { recall_at(&got, &truth, want) });
            }
            let n = recalls.len().max(1) as f64;
            lat.sort_by(f64::total_cmp);
            out.push(FilteredResult {
                filter: if correlated { "correlated" } else { "random" },
                selectivity: s,
                passing: passing.len(),
                k,
                recall_mean: recalls.iter().sum::<f64>() / n,
                recall_min: recalls.iter().copied().fold(f64::INFINITY, f64::min),
                p50_ms: percentile(&lat, 50.0),
                p99_ms: percentile(&lat, 99.0),
                short,
                exact,
                ann,
                ann_then_exact: topped,
            });
        }
    }
    Ok(out)
}

/// The configuration an index applied, defaults filled in.
#[derive(Debug, Clone, PartialEq)]
struct Applied {
    m: usize,
    m0: usize,
    ef_construction: usize,
    /// `none`, `scalar` or `binary`.
    codes: String,
    expansion: f64,
}

impl Applied {
    /// Whether the codes rank lossily enough that an exhaustive scan is not
    /// exact: sign bits. (`int8` codes rescored at the oversample are.)
    fn lossy(&self) -> bool {
        self.codes == "binary"
    }

    fn of(g: &Graph) -> Result<Applied, String> {
        let Ok(Some(engram_graph::IndexDef::Vector { config, .. })) = g.index_def(INDEX) else {
            return Err(format!("index `{INDEX}` is not a vector index"));
        };
        let (m, _, efc) = engram_graph::hnsw::default_params();
        let m = config.hnsw_m.unwrap_or(m);
        Ok(Applied {
            m,
            m0: 2 * m,
            ef_construction: config.hnsw_ef_construction.unwrap_or(efc),
            codes: config.codes().as_str().to_string(),
            expansion: config.expansion(),
        })
    }
}

/// The whole measurement: truth, load, build, then the ANN arm and the exact
/// arm over the same queries.
fn measure(
    ds: &Dataset,
    ks: &[usize],
    ann_exact_max: usize,
    ddl: &str,
    build_threads: u32,
    filtered: &[f64],
) -> Result<Measured, String> {
    let kmax = ks.iter().copied().max().ok_or("no k to measure")?;
    let k0 = ks.iter().copied().min().ok_or("no k to measure")?;
    if ds.queries.len() == 0 {
        return Err("no queries to measure".to_string());
    }
    let t0 = Instant::now();
    let truth = ground_truth(&ds.base, &ds.queries, kmax);
    let truth_ms = ms_since(t0);

    let cols = (!filtered.is_empty()).then(|| FilterColumns::of(&ds.base));
    let loaded = load_with(&ds.base, ddl, build_threads, cols.as_ref())?;
    let g = &loaded.graph;
    let engine_version = engine_version(g)?;
    let applied = Applied::of(g)?;

    // The build: the ANN crossover set FIRST, so the first query builds the
    // HNSW the arm then measures, and is timed alone.
    g.set_vector_exact_max(ann_exact_max);
    let t0 = Instant::now();
    let (_, plan) = g
        .vector_query(INDEX, k0, ds.queries.row(0))
        .map_err(|e| format!("the warm-up query: {e}"))?;
    let build = Build {
        ms: ms_since(t0),
        arm: plan.arm,
        eligible: plan.eligible,
        skipped: plan.skipped,
    };
    let adopt = measure_adopt(g, &ds.queries, k0, ann_exact_max, build_threads)?;
    let memory = g
        .vector_index_stats(INDEX)
        .into_iter()
        .find(|s| s.dim == ds.base.dim);

    let ann = measure_arm(g, ArmKind::Ann, ann_exact_max, &ds.queries, ks, &truth)?;
    let exact = measure_arm(g, ArmKind::Exact, usize::MAX, &ds.queries, ks, &truth)?;
    let filtered = match &cols {
        Some(cols) => measure_filtered(g, &ds.base, &ds.queries, cols, filtered, k0)?,
        None => Vec::new(),
    };
    Ok(Measured {
        load_ms: loaded.load_ms,
        ids_ascending: loaded.ids_ascending,
        truth_ms,
        truth,
        engine_version,
        index_ddl: ddl.to_string(),
        applied,
        build,
        adopt,
        memory,
        arms: vec![ann, exact],
        filtered,
    })
}

/// The cold adopt: persist `g`'s index to a directory of its own, then time
/// a second graph over the same store adopting it at its first query, and
/// hold every query's answer on both graphs equal.
fn measure_adopt(g: &Graph, queries: &Vectors, k: usize, exact_max: usize, build_threads: u32) -> Result<Adopt, String> {
    let dir = std::env::temp_dir().join(format!("vecrecall-adopt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    g.set_retrieval_dir(Some(dir.clone()));
    let t0 = Instant::now();
    let written = g.persist_retrieval_indexes().map_err(|e| format!("the persist: {e}"))?;
    let persist_ms = ms_since(t0);
    g.set_retrieval_dir(None);
    if written != 1 {
        return Err(format!("the persist wrote {written} sidecars, not one"));
    }
    let sidecar_bytes = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum();
    let second = Graph::new(g.shared_store(), Realm(1), Namespace(1));
    if build_threads > 1 {
        second.set_exec(Some(std::sync::Arc::new(ThreadScope(build_threads as usize))));
    } else {
        second.set_exec(None);
    }
    second.set_vector_exact_max(exact_max);
    second.set_retrieval_dir(Some(dir.clone()));
    let ((first, ms), trace) = engram_observe::with_trace(|| {
        let t0 = Instant::now();
        let r = second.vector_query(INDEX, k, queries.row(0));
        (r, ms_since(t0))
    });
    first.map_err(|e| format!("the adopting query: {e}"))?;
    let adopted = trace.counters().get("graph.vector index adopted from its sidecar").copied().unwrap_or(0) == 1;
    let mut identical = true;
    for i in 0..queries.len() {
        let a = g.vector_query(INDEX, k, queries.row(i)).map_err(|e| format!("query {i}: {e}"))?.0;
        let b = second.vector_query(INDEX, k, queries.row(i)).map_err(|e| format!("query {i}: {e}"))?.0;
        identical &= a == b;
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(Adopt { persist_ms, sidecar_bytes, ms, adopted, identical })
}

// ─── The verdict ─────────────────────────────────────────────────────────────

/// The floor one arm's recall is held to. The exact arm must find every
/// true neighbour — unless the index holds SIGN BITS (`lossy`): its scan is
/// exhaustive, but it ranks by the codes before the exact rescore, so it is
/// held to the ANN floor, on the mean, like any approximate answer.
fn floor_of(kind: ArmKind, min_recall: f64, lossy: bool) -> f64 {
    match kind {
        ArmKind::Ann => min_recall,
        ArmKind::Exact if lossy => min_recall,
        ArmKind::Exact => 1.0,
    }
}

/// What is wrong with one arm's row, if anything. NaN fails every
/// comparison it meets, so each test is written to fail on it.
fn row_problems(kind: ArmKind, r: &KResult, min_recall: f64, lossy: bool) -> Vec<String> {
    let mut p = Vec::new();
    let k = r.k;
    if r.queries == 0 {
        p.push(format!("{} arm, k={k}: no query was measured", kind.name()));
        return p;
    }
    match kind {
        ArmKind::Ann => {
            if r.reported.exact > 0 {
                p.push(format!(
                    "ann arm, k={k}: {} of {} queries were answered by the EXACT arm, and an \
                     exact answer measures nothing approximate",
                    r.reported.exact, r.queries
                ));
            }
            if r.reported.ann_rebuilt > 0 {
                p.push(format!(
                    "ann arm, k={k}: the index was (re)built inside {} measured queries, so \
                     their latency is a build's",
                    r.reported.ann_rebuilt
                ));
            }
            if r.recall_mean.is_nan() || r.recall_mean < min_recall {
                p.push(format!(
                    "ann arm recall@{k} = {:.4}, below the floor {min_recall}",
                    r.recall_mean
                ));
            }
        }
        ArmKind::Exact => {
            let by_hnsw = r.reported.ann + r.reported.ann_rebuilt;
            if by_hnsw > 0 {
                p.push(format!(
                    "exact arm, k={k}: {by_hnsw} of {} queries were answered by the HNSW",
                    r.queries
                ));
            }
            if lossy {
                if r.recall_mean.is_nan() || r.recall_mean < min_recall {
                    p.push(format!(
                        "exact arm over sign bits recall@{k} = {:.4}, below the floor {min_recall}",
                        r.recall_mean
                    ));
                }
            } else if r.recall_min.is_nan() || r.recall_min < 1.0 {
                p.push(format!(
                    "exact arm recall@{k} = {:.4} (worst query {:.4}); the exact arm must \
                     find every true neighbour of every query",
                    r.recall_mean, r.recall_min
                ));
            }
        }
    }
    p
}

/// Every failure a run's measurements show, in words.
fn judge(m: &Measured, n: usize, dim: usize, min_recall: f64) -> Vec<String> {
    let mut f = Vec::new();
    if !m.ids_ascending {
        f.push(
            "the engine minted node ids that do not ascend with `i`, so its tie-break (node \
             id) and the truth's (`i`) can disagree"
                .to_string(),
        );
    }
    if m.build.arm != (VectorArm::Ann { rebuilt: true }) {
        f.push(format!(
            "the warm-up query did not build an HNSW (the plan reports `{}`), so build_ms \
             times no build",
            arm_word(m.build.arm)
        ));
    }
    if m.build.eligible != n {
        f.push(format!(
            "the index answered from {} vectors of the {n} loaded ({} skipped)",
            m.build.eligible, m.build.skipped
        ));
    }
    if !m.adopt.adopted {
        f.push("the second graph's first query did not adopt the persisted index, so adopt.ms times a build".to_string());
    }
    if !m.adopt.identical {
        f.push("the adopted index answered a query differently from the one it was persisted from".to_string());
    }
    match &m.memory {
        None => f.push(format!("the index published no stats for dimension {dim}")),
        Some(s) if s.live != n => f.push(format!(
            "the index stats report {} live vectors of the {n} loaded",
            s.live
        )),
        Some(_) => {}
    }
    for kind in [ArmKind::Ann, ArmKind::Exact] {
        if !m.arms.iter().any(|a| a.kind == kind) {
            f.push(format!("the {} arm was not measured", kind.name()));
        }
    }
    for arm in &m.arms {
        for r in &arm.per_k {
            f.extend(row_problems(arm.kind, r, min_recall, m.applied.lossy()));
        }
    }
    let floor = if m.applied.lossy() { min_recall } else { FILTERED_MIN_RECALL };
    for r in &m.filtered {
        if r.short > 0 {
            f.push(format!(
                "{} filter at {}: {} searches returned fewer than min(k, passing) rows",
                r.filter, r.selectivity, r.short
            ));
        }
        if r.recall_mean < floor {
            f.push(format!(
                "{} filter at {}: recall@{} = {:.4}, below the floor {floor}",
                r.filter, r.selectivity, r.k, r.recall_mean
            ));
        }
    }
    f
}

// ─── Stamps ──────────────────────────────────────────────────────────────────

/// A run's stamps, checked.
struct Stamps {
    rig: Rig,
    rig_check: RigCheck,
    fairness: Fairness,
    fairness_check: FairnessCheck,
    /// A mismatch the operator allowed: recorded, and the run FAILS.
    failures: Vec<String>,
}

/// What this process applied to the engine it measures. Nothing here is a
/// claim about a server started elsewhere: the engine is built in this
/// process, by [`load_with`].
fn in_process_fairness(build_threads: u32) -> EngineFairness {
    EngineFairness {
        cache_budget_mb: Figure {
            value: None,
            provenance: Provenance::Observed(
                "vecrecall: the engine is an in-process Graph over an in-memory Store \
                 (Store::new()); NO block cache is in circuit, so the stamped cache budget \
                 describes no knob"
                    .to_string(),
            ),
        },
        thread_cap: if build_threads > 1 {
            Figure::applied(
                build_threads,
                "vecrecall: the in-process Graph's morsel executor is a thread-scope pool of \
                 --build-threads workers; the index build runs its searches across it, and \
                 every query runs on the calling thread",
            )
        } else {
            Figure::applied(
                1,
                "vecrecall: the in-process Graph has NO morsel executor (set_exec(None)); \
                 the index build and every query run on the calling thread",
            )
        },
    }
}

/// Check the rig and the fairness block, and refuse a contradiction unless
/// the matching `--allow-*-mismatch` was given, in which case it is recorded
/// and fails the run.
fn stamp_with(
    cli: &Cli,
    rig: Rig,
    rig_check: RigCheck,
    engine: EngineFairness,
) -> Result<Stamps, String> {
    let mut failures = Vec::new();
    eprintln!("[vecrecall] rig: {}", rig.describe());
    eprintln!("[vecrecall] {}", rig_check.describe());
    if rig_check.status == RigStatus::Mismatch {
        let detail = rig_check.disagreements.join("; ");
        if !cli.allow_rig_mismatch {
            return Err(format!(
                "REFUSING to run: the rig stamp does not describe this machine ({detail}). \
                 A wrong stamp compares; fix --rig, or pass --allow-rig-mismatch to record \
                 the disagreement and fail the run"
            ));
        }
        failures.push(format!("rig mismatch, allowed and recorded: {detail}"));
    }
    let fairness = Fairness {
        thread_cap: cli.thread_cap,
        cache_budget_mb: cli.cache_mb,
        clients: 1,
        // No level runs on a clock: every arm is a fixed count of queries.
        seconds: 0,
    };
    let fairness_check = FairnessCheck::of(&fairness, engine);
    eprintln!("[vecrecall] {}", fairness_check.describe());
    if fairness_check.status == FairnessStatus::Mismatch {
        let detail = fairness_check.disagreements.join("; ");
        if !cli.allow_fairness_mismatch {
            return Err(format!(
                "REFUSING to run: the engine is not configured the way this run says it is \
                 ({detail}). Stamp what the engine runs with, or pass \
                 --allow-fairness-mismatch to record the disagreement and fail the run"
            ));
        }
        failures.push(format!("fairness mismatch, allowed and recorded: {detail}"));
    }
    Ok(Stamps {
        rig,
        rig_check,
        fairness,
        fairness_check,
        failures,
    })
}

// ─── The command line ────────────────────────────────────────────────────────

/// The arguments, parsed and checked for form.
#[derive(Debug, Clone, PartialEq)]
struct Cli {
    dataset: DatasetSpec,
    dataset_text: String,
    queries: usize,
    ks: Vec<usize>,
    rig: String,
    thread_cap: u32,
    cache_mb: u32,
    exact_max: usize,
    min_recall: f64,
    json: Option<PathBuf>,
    truth_out: Option<PathBuf>,
    /// `--index-options`: the OPTIONS map appended to the DDL, verbatim.
    index_options: Option<String>,
    /// `--build-threads`: the executor width the build runs across; 1 = none.
    build_threads: u32,
    /// `--filtered`: the selectivities of the filtered battery; empty = none.
    filtered: Vec<f64>,
    allow_rig_mismatch: bool,
    allow_fairness_mismatch: bool,
}

/// `--filtered 0.001,0.01,0.1`: fractions in (0, 1), ascending, each once, and
/// each a whole number of the thousand buckets.
fn parse_selectivities(s: &str) -> Result<Vec<f64>, String> {
    let mut out: Vec<f64> = Vec::new();
    for t in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let v: f64 = t
            .parse()
            .ok()
            .filter(|v: &f64| *v > 0.0 && *v < 1.0)
            .ok_or_else(|| format!("--filtered `{t}` is not a fraction between 0 and 1"))?;
        if ((v * FILTER_BUCKETS as f64).round() - v * FILTER_BUCKETS as f64).abs() > 1e-9 {
            return Err(format!("--filtered `{t}` is not a whole number of the {FILTER_BUCKETS} buckets"));
        }
        if out.last().is_some_and(|last| *last >= v) {
            return Err(format!("--filtered `{s}` must ascend, each once"));
        }
        out.push(v);
    }
    if out.is_empty() {
        return Err("--filtered names no selectivity".to_string());
    }
    Ok(out)
}

/// `--k 10,100`: positive, ascending, each once.
fn parse_ks(s: &str) -> Result<Vec<usize>, String> {
    let mut out = BTreeSet::new();
    for t in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let k = t
            .parse::<usize>()
            .ok()
            .filter(|k| *k > 0)
            .ok_or_else(|| format!("--k: `{t}` is not a positive whole number"))?;
        out.insert(k);
    }
    if out.is_empty() {
        return Err("--k names no k".to_string());
    }
    Ok(out.into_iter().collect())
}

fn rig_required() -> String {
    let names: Vec<&str> = KNOWN_RIGS.iter().map(|r| r.name).collect();
    format!(
        "--rig is REQUIRED: a recall or latency figure that cannot say which machine \
         produced it is uninterpretable. Known rigs: {}; a machine outside them is \
         described inline as name:node_type:cores:quota|none:mem_mb",
        names.join(", ")
    )
}

/// Parse the arguments (the program name excluded). An argument this binary
/// does not know is REFUSED: a misspelt `--min-recal 0.99` that was ignored
/// would run a different measurement from the one asked for.
fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut vals: BTreeMap<&str, &str> = BTreeMap::new();
    let mut allow_rig_mismatch = false;
    let mut allow_fairness_mismatch = false;
    let mut at = 0;
    while at < args.len() {
        let a = args[at].as_str();
        match a {
            "--allow-rig-mismatch" => allow_rig_mismatch = true,
            "--allow-fairness-mismatch" => allow_fairness_mismatch = true,
            f if VALUE_FLAGS.contains(&f) => {
                let Some(v) = args.get(at + 1) else {
                    return Err(format!("{f} needs a value"));
                };
                if vals.insert(f, v.as_str()).is_some() {
                    return Err(format!("{f} is given twice"));
                }
                at += 1;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        at += 1;
    }
    let Some(rig) = vals.get("--rig") else {
        return Err(rig_required());
    };
    let stamp = |k: &str, positive: bool| -> Result<u32, String> {
        let raw = vals.get(k).ok_or_else(|| {
            format!(
                "{k} is REQUIRED and has no default: the document states what the engine \
                 was given, and a defaulted figure describes an engine nobody ran"
            )
        })?;
        raw.parse::<u32>()
            .ok()
            .filter(|v| !positive || *v > 0)
            .ok_or_else(|| format!("{k} `{raw}` is not a {}whole number", if positive { "positive " } else { "" }))
    };
    let thread_cap = stamp("--thread-cap", true)?;
    let cache_mb = stamp("--cache-mb", false)?;
    let dataset_text = vals
        .get("--dataset")
        .ok_or("--dataset is REQUIRED: synthetic:<n>:<dim>:<seed> or jsonl:<path>")?
        .to_string();
    let dataset = parse_dataset(&dataset_text)?;
    let queries = vals
        .get("--queries")
        .ok_or("--queries is REQUIRED: how many held-out queries to ask")?;
    let queries = queries
        .parse::<usize>()
        .ok()
        .filter(|q| *q > 0)
        .ok_or_else(|| format!("--queries `{queries}` is not a positive whole number"))?;
    let ks = parse_ks(vals.get("--k").ok_or("--k is REQUIRED, e.g. --k 10,100")?)?;
    let exact_max = match vals.get("--exact-max") {
        None => 0,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("--exact-max `{raw}` is not a whole number"))?,
    };
    let min_recall = match vals.get("--min-recall") {
        None => DEFAULT_MIN_RECALL,
        Some(raw) => raw
            .parse::<f64>()
            .ok()
            .filter(|r| (0.0..=1.0).contains(r))
            .ok_or_else(|| format!("--min-recall `{raw}` is not a number in [0, 1]"))?,
    };
    Ok(Cli {
        dataset,
        dataset_text,
        queries,
        ks,
        rig: (*rig).to_string(),
        thread_cap,
        cache_mb,
        exact_max,
        min_recall,
        json: vals.get("--json").map(PathBuf::from),
        truth_out: vals.get("--truth-out").map(PathBuf::from),
        index_options: vals.get("--index-options").map(|s| (*s).to_string()),
        build_threads: match vals.get("--build-threads") {
            None => 1,
            Some(raw) => raw
                .parse::<u32>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| format!("--build-threads `{raw}` is not a positive whole number"))?,
        },
        filtered: match vals.get("--filtered") {
            None => Vec::new(),
            Some(raw) => parse_selectivities(raw)?,
        },
        allow_rig_mismatch,
        allow_fairness_mismatch,
    })
}

/// What the dataset makes impossible, refused before any engine exists.
fn validate(cli: &Cli, ds: &Dataset) -> Result<(), String> {
    let n = ds.base.len();
    if let Some(k) = cli.ks.iter().find(|k| **k > n) {
        return Err(format!(
            "k = {k} exceeds the {n} vectors indexed, so recall@{k} would be scored against \
             fewer than {k} true neighbours"
        ));
    }
    if cli.exact_max >= n {
        return Err(format!(
            "--exact-max {} is not below the {n} vectors indexed, so the ANN arm would be \
             answered exactly and measure nothing approximate",
            cli.exact_max
        ));
    }
    Ok(())
}

// ─── The document ────────────────────────────────────────────────────────────

/// Everything a vecrecall result document is made of.
struct DocParts<'a> {
    dataset: &'a str,
    kind: &'a str,
    seed: Option<u64>,
    n: usize,
    dim: usize,
    queries: usize,
    ks: &'a [usize],
    min_recall: f64,
    measured: &'a Measured,
    stamps: &'a Stamps,
    /// Every failure: the judge's and the stamps'.
    failures: &'a [String],
}

fn int(n: usize) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn str_list(items: &[String]) -> Value {
    Value::List(items.iter().cloned().map(Value::Str).collect::<Vec<_>>().into())
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// One arm's row at one `k`, with its verdict.
fn row_value(kind: ArmKind, r: &KResult, min_recall: f64, lossy: bool) -> Value {
    let problems = row_problems(kind, r, min_recall, lossy);
    map(vec![
        ("k", int(r.k)),
        ("queries", int(r.queries)),
        ("recall", Value::Float(r.recall_mean)),
        ("recall_min", Value::Float(r.recall_min)),
        ("floor", Value::Float(floor_of(kind, min_recall, lossy))),
        ("p50_ms", Value::Float(r.p50_ms)),
        ("p99_ms", Value::Float(r.p99_ms)),
        ("mean_ms", Value::Float(r.mean_ms)),
        ("max_ms", Value::Float(r.max_ms)),
        (
            "plan_arms",
            map(vec![
                ("ann", int(r.reported.ann)),
                ("ann_rebuilt", int(r.reported.ann_rebuilt)),
                ("exact", int(r.reported.exact)),
            ]),
        ),
        ("pass", Value::Bool(problems.is_empty())),
        ("problems", str_list(&problems)),
    ])
}

/// The result document, as text, through the engine's own JSON writer.
fn render_document(d: &DocParts<'_>) -> String {
    let m = d.measured;
    let s = d.stamps;
    let memory = match &m.memory {
        None => Value::Null,
        Some(st) => map(vec![
            ("dim", int(st.dim)),
            ("live", int(st.live)),
            ("pending", int(st.pending)),
            ("bytes", int(st.bytes)),
            (
                "bytes_per_vector",
                if st.live > 0 {
                    Value::Float(st.bytes as f64 / st.live as f64)
                } else {
                    Value::Null
                },
            ),
            ("f32_payload_bytes_per_vector", int(st.dim * 4)),
            ("has_ann", Value::Bool(st.has_ann)),
            (
                "source",
                Value::Str("Graph::vector_index_stats, read right after the build".to_string()),
            ),
        ]),
    };
    let (hm, hm0, hefc) = (m.applied.m, m.applied.m0, m.applied.ef_construction);
    let arms: Vec<Value> = m
        .arms
        .iter()
        .map(|a| {
            map(vec![
                ("arm", Value::Str(a.kind.name().to_string())),
                // null = unbounded (usize::MAX): every live vector scored.
                (
                    "exact_max",
                    if a.exact_max == usize::MAX {
                        Value::Null
                    } else {
                        int(a.exact_max)
                    },
                ),
                (
                    "results",
                    Value::List(
                        a.per_k
                            .iter()
                            .map(|r| row_value(a.kind, r, d.min_recall, m.applied.lossy()))
                            .collect::<Vec<_>>()
                            .into(),
                    ),
                ),
            ])
        })
        .collect();
    let mut families = BTreeMap::new();
    for f in engram_bench::catalogue::FAMILIES {
        families.insert(
            f.name.to_string(),
            Value::Str(format!("{:016x}", f.digest())),
        );
    }
    let doc = map(vec![
        ("tool", Value::Str("vecrecall".to_string())),
        ("workload", Value::Str("vecrecall".to_string())),
        ("engine", Value::Str("engram".to_string())),
        ("engine_version", Value::Str(m.engine_version.clone())),
        ("mode", Value::Str("in-process".to_string())),
        (
            "build_profile",
            Value::Str(if cfg!(debug_assertions) { "debug" } else { "release" }.to_string()),
        ),
        ("dataset", Value::Str(d.dataset.to_string())),
        ("dataset_kind", Value::Str(d.kind.to_string())),
        ("seed", d.seed.map_or(Value::Null, |x| Value::Str(x.to_string()))),
        ("n", int(d.n)),
        ("dim", int(d.dim)),
        ("queries", int(d.queries)),
        (
            "k",
            Value::List(d.ks.iter().map(|k| int(*k)).collect::<Vec<_>>().into()),
        ),
        ("similarity", Value::Str("cosine".to_string())),
        ("index_ddl", Value::Str(m.index_ddl.clone())),
        ("load_ms", Value::Float(m.load_ms)),
        ("ids_ascending", Value::Bool(m.ids_ascending)),
        (
            "ground_truth",
            map(vec![
                (
                    "method",
                    Value::Str(
                        "exact cosine in f64 over the vectors as loaded, computed by vecrecall \
                         with no engine call; ties to the smaller i"
                            .to_string(),
                    ),
                ),
                ("k", int(d.ks.iter().copied().max().unwrap_or(0))),
                ("ms", Value::Float(m.truth_ms)),
            ]),
        ),
        (
            "build",
            map(vec![
                ("ms", Value::Float(m.build.ms)),
                ("plan_arm", Value::Str(arm_word(m.build.arm).to_string())),
                ("eligible", int(m.build.eligible)),
                ("skipped", int(m.build.skipped)),
                (
                    "note",
                    Value::Str(
                        "the first query: builds the index and answers once; EXCLUDED from \
                         every latency"
                            .to_string(),
                    ),
                ),
            ]),
        ),
        (
            "adopt",
            map(vec![
                ("persist_ms", Value::Float(m.adopt.persist_ms)),
                ("sidecar_bytes", int(m.adopt.sidecar_bytes as usize)),
                ("ms", Value::Float(m.adopt.ms)),
                ("adopted", Value::Bool(m.adopt.adopted)),
                ("answers_identical", Value::Bool(m.adopt.identical)),
                (
                    "note",
                    Value::Str(
                        "a second graph over the same store, as a restart opens one: its first query \
                         adopts the persisted index — reading the column and holding each row to the \
                         loaded base — instead of building its graph (the plan's cold-adopt budget)"
                            .to_string(),
                    ),
                ),
            ]),
        ),
        ("memory", memory),
        (
            "hnsw",
            map(vec![
                ("m", int(hm)),
                ("m0", int(hm0)),
                ("ef_construction", int(hefc)),
                ("quantization", Value::Str(m.applied.codes.clone())),
                ("search_expansion", Value::Float(m.applied.expansion)),
                (
                    "source",
                    Value::Str(
                        "the index's definition (Graph::index_def), defaults filled in: what \
                         the index applied, whatever the DDL declared"
                            .to_string(),
                    ),
                ),
            ]),
        ),
        ("min_recall", Value::Float(d.min_recall)),
        ("arms", Value::List(arms.into())),
        (
            "filtered",
            Value::List(
                m.filtered
                    .iter()
                    .map(|r| {
                        map(vec![
                            ("filter", Value::Str(r.filter.to_string())),
                            ("selectivity", Value::Float(r.selectivity)),
                            ("passing", int(r.passing)),
                            ("k", int(r.k)),
                            ("recall_mean", Value::Float(r.recall_mean)),
                            ("recall_min", Value::Float(r.recall_min)),
                            ("p50_ms", Value::Float(r.p50_ms)),
                            ("p99_ms", Value::Float(r.p99_ms)),
                            ("short", int(r.short)),
                            (
                                "plan",
                                map(vec![
                                    ("exact", int(r.exact)),
                                    ("ann", int(r.ann)),
                                    ("ann_then_exact", int(r.ann_then_exact)),
                                ]),
                            ),
                        ])
                    })
                    .collect::<Vec<_>>()
                    .into(),
            ),
        ),
        ("rig", s.rig.to_value()),
        ("rig_check", s.rig_check.to_value()),
        (
            "fairness",
            from_json(&s.fairness.to_json()).unwrap_or(Value::Null),
        ),
        ("fairness_check", s.fairness_check.to_value()),
        (
            "catalogue_digest",
            Value::Str(format!("{:016x}", engram_bench::catalogue::digest())),
        ),
        ("catalogue_families", Value::Map(families)),
        ("catalogue_family", Value::Null),
        ("failures", str_list(d.failures)),
        ("pass", Value::Bool(d.failures.is_empty())),
    ]);
    let mut text = to_json(&doc);
    text.push('\n');
    text
}

/// The truth the run scored against: one `{"query": q, "ids": [...]}` line
/// per query, `ids` the `i`s best first.
fn truth_lines(truth: &[Vec<usize>]) -> String {
    let mut out = String::new();
    for (q, ids) in truth.iter().enumerate() {
        out.push_str(&to_json(&map(vec![
            ("query", int(q)),
            (
                "ids",
                Value::List(ids.iter().map(|i| int(*i)).collect::<Vec<_>>().into()),
            ),
        ])));
        out.push('\n');
    }
    out
}

/// The human summary.
fn summarize(m: &Measured, min_recall: f64) {
    eprintln!(
        "[vecrecall] {} (in process); load {:.1} ms, ground truth {:.1} ms (f64, outside the engine)",
        m.engine_version, m.load_ms, m.truth_ms
    );
    eprintln!(
        "[vecrecall] build {:.1} ms: the first query, plan `{}`, {} eligible, {} skipped",
        m.build.ms,
        arm_word(m.build.arm),
        m.build.eligible,
        m.build.skipped
    );
    match &m.memory {
        Some(s) => eprintln!(
            "[vecrecall] index {} live, {} pending, {} bytes, {:.1} B/vector ({} of them the f32 \
             payload), hnsw {}",
            s.live,
            s.pending,
            s.bytes,
            s.bytes as f64 / s.live.max(1) as f64,
            s.dim * 4,
            if s.has_ann { "yes" } else { "no" }
        ),
        None => eprintln!("[vecrecall] index: no stats published"),
    }
    for a in &m.arms {
        for r in &a.per_k {
            let ok = row_problems(a.kind, r, min_recall, m.applied.lossy()).is_empty();
            eprintln!(
                "[vecrecall] {:<5} k={:<5} recall {:.4} (min {:.4}, floor {})  p50 {:.3} ms  \
                 p99 {:.3} ms  plan ann {} / ann_rebuilt {} / exact {}  {}",
                a.kind.name(),
                r.k,
                r.recall_mean,
                r.recall_min,
                floor_of(a.kind, min_recall, m.applied.lossy()),
                r.p50_ms,
                r.p99_ms,
                r.reported.ann,
                r.reported.ann_rebuilt,
                r.reported.exact,
                if ok { "ok" } else { "FAIL" }
            );
        }
    }
    for r in &m.filtered {
        eprintln!(
            "[vecrecall] filtered {:<10} {:>6.3}  passing {:>7}  recall@{} {:.4} (min {:.4})  p50 {:.3} ms  \
             p99 {:.3} ms  short {}  plan exact {} / ann {} / ann_then_exact {}",
            r.filter,
            r.selectivity,
            r.passing,
            r.k,
            r.recall_mean,
            r.recall_min,
            r.p50_ms,
            r.p99_ms,
            r.short,
            r.exact,
            r.ann,
            r.ann_then_exact
        );
    }
}

/// A refusal: said, and exit 2, with no document.
fn refuse(msg: &str) -> ! {
    eprintln!("[vecrecall] {msg}");
    eprintln!("[vecrecall] `vecrecall --help` prints the usage");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    let cli = parse_args(&args).unwrap_or_else(|e| refuse(&e));
    // The rig's FORM before any corpus is read or generated: a typo costs
    // nothing now, and a whole corpus read later.
    if let Err(e) = Rig::from_spec(&cli.rig, "vec") {
        refuse(&format!("--rig: {e}"));
    }
    let ds = dataset(&cli.dataset, cli.queries).unwrap_or_else(|e| refuse(&e));
    validate(&cli, &ds).unwrap_or_else(|e| refuse(&e));
    let rig = Rig::from_spec(&cli.rig, &ds.scale).unwrap_or_else(|e| refuse(&format!("--rig: {e}")));
    let rig_check = RigCheck::observe(&rig);
    let stamps =
        stamp_with(&cli, rig, rig_check, in_process_fairness(cli.build_threads))
            .unwrap_or_else(|e| refuse(&e));
    let (n, dim) = (ds.base.len(), ds.base.dim);
    eprintln!(
        "[vecrecall] {}: {n} vectors x {dim} dims indexed, {} held-out queries, k {:?}, ann \
         arm at exact_max {}",
        cli.dataset_text,
        ds.queries.len(),
        cli.ks,
        cli.exact_max
    );

    let ddl = index_ddl_with(cli.index_options.as_deref(), !cli.filtered.is_empty());
    let measured = match measure(&ds, &cli.ks, cli.exact_max, &ddl, cli.build_threads, &cli.filtered) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("[vecrecall] {e}");
            std::process::exit(1);
        }
    };
    let mut failures = judge(&measured, n, dim, cli.min_recall);
    failures.extend(stamps.failures.iter().cloned());
    summarize(&measured, cli.min_recall);

    let doc = render_document(&DocParts {
        dataset: &cli.dataset_text,
        kind: ds.kind,
        seed: ds.seed,
        n,
        dim,
        queries: ds.queries.len(),
        ks: &cli.ks,
        min_recall: cli.min_recall,
        measured: &measured,
        stamps: &stamps,
        failures: &failures,
    });
    if let Some(p) = &cli.truth_out {
        if let Err(e) = std::fs::write(p, truth_lines(&measured.truth)) {
            eprintln!("[vecrecall] cannot write {}: {e}", p.display());
            std::process::exit(1);
        }
        eprintln!("[vecrecall] ground truth written to {}", p.display());
    }
    match &cli.json {
        Some(p) => {
            if let Err(e) = std::fs::write(p, &doc) {
                eprintln!("[vecrecall] cannot write {}: {e}", p.display());
                std::process::exit(1);
            }
            eprintln!("[vecrecall] report written to {}", p.display());
        }
        None => print!("{doc}"),
    }
    if failures.is_empty() {
        eprintln!("\nPASS: the exact arm found every true neighbour, and the ANN arm cleared its floor");
    } else {
        eprintln!("\nFAIL");
        for f in &failures {
            eprintln!("   - {f}");
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_bench::report::observe_machine_at;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    fn full_args() -> Vec<&'static str> {
        vec![
            "--dataset",
            "synthetic:500:8:1",
            "--queries",
            "5",
            "--k",
            "10",
            "--rig",
            "t:local:4:none:1024",
            "--thread-cap",
            "1",
            "--cache-mb",
            "0",
        ]
    }

    /// The brute force, written again: both sides normalised FIRST, then
    /// dotted, and every row fully sorted — a different computation from
    /// `ground_truth`'s selection over `dot / (|v| |q|)`.
    fn brute_force(base: &Vectors, queries: &Vectors, k: usize) -> Vec<Vec<usize>> {
        (0..queries.len())
            .map(|qi| {
                let q = queries.row(qi);
                let qn = norm(q);
                let mut all: Vec<(f64, usize)> = (0..base.len())
                    .map(|i| {
                        let v = base.row(i);
                        let vn = norm(v);
                        (v.iter().zip(q).map(|(a, b)| (a / vn) * (b / qn)).sum(), i)
                    })
                    .collect();
                all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
                all.into_iter().take(k).map(|s| s.1).collect()
            })
            .collect()
    }

    #[test]
    fn the_ground_truth_is_a_brute_force_the_engine_never_touches() {
        let base = synthetic_vectors(300, 6, 11);
        let queries = synthetic_vectors(9, 6, query_seed(11));
        let truth = ground_truth(&base, &queries, 25);
        assert_eq!(truth.len(), 9);
        assert!(truth.iter().all(|t| t.len() == 25));
        assert_eq!(truth, brute_force(&base, &queries, 25));
        // Asking for more than the population returns the whole population.
        assert!(ground_truth(&base, &queries, 1_000).iter().all(|t| t.len() == 300));
    }

    #[test]
    fn a_tie_in_the_ground_truth_goes_to_the_smaller_i() {
        // Rows 0, 2 and 3 all point along x, so all three have cosine exactly
        // 1 with the query; row 1 is orthogonal.
        let base = Vectors {
            dim: 2,
            data: vec![3.0, 0.0, 0.0, 1.0, 1.0, 0.0, 2.0, 0.0],
        };
        let q = Vectors {
            dim: 2,
            data: vec![1.0, 0.0],
        };
        assert_eq!(ground_truth(&base, &q, 3), vec![vec![0, 2, 3]]);
        assert_eq!(ground_truth(&base, &q, 2), vec![vec![0, 2]]);
    }

    #[test]
    fn a_wrong_truth_makes_the_reported_recall_drop() {
        let base = synthetic_vectors(400, 8, 3);
        let queries = synthetic_vectors(10, 8, query_seed(3));
        let truth = ground_truth(&base, &queries, 10);
        let loaded = load_with(&base, INDEX_DDL, 1, None).expect("the corpus loads");
        let g = &loaded.graph;

        let right = measure_arm(g, ArmKind::Exact, usize::MAX, &queries, &[10], &truth)
            .expect("the exact arm runs");
        assert_eq!(right.per_k[0].recall_min, 1.0, "{right:?}");
        assert_eq!(right.per_k[0].reported.exact, 10, "{right:?}");

        // The same answers, scored against each query's NEIGHBOUR's truth.
        let mut shuffled = truth.clone();
        shuffled.rotate_left(1);
        let wrong = measure_arm(g, ArmKind::Exact, usize::MAX, &queries, &[10], &shuffled)
            .expect("the exact arm runs");
        assert!(
            wrong.per_k[0].recall_mean < 0.5,
            "a wrong truth must not be agreed with: {wrong:?}"
        );
        assert!(!row_problems(ArmKind::Exact, &wrong.per_k[0], 0.95, false).is_empty());
    }

    #[test]
    fn a_build_inside_the_measured_queries_is_caught() {
        // No warm-up here, so the ANN arm's FIRST measured query builds the
        // HNSW — and the plan says so, and the row fails for it.
        let base = synthetic_vectors(300, 8, 4);
        let queries = synthetic_vectors(4, 8, query_seed(4));
        let truth = ground_truth(&base, &queries, 5);
        let loaded = load_with(&base, INDEX_DDL, 1, None).expect("the corpus loads");
        let ann = measure_arm(&loaded.graph, ArmKind::Ann, 0, &queries, &[5], &truth)
            .expect("the ann arm runs");
        let r = &ann.per_k[0];
        assert_eq!(r.reported.ann_rebuilt, 1, "{r:?}");
        assert_eq!(r.reported.ann, 3, "{r:?}");
        let problems = row_problems(ArmKind::Ann, r, 0.0, false);
        assert!(
            problems.iter().any(|p| p.contains("(re)built")),
            "{problems:?}"
        );
        // And an "ANN" arm the planner answered exactly is not an ANN result.
        let exactly = measure_arm(&loaded.graph, ArmKind::Ann, usize::MAX, &queries, &[5], &truth)
            .expect("runs");
        let problems = row_problems(ArmKind::Ann, &exactly.per_k[0], 0.0, false);
        assert!(problems.iter().any(|p| p.contains("EXACT arm")), "{problems:?}");
    }

    #[test]
    fn recall_is_intersection_over_k_and_a_repeat_counts_once() {
        assert_eq!(recall_at(&[1, 2, 3], &[3, 2, 1], 3), 1.0);
        assert_eq!(recall_at(&[1, 9, 8], &[1, 2, 3], 3), 1.0 / 3.0);
        assert_eq!(recall_at(&[1, 1, 1], &[1, 2, 3], 3), 1.0 / 3.0);
        // Only the first k of the truth are the neighbours asked for.
        assert_eq!(recall_at(&[4], &[1, 2, 3, 4], 1), 0.0);
        // Fewer answers than k are counted against k.
        assert_eq!(recall_at(&[1], &[1, 2], 2), 0.5);
        assert!(recall_at(&[], &[], 0).is_nan());
    }

    #[test]
    fn the_percentiles_are_nearest_rank() {
        let s: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&s, 50.0), 50.0);
        assert_eq!(percentile(&s, 99.0), 99.0);
        let few = [1.0, 2.0, 3.0];
        assert_eq!(percentile(&few, 50.0), 2.0);
        assert_eq!(percentile(&few, 99.0), 3.0);
        assert!(percentile(&[], 50.0).is_nan());
    }

    #[test]
    fn a_lowrank_set_is_seeded_and_lives_near_its_rank() {
        let a = lowrank_vectors(50, 64, 4, 9, 9);
        let b = lowrank_vectors(50, 64, 4, 9, 9);
        assert_eq!(a, b, "the same seed, the same set");
        assert_eq!((a.len(), a.dim), (50, 64));
        assert!(a.data.iter().all(|x| x.is_finite()));
        let q = lowrank_vectors(5, 64, 4, 9, query_seed(9));
        assert_ne!(q.row(0), a.row(0), "queries come from another latent stream");
        // Near its rank: the component of a row off the span of the first
        // eight rows (Gram-Schmidt; twice the rank, so the span holds the
        // latent's whatever the draws) is the noise's size, not the signal's.
        let mut basis: Vec<Vec<f64>> = Vec::new();
        for i in 0..8 {
            let mut v = a.row(i).to_vec();
            for u in &basis {
                let d: f64 = v.iter().zip(u).map(|(x, y)| x * y).sum();
                v.iter_mut().zip(u).for_each(|(x, y)| *x -= d * y);
            }
            let nv = norm(&v);
            basis.push(v.iter().map(|x| x / nv).collect());
        }
        for i in 10..20 {
            let mut v = a.row(i).to_vec();
            for u in &basis {
                let d: f64 = v.iter().zip(u).map(|(x, y)| x * y).sum();
                v.iter_mut().zip(u).for_each(|(x, y)| *x -= d * y);
            }
            let off = norm(&v) / norm(a.row(i));
            assert!(off < 0.35, "row {i}: {off} of it lies off the span");
        }
        // The uniform set has no such span.
        let u = synthetic_vectors(20, 64, 9);
        let mut v = u.row(10).to_vec();
        let mut basis_u: Vec<Vec<f64>> = Vec::new();
        for i in 0..8 {
            let mut w = u.row(i).to_vec();
            for e in &basis_u {
                let d: f64 = w.iter().zip(e).map(|(x, y)| x * y).sum();
                w.iter_mut().zip(e).for_each(|(x, y)| *x -= d * y);
            }
            let nw = norm(&w);
            basis_u.push(w.iter().map(|x| x / nw).collect());
        }
        for e in &basis_u {
            let d: f64 = v.iter().zip(e).map(|(x, y)| x * y).sum();
            v.iter_mut().zip(e).for_each(|(x, y)| *x -= d * y);
        }
        assert!(norm(&v) / norm(u.row(10)) > 0.8);
    }

    #[test]
    fn a_dataset_spec_is_one_of_two_forms_or_refused() {
        assert_eq!(
            parse_dataset("synthetic:2000:16:7"),
            Ok(DatasetSpec::Synthetic {
                n: 2000,
                dim: 16,
                seed: 7
            })
        );
        assert_eq!(
            parse_dataset("lowrank:2000:16:7:4"),
            Ok(DatasetSpec::LowRank {
                n: 2000,
                dim: 16,
                seed: 7,
                rank: 4
            })
        );
        for bad in ["lowrank:10:4:1", "lowrank:10:4:1:0", "lowrank:10:4:1:5", "lowrank:10:4:x:2"] {
            assert!(parse_dataset(bad).is_err(), "{bad} should be refused");
        }
        assert_eq!(
            parse_dataset("jsonl:/data/x.jsonl"),
            Ok(DatasetSpec::Jsonl {
                path: PathBuf::from("/data/x.jsonl")
            })
        );
        for bad in [
            "parquet:/x",
            "synthetic",
            "synthetic:10:4",
            "synthetic:10:4:1:9",
            "synthetic:0:4:1",
            "synthetic:10:0:1",
            "synthetic:ten:4:1",
            "synthetic:10:4:-1",
            "jsonl:",
            "",
        ] {
            assert!(parse_dataset(bad).is_err(), "`{bad}` must be refused");
        }
    }

    #[test]
    fn the_synthetic_stream_is_seeded_uniform_and_its_queries_are_held_out() {
        let a = synthetic_vectors(200, 16, 7);
        assert_eq!(a, synthetic_vectors(200, 16, 7), "one seed, one corpus");
        assert_ne!(a, synthetic_vectors(200, 16, 8));
        assert!(a.data.iter().all(|x| (-1.0..1.0).contains(x)));
        let mean = a.data.iter().sum::<f64>() / a.data.len() as f64;
        assert!(mean.abs() < 0.05, "uniform on [-1, 1) centres on 0: {mean}");
        // Neighbouring vectors share no run of components (the shifted-key
        // correlation the per-vector keying has past 31 dims).
        let wide = synthetic_vectors(3, 128, 7);
        assert!(!wide.row(1)[..64].iter().zip(&wide.row(0)[31..95]).all(|(x, y)| x == y));
        let q = synthetic_vectors(20, 16, query_seed(7));
        for qi in 0..q.len() {
            assert!((0..a.len()).all(|i| a.row(i) != q.row(qi)), "query {qi} is indexed");
        }
    }

    #[test]
    fn a_jsonl_corpus_holds_out_its_tail_and_refuses_what_it_cannot_score() {
        let text = "{\"id\": \"a\", \"embedding\": [1, 0]}\n\n\
                    {\"id\": 2, \"embedding\": [0.5, 0.5]}\n\
                    {\"id\": \"c\", \"embedding\": [0, 1]}\n";
        let (base, q) = read_jsonl(std::io::Cursor::new(text), 1).expect("reads");
        assert_eq!((base.len(), base.dim, q.len()), (2, 2, 1));
        assert_eq!(base.row(1), &[0.5, 0.5]);
        assert_eq!(q.row(0), &[0.0, 1.0], "the LAST line is the query");

        let refuse = |t: &str, q: usize| read_jsonl(std::io::Cursor::new(t.to_string()), q);
        assert!(refuse(text, 3).is_err(), "nothing left to index");
        assert!(refuse("{\"embedding\": [1, 0]}\n{\"id\": 1, \"embedding\": [1, 1]}", 1).is_err());
        assert!(refuse("{\"id\": 1}\n{\"id\": 2, \"embedding\": [1, 1]}", 1).is_err());
        assert!(refuse("{\"id\": 1, \"embedding\": [1, 0]}\n{\"id\": 1, \"embedding\": [1, 1]}", 1).is_err());
        assert!(refuse("{\"id\": 1, \"embedding\": [1, 0]}\n{\"id\": 2, \"embedding\": [1]}", 1).is_err());
        assert!(refuse("{\"id\": 1, \"embedding\": [0, 0]}\n{\"id\": 2, \"embedding\": [1, 1]}", 1).is_err());
        assert!(refuse("{\"id\": 1, \"embedding\": [1, \"x\"]}\n{\"id\": 2, \"embedding\": [1, 1]}", 1).is_err());
        assert!(refuse("not json\n", 0).is_err());
    }

    #[test]
    fn the_arguments_refuse_a_missing_stamp_and_an_unknown_flag() {
        assert!(parse_args(&args(&full_args())).is_ok());
        let without = |flag: &str| -> Vec<String> {
            let a = full_args();
            let at = a.iter().position(|x| *x == flag).expect("present");
            let mut out = args(&a);
            out.drain(at..at + 2);
            out
        };
        let e = parse_args(&without("--rig")).unwrap_err();
        assert!(e.contains("--rig is REQUIRED"), "{e}");
        for f in ["--thread-cap", "--cache-mb", "--dataset", "--queries", "--k"] {
            let e = parse_args(&without(f)).unwrap_err();
            assert!(e.contains(f), "{f}: {e}");
        }
        let mut typo = args(&full_args());
        typo.extend(args(&["--min-recal", "0.99"]));
        assert!(parse_args(&typo).unwrap_err().contains("--min-recal"));
        let mut twice = args(&full_args());
        twice.extend(args(&["--k", "5"]));
        assert!(parse_args(&twice).unwrap_err().contains("twice"));
        let mut floor = args(&full_args());
        floor.extend(args(&["--min-recall", "1.5"]));
        assert!(parse_args(&floor).is_err());
        assert_eq!(parse_ks("100, 10,10"), Ok(vec![10, 100]));
        assert!(parse_ks("10,0").is_err() && parse_ks(",").is_err());
    }

    fn fixture_measured() -> Measured {
        let row = |recall_mean: f64, recall_min: f64, reported: Reported| KResult {
            k: 10,
            queries: 4,
            recall_mean,
            recall_min,
            p50_ms: 0.5,
            p99_ms: 0.9,
            mean_ms: 0.6,
            max_ms: 0.9,
            reported,
        };
        Measured {
            load_ms: 1.0,
            ids_ascending: true,
            truth_ms: 1.0,
            truth: vec![vec![0; 10]; 4],
            engine_version: "engram-graph/0.0.0".to_string(),
            index_ddl: INDEX_DDL.to_string(),
            applied: Applied {
                m: 24,
                m0: 48,
                ef_construction: 200,
                codes: "none".to_string(),
                expansion: 2.0,
            },
            build: Build {
                ms: 5.0,
                arm: VectorArm::Ann { rebuilt: true },
                eligible: 100,
                skipped: 0,
            },
            adopt: Adopt { persist_ms: 1.0, sidecar_bytes: 1_000, ms: 2.0, adopted: true, identical: true },
            memory: Some(VectorIndexStats {
                dim: 8,
                live: 100,
                pending: 0,
                bytes: 12_345,
                has_ann: true,
                quantized: false,
                binary: false,
            }),
            arms: vec![
                ArmResult {
                    kind: ArmKind::Ann,
                    exact_max: 0,
                    per_k: vec![row(0.97, 0.9, Reported { ann: 4, ..Reported::default() })],
                },
                ArmResult {
                    kind: ArmKind::Exact,
                    exact_max: usize::MAX,
                    per_k: vec![row(1.0, 1.0, Reported { exact: 4, ..Reported::default() })],
                },
            ],
            filtered: Vec::new(),
        }
    }

    #[test]
    fn the_judge_names_an_adopt_that_built_or_answered_differently() {
        let mut m = fixture_measured();
        assert!(judge(&m, 100, 8, 0.9).iter().all(|f| !f.contains("adopt")), "the fixture adopts");
        m.adopt.adopted = false;
        assert!(judge(&m, 100, 8, 0.9).iter().any(|f| f.contains("did not adopt")));
        m.adopt.adopted = true;
        m.adopt.identical = false;
        assert!(judge(&m, 100, 8, 0.9).iter().any(|f| f.contains("answered a query differently")));
    }

    #[test]
    fn the_judge_names_a_short_or_low_filtered_answer() {
        let row = |filter: &'static str, recall_mean: f64, short: usize| FilteredResult {
            filter,
            selectivity: 0.1,
            passing: 10,
            k: 10,
            recall_mean,
            recall_min: recall_mean,
            p50_ms: 1.0,
            p99_ms: 2.0,
            short,
            exact: 4,
            ann: 0,
            ann_then_exact: 0,
        };
        let mut m = fixture_measured();
        m.filtered = vec![row("random", 1.0, 0)];
        assert_eq!(judge(&m, 100, 8, 0.95), Vec::<String>::new());
        m.filtered = vec![row("random", 0.97, 0), row("correlated", 1.0, 2)];
        let f = judge(&m, 100, 8, 0.95);
        assert!(f.iter().any(|x| x.contains("random filter at 0.1: recall@10 = 0.9700")), "{f:?}");
        assert!(f.iter().any(|x| x.contains("correlated filter at 0.1: 2 searches returned fewer")), "{f:?}");
        assert_eq!(f.len(), 2, "{f:?}");
    }

    #[test]
    fn the_judge_passes_a_clean_run_and_names_every_failure() {
        let clean = fixture_measured();
        assert_eq!(judge(&clean, 100, 8, 0.95), Vec::<String>::new());

        let mut bad = fixture_measured();
        bad.arms[0].per_k[0].recall_mean = 0.90;
        bad.arms[0].per_k[0].reported = Reported { ann: 3, ann_rebuilt: 0, exact: 1 };
        bad.arms[1].per_k[0].recall_mean = 0.99;
        bad.arms[1].per_k[0].recall_min = 0.9;
        bad.build.arm = VectorArm::Exact;
        bad.build.eligible = 99;
        bad.ids_ascending = false;
        let f = judge(&bad, 100, 8, 0.95);
        for needle in [
            "below the floor",
            "answered by the EXACT arm",
            "exact arm recall@10",
            "did not build an HNSW",
            "99 vectors of the 100",
            "do not ascend",
        ] {
            assert!(f.iter().any(|x| x.contains(needle)), "`{needle}` missing from {f:?}");
        }

        // A NaN recall fails; it does not slip past a `<`.
        let mut nan = fixture_measured();
        nan.arms[0].per_k[0].recall_mean = f64::NAN;
        assert!(!judge(&nan, 100, 8, 0.95).is_empty());
        // And an arm that was never measured is a failure, not an absence.
        let mut one = fixture_measured();
        one.arms.pop();
        assert!(judge(&one, 100, 8, 0.95).iter().any(|x| x.contains("exact arm was not measured")));
    }

    fn fixture_stamps(thread_cap: &str, allow: bool) -> Result<Stamps, String> {
        let mut a = full_args();
        let at = a.iter().position(|x| *x == "--thread-cap").expect("present");
        a[at + 1] = thread_cap;
        if allow {
            a.push("--allow-fairness-mismatch");
        }
        let cli = parse_args(&args(&a)).expect("parses");
        let rig = Rig::from_spec(&cli.rig, "vec-synthetic-500x8").expect("an inline rig");
        // A fixture observation: nothing readable, so the check is honest
        // about having checked nothing.
        let check = RigCheck::of(
            &rig,
            observe_machine_at("/nonexistent/sys", "/nonexistent/proc", false),
        );
        stamp_with(&cli, rig, check, in_process_fairness(1))
    }

    #[test]
    fn a_thread_cap_the_serial_engine_does_not_run_is_refused_or_recorded() {
        let ok = fixture_stamps("1", false).expect("1 is what the engine runs");
        assert_eq!(ok.fairness_check.status, FairnessStatus::Partial);
        assert!(ok.failures.is_empty());
        let e = fixture_stamps("6", false).err().expect("6 contradicts the engine");
        assert!(e.contains("REFUSING"), "{e}");
        let allowed = fixture_stamps("6", true).expect("allowed");
        assert_eq!(allowed.failures.len(), 1, "{:?}", allowed.failures);
    }

    #[test]
    fn a_document_parses_and_carries_every_stamp() {
        let stamps = fixture_stamps("1", false).expect("stamps");
        let measured = fixture_measured();
        let failures: Vec<String> = Vec::new();
        let doc = render_document(&DocParts {
            dataset: "synthetic:100:8:1",
            kind: "synthetic",
            seed: Some(1),
            n: 100,
            dim: 8,
            queries: 4,
            ks: &[10],
            min_recall: 0.95,
            measured: &measured,
            stamps: &stamps,
            failures: &failures,
        });
        let Value::Map(m) = from_json(&doc).expect("the document is JSON") else {
            panic!("a document is an object");
        };
        for k in [
            "workload",
            "engine_version",
            "rig",
            "rig_check",
            "fairness",
            "fairness_check",
            "catalogue_digest",
            "catalogue_families",
            "catalogue_family",
            "build",
            "adopt",
            "memory",
            "arms",
            "failures",
            "pass",
        ] {
            assert!(m.contains_key(k), "a vecrecall document must carry `{k}`");
        }
        assert_eq!(m["workload"], Value::Str("vecrecall".to_string()));
        assert_eq!(to_json(&m["rig"]), stamps.rig.to_json());
        assert_eq!(to_json(&m["fairness"]), to_json(&from_json(&stamps.fairness.to_json()).expect("json")));
        assert_eq!(m["pass"], Value::Bool(true));
        let Value::Map(fams) = &m["catalogue_families"] else {
            panic!("catalogue_families is an object");
        };
        assert_eq!(fams.len(), engram_bench::catalogue::FAMILIES.len());
    }

    #[test]
    fn the_truth_file_is_one_line_per_query() {
        let text = truth_lines(&[vec![3, 1], vec![0, 2]]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], "{\"ids\":[0,2],\"query\":1}");
    }

    #[test]
    fn the_scale_label_is_a_rig_token_and_says_what_it_measures() {
        assert_eq!(scale_label("synthetic", 2000, 16), "vec-synthetic-2000x16");
        let long = scale_label(&"x y".repeat(40), 1_000_000, 1024);
        assert!(long.len() <= 64, "{long}");
        assert!(Rig::from_spec("t:local:4:none:1024", &long).is_ok(), "{long}");
        assert!(Rig::from_spec("t:local:4:none:1024", &scale_label("a:b/c", 5, 2)).is_ok());
    }

    #[test]
    fn the_engine_reports_its_own_version() {
        let loaded = load_with(&synthetic_vectors(3, 2, 1), INDEX_DDL, 1, None).expect("loads");
        assert!(loaded.ids_ascending);
        let v = engine_version(&loaded.graph).expect("dbms.components answers");
        assert!(v.starts_with("engram-graph/"), "{v}");
    }

    #[test]
    fn a_filtered_run_takes_whole_bucket_selectivities_ascending() {
        assert_eq!(parse_selectivities("0.001,0.01,0.1"), Ok(vec![0.001, 0.01, 0.1]));
        for bad in ["0", "1", "0.0005", "0.1,0.01", "0.1,0.1", "", "x"] {
            assert!(parse_selectivities(bad).is_err(), "{bad} should be refused");
        }
        let cli = parse_args(&{
            let mut a = args(&[
                "--dataset", "synthetic:500:8:1", "--queries", "5", "--k", "10", "--rig",
                "t:local:4:none:1024", "--thread-cap", "1", "--cache-mb", "0",
            ]);
            a.extend(args(&["--filtered", "0.01,0.1"]));
            a
        })
        .expect("parses");
        assert_eq!(cli.filtered, vec![0.01, 0.1]);
    }

    #[test]
    fn a_filtered_run_declares_its_columns_in_a_ddl_that_parses() {
        assert_eq!(index_ddl_with(None, true), "CREATE VECTOR INDEX vi FOR (v:V) ON v.e WITH [v.r, v.c]");
        assert_eq!(index_ddl_with(None, false), INDEX_DDL);
        let with_opts = index_ddl_with(Some("{indexConfig: {`vector.quantization.enabled`: true}}"), true);
        assert!(with_opts.ends_with("WITH [v.r, v.c] OPTIONS {indexConfig: {`vector.quantization.enabled`: true}}"));
        for ddl in [index_ddl_with(None, true), with_opts] {
            assert!(parse_any(&ddl).is_ok(), "{ddl}");
        }
    }

    #[test]
    fn the_filter_columns_split_the_rows_evenly_and_the_correlated_one_by_position() {
        let base = synthetic_vectors(2_000, 4, 5);
        let cols = FilterColumns::of(&base);
        assert!(cols.r.iter().chain(&cols.c).all(|b| (0..FILTER_BUCKETS).contains(b)));
        // By quantile: exactly a tenth below bucket 100, a hundredth below 10.
        assert_eq!(cols.c.iter().filter(|b| **b < 100).count(), 200);
        assert_eq!(cols.c.iter().filter(|b| **b < 10).count(), 20);
        // Random: near a tenth.
        let r10 = cols.r.iter().filter(|b| **b < 100).count();
        assert!((150..=250).contains(&r10), "{r10}");
        // Correlated: the bucket rises with the first component.
        let mut by_first: Vec<usize> = (0..base.len()).collect();
        by_first.sort_by(|a, b| base.row(*a)[0].total_cmp(&base.row(*b)[0]));
        assert!(by_first.windows(2).all(|w| cols.c[w[0]] <= cols.c[w[1]]));
    }

    #[test]
    fn a_filtered_battery_answers_exactly_and_never_short() {
        let base = synthetic_vectors(3_000, 8, 9);
        let queries = synthetic_vectors(20, 8, query_seed(9));
        let cols = FilterColumns::of(&base);
        let loaded = load_with(&base, &index_ddl_with(None, true), 1, Some(&cols)).expect("loads");
        let got = measure_filtered(&loaded.graph, &base, &queries, &cols, &[0.001, 0.01, 0.1], 10)
            .expect("measures");
        assert_eq!(got.len(), 6);
        for r in &got {
            // 3,000 rows: every selectivity is under the default crossover,
            // so the engine scores the passing rows exactly.
            assert_eq!(r.short, 0, "{r:?}");
            assert_eq!(r.exact, 20, "{r:?}");
            assert!((r.recall_mean - 1.0).abs() < 1e-12, "{r:?}");
            let col = cols.column(r.filter == "correlated");
            let below = (r.selectivity * FILTER_BUCKETS as f64).round() as i64;
            assert_eq!(r.passing, col.iter().filter(|b| **b < below).count());
        }
    }
}
