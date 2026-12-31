#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `restartscale` — the three steps of a restart-at-scale acceptance run:
//! build a synthetic store shaped by a PROFILE file, drive an hour of writes
//! against a server serving it, and ask that server for a checkpoint. A kit
//! script then stops the server, starts it again over the same directory and
//! reads its warm line.
//!
//! ```text
//! restartscale load --profile P --dir STORE_DIR [--wal-dir LOG_DIR] [--scale F] [--seed S] [--cache-mb N]
//! restartscale hour --profile P --bolt ADDR [--tls CA [--tls-name N]] [--auth basic:<user>:<password-file>]
//!                   [--scale F] [--seed S] [--run N] [--minutes M] [--rate-scale F] [--clients N]
//! restartscale checkpoint --bolt ADDR [--tls CA [--tls-name N]] [--auth basic:<user>:<password-file>]
//! ```
//!
//! Built for the bench host as the other harnesses are:
//!
//! ```text
//! cargo build --release --target x86_64-unknown-linux-musl -p engram-bench --bin restartscale
//! ```
//!
//! # The profile
//!
//! A JSON object; every size comes from it at run time, and the binary holds
//! none of its own:
//!
//! ```text
//! {"labels": [{"name": "L1", "nodes": 1200, "range": ["key", "p1"], "composite": [["c0a", "c0b"]],
//!              "fulltext": 1, "vector": 1, "wide_bytes": 256}, ...],
//!  "empty_label_indexes": 3,
//!  "rel_types": [{"name": "R1", "rels": 2400, "from": "L1", "to": "L2"}, {"name": "R2", "rels": 300}, ...],
//!  "write_mix": [{"shape": "upsert_node", "label": "L2", "weight": 40, "set_props": 4, "create_share": 0.1}, ...],
//!  "units_per_hour": 9000}
//! ```
//!
//! Every node carries a `key` unique across the store. A label's range
//! indexes are its `range` list, one single-property index each, and `key`
//! is indexed only where that list names it (first, by convention); each
//! `composite` entry is one composite range index. `fulltext` and `vector`
//! count the indexes of those kinds the label declares, each on a small
//! property of its own (`txt<q>`, three words; `vec<q>`, four floats, cosine).
//! `wide_bytes` adds a `pad` string of that many bytes. `empty_label_indexes`
//! declares that many range indexes on `key` of labels no node carries,
//! `E1`, `E2`, ... A relationship type without `from` and `to` runs from the
//! largest label (by `nodes`) to the second largest, ties broken by the
//! profile's order.
//!
//! A write-mix shape that matches a node by `key` needs its label to index
//! `key`: a match by an unindexed key scans the label. A label without one
//! may be named only by a node shape whose `create_share` is 1.0, which then
//! runs as `CREATE`; any other shape naming it is refused before anything
//! runs, by `load` as by `hour`.
//!
//! # What `load` writes
//!
//! A paged store with its write-ahead log, opened as `engram-server
//! --paged-dir STORE_DIR [--wal-dir LOG_DIR]` opens one: the directory locked
//! as the server locks it, the log placed by `engram_log::place_wal`, the
//! store opened by `Store::open_paged_dir_with_wal_with` with no encryption
//! at rest, and the data written to the graph a session reaches when it names
//! none (realm 1, namespace 1). The directory must be empty.
//!
//! The load is in process and in bulk-ingest mode, as `load_export` loads a
//! corpus: every node, then every relationship, each one autocommitted write
//! that skips the commit log. The tail is sealed and spilled to a segment file
//! whenever it holds 4 Mi versions or 1 GiB of property bytes, a stated bound
//! on what the loader holds beside its block cache (`--cache-mb`, 4096 by
//! default, as the server's), which serves the node reads each relationship
//! makes.
//!
//! Indexes are declared after the load. A declaration is a catalogue row,
//! and an index is built on first use or by the warm, never by a write: a
//! write records into an index's change log only once the index is built, so
//! declared first they would cost the load nothing and buy it nothing, and
//! after is the order the book's bulk-loading page gives. Each declaration
//! is then checked against `SHOW INDEXES`. A full-text or vector declaration
//! the engine refuses is skipped and said; a range one refused stops the load.
//!
//! At the end the tail is sealed and spilled, the log checkpointed behind
//! the segments, and every segment folded into one by a paged compaction, as
//! a store long served is left by its maintenance. The lock is let go, and
//! the last line is `load: done: nodes N, rels M, indexes K, S s, B bytes on
//! disk`. Progress is a `load: nodes N/M in S s` (or `rels`) line about every
//! ten seconds.
//!
//! # The data
//!
//! Node `i` of the label at position `j` of `labels` (both from 0) has `key`
//! `k<(j << 40) | i>`. Every other property its range and composite indexes
//! name holds `v<n>`, `n` a hash of the seed, the label, the property and `i`
//! taken modulo `max(1, nodes / 64)`: an equality selects about 64 nodes.
//! Composite components are strings, as a composite index needs. Relationship
//! `e` of the type at position `t` runs from node `hash(seed, t, e, 0) mod
//! from-nodes` to node `hash(seed, t, e, 1) mod to-nodes`, and carries no
//! property. `--scale` multiplies every count, rounded, and keeps at least one
//! of any count that is not zero. Everything is a function of the profile,
//! the scale and `--seed` (1 by default): two loads alike write the same
//! store.
//!
//! # `hour`
//!
//! Runs the write mix at `units_per_hour` times `--rate-scale` for
//! `--minutes` (60), against a server holding what `load` wrote at the same
//! `--scale` and `--seed`. Unit `s` is due `s / rate` after the start; its
//! shape is drawn by weight and its values from `hash(seed, run, s)`, so the
//! units are the same in every run with the same `--run` (0 by default; give
//! another to a second hour over one store, whose creates then make keys of
//! their own). `--clients` sessions (4), all connected before the clock
//! starts, take the units in turn and wait for each one's time; a unit not
//! begun when the span ends is not run.
//!
//! Each unit is one explicit transaction (`BEGIN` ... `COMMIT`), run as a
//! driver's managed transaction runs one (`Client::execute_write`): refused
//! with a code a driver retries, it is run again, up to 10 times, and every
//! retry is counted. A key to match is drawn among the nodes the load made; a
//! key to create is new, `k<2^63 | run << 40 | s>`. The statements, `L` the
//! shape's label and `$set` its `set_props` properties (`set<q>`, 1 when the
//! shape gives none):
//!
//! - `upsert_node`: `MERGE (n:L {key: $k}) ON CREATE SET n += $init SET n +=
//!   $set`, a new key with probability `create_share`, `$init` the properties
//!   a loaded node carries; on a label without a key index, `CREATE (n:L) SET
//!   n += $props`.
//! - `upsert_node_add_labels`: the same, with `SET n:A:B` for its `add`
//!   labels before the `SET n += $set` (`CREATE (n:L:A:B)` without a key
//!   index).
//! - `set_props`: `MATCH (n:L {key: $k}) SET n += $set`.
//! - `upsert_rel`: `MATCH (a:F {key: $a}) MATCH (b:T {key: $b}) MERGE
//!   (a)-[r:R]->(b) SET r += $set`, its ends those of a relationship the load
//!   made, or with probability `create_share` (and for a type the load did not
//!   make between those labels) two drawn at random.
//! - `label_sweep`: `MATCH (n:L {by: $v}) RETURN n.key, size([(n)-[:C]->() |
//!   1])` for its `by` property and `count_type`, then `MATCH (n:L {by: $v})
//!   SET n += $set`.
//! - `expand_limit_set`: `MATCH (n:L {key: $k})-[:R]->(m:T) WITH m LIMIT n SET
//!   m += $set`.
//! - `batched_rel_creates`: `UNWIND $pairs AS p MATCH (a:F {key: p.a}) MATCH
//!   (b:T {key: p.b}) CREATE (a)-[:R]->(b)`, `batch` pairs of loaded nodes.
//!
//! Before the clock starts it refuses a server holding fewer nodes of a label
//! the mix matches on than the load made, one without the last loaded key of
//! such a label, and one without the first loaded relationship of a type an
//! upsert names: a load at another scale or seed. Every 60 s it prints
//! `hour: S s: units N (T total), U units/s, retries R, failed F, p50 X ms,
//! p99 Y ms, lag L s`, the lag being how late the window's latest-started
//! unit began; at the end a `hour: done:` line and one line a shape. The
//! first ten failures are printed with their unit, and the exit status is 1
//! when any unit failed after its retries.
//!
//! # `checkpoint`
//!
//! `CALL engram.checkpoint() YIELD spilled, segments, resident, tail`, printed
//! as `checkpoint: spilled N, segments N, resident N, tail N in T ms`; the
//! exit status is 1 when a sealed segment is still resident after it. With
//! authentication on, the account needs the `server_admin` role.

// THE ALLOCATOR THE SERVER RUNS ON. `load` runs the engine in this process
// and `hour` runs several client threads; on musl, without the server's
// allocator, both would time musl's malloc, a single arena that collapses
// under a multi-GB load's churn (engram-bench's Cargo.toml). musl-only, as in
// `engram-server`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bench::floor::{TARGET_FLAGS, Target, target_from_args};
use engram_bolt::client::{Client, failure_code};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const USAGE: &str = "usage:
  restartscale load --profile P --dir STORE_DIR [--wal-dir LOG_DIR] [--scale F] [--seed S] [--cache-mb N]
  restartscale hour --profile P --bolt ADDR [--tls CA [--tls-name N]] [--auth basic:<user>:<password-file>]
                    [--scale F] [--seed S] [--run N] [--minutes M] [--rate-scale F] [--clients N]
  restartscale checkpoint --bolt ADDR [--tls CA [--tls-name N]] [--auth basic:<user>:<password-file>]";

/// The property every node is keyed by.
const KEY: &str = "key";

/// A node's key is `(label position << LABEL_SHIFT) | index`.
const LABEL_SHIFT: u32 = 40;

/// The bit every key `hour` creates carries, and no loaded key does.
const NEW_KEY_BIT: u64 = 1 << 63;

/// About how many nodes an equality on a range property selects.
const PER_VALUE: u64 = 64;

/// The loader seals and spills its tail at this many versions...
const SEAL_VERSIONS: usize = 4 << 20;

/// ...or at this many property bytes written since the last spill.
const SEAL_BYTES: u64 = 1 << 30;

/// What one relationship is counted as toward `SEAL_BYTES`.
const REL_BYTES: u64 = 64;

/// How many writes apart the loader reads its tail's version count.
const CHECK_EVERY: u64 = 4096;

/// How often the loader prints its progress.
const PROGRESS_EVERY: Duration = Duration::from_secs(10);

/// How often `hour` prints a line.
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// A unit's attempts: the first, and up to 10 retries.
const ATTEMPTS: u32 = 11;

/// The dimension of every vector property.
const VECTOR_DIMENSIONS: u64 = 4;

/// Distinct words a full-text property draws from.
const WORDS: u64 = 4096;

/// Failures printed in full.
const FAILURES_SHOWN: usize = 10;

/// Consecutive failed reconnections before a client stops.
const RECONNECTS: u32 = 3;

// ── Errors ──────────────────────────────────────────────────────────────────

/// Why a step stopped: a command line it cannot run (exit 2), or a run that
/// failed (exit 1).
enum Fail {
    Usage(String),
    Run(String),
}

impl From<String> for Fail {
    fn from(why: String) -> Fail {
        Fail::Run(why)
    }
}

// ── Hashing ─────────────────────────────────────────────────────────────────

const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64's finaliser.
fn fmix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A hash of `parts`, in order.
fn hash(parts: &[u64]) -> u64 {
    parts.iter().fold(0x6A09_E667_F3BC_C908, |acc, &p| fmix((acc ^ p).wrapping_add(GOLDEN)))
}

/// FNV-1a of a name, for hashing it with numbers.
fn name_hash(s: &str) -> u64 {
    s.bytes().fold(0xCBF2_9CE4_8422_2325, |acc, b| (acc ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3))
}

/// SplitMix64, seeded.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(GOLDEN);
        fmix(self.0)
    }

    /// Uniform in `0..n`, and 0 when `n` is 0.
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    /// True with probability `p`.
    fn chance(&mut self, p: f64) -> bool {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64) < p
    }
}

// ── The profile ─────────────────────────────────────────────────────────────

/// One label of the profile.
struct LabelSpec {
    name: String,
    nodes: u64,
    range: Vec<String>,
    composite: Vec<Vec<String>>,
    fulltext: u64,
    vector: u64,
    wide_bytes: u64,
}

impl LabelSpec {
    /// Whether the label declares a range index on `key`.
    fn keyed(&self) -> bool {
        self.range.iter().any(|p| p == KEY)
    }

    /// The properties besides `key` its range and composite indexes name, in
    /// order, each once.
    fn valued(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for p in self.range.iter().chain(self.composite.iter().flatten()) {
            if p != KEY && !out.contains(p) {
                out.push(p.clone());
            }
        }
        out
    }
}

/// One relationship type of the profile, its ends resolved.
struct RelSpec {
    name: String,
    rels: u64,
    from: usize,
    to: usize,
}

/// One shape of the write mix, its labels resolved to positions in `labels`.
enum Shape {
    UpsertNode {
        label: usize,
        set_props: u64,
        create_share: f64,
    },
    AddLabels {
        label: usize,
        add: Vec<String>,
        set_props: u64,
        create_share: f64,
    },
    SetProps {
        label: usize,
        set_props: u64,
    },
    UpsertRel {
        rel_type: String,
        from: usize,
        to: usize,
        /// The profile's type of this name between exactly these labels,
        /// whose loaded relationships an upsert can name.
        loaded: Option<usize>,
        set_props: u64,
        create_share: f64,
    },
    Sweep {
        label: usize,
        by: String,
        count_type: String,
        set_props: u64,
    },
    Expand {
        label: usize,
        rel_type: String,
        to: String,
        limit: u64,
        set_props: u64,
    },
    Batched {
        rel_type: String,
        from: usize,
        to: usize,
        batch: u64,
    },
}

/// One entry of the write mix.
struct MixEntry {
    kind: &'static str,
    shape: Shape,
    weight: u64,
}

/// A profile, read and checked.
struct Profile {
    labels: Vec<LabelSpec>,
    empty_label_indexes: u64,
    rels: Vec<RelSpec>,
    mix: Vec<MixEntry>,
    units_per_hour: f64,
}

type Obj = BTreeMap<String, Value>;

fn obj<'a>(v: &'a Value, at: &str) -> Result<&'a Obj, String> {
    match v {
        Value::Map(m) => Ok(m),
        other => Err(format!("{at} is {other:?}, not an object")),
    }
}

fn list<'a>(v: &'a Value, at: &str) -> Result<&'a [Value], String> {
    match v {
        Value::List(items) => Ok(items.as_slice()),
        other => Err(format!("{at} is {other:?}, not a list")),
    }
}

fn req<'a>(m: &'a Obj, k: &str, at: &str) -> Result<&'a Value, String> {
    m.get(k).ok_or_else(|| format!("{at} has no `{k}`"))
}

fn count(v: &Value, at: &str) -> Result<u64, String> {
    match v {
        Value::Int(n) if *n >= 0 => Ok(*n as u64),
        Value::Float(f) if *f >= 0.0 && f.fract() == 0.0 && *f < 9.0e15 => Ok(*f as u64),
        other => Err(format!("{at} is {other:?}, not a count")),
    }
}

fn opt_count(m: &Obj, k: &str, at: &str, default: u64) -> Result<u64, String> {
    m.get(k).map_or(Ok(default), |v| count(v, &format!("{at}.{k}")))
}

fn number(v: &Value, at: &str) -> Result<f64, String> {
    match v {
        Value::Int(n) => Ok(*n as f64),
        Value::Float(f) if f.is_finite() => Ok(*f),
        other => Err(format!("{at} is {other:?}, not a number")),
    }
}

fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// A label, type or property name: a bare identifier, written into the
/// statements as it is.
fn ident(v: &Value, at: &str) -> Result<String, String> {
    match v {
        Value::Str(s) if is_ident(s) => Ok(s.clone()),
        other => Err(format!("{at} is {other:?}, not a bare identifier (letters, digits and `_`)")),
    }
}

fn idents(v: &Value, at: &str) -> Result<Vec<String>, String> {
    list(v, at)?.iter().enumerate().map(|(i, x)| ident(x, &format!("{at}[{i}]"))).collect()
}

/// A name this binary writes itself: `pad`, `txt<q>`, `vec<q>`, `set<q>`.
fn generated(p: &str) -> bool {
    p == "pad"
        || ["txt", "vec", "set"]
            .iter()
            .any(|&pre| p.strip_prefix(pre).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())))
}

fn label_index(labels: &[LabelSpec], name: &str, at: &str) -> Result<usize, String> {
    labels.iter().position(|l| l.name == name).ok_or_else(|| format!("{at} names `{name}`, which no label is"))
}

/// The profile at `path`, read and checked.
fn read_profile(path: &Path) -> Result<Profile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("the profile {}: {e}", path.display()))?;
    let top = match engram_cypher::json::from_json(&text) {
        Ok(Value::Map(m)) => m,
        Ok(_) => return Err(format!("the profile {} is not a JSON object", path.display())),
        Err(e) => return Err(format!("the profile {} is not JSON: {e}", path.display())),
    };
    Profile::from_json(&top).map_err(|e| format!("the profile {}: {e}", path.display()))
}

impl Profile {
    fn from_json(top: &Obj) -> Result<Profile, String> {
        let labels = Self::labels(list(req(top, "labels", "the profile")?, "`labels`")?)?;
        let empty_label_indexes = opt_count(top, "empty_label_indexes", "the profile", 0)?;
        for e in 1..=empty_label_indexes {
            if labels.iter().any(|l| l.name == format!("E{e}")) {
                return Err(format!(
                    "label `E{e}` is one of the {empty_label_indexes} labels no node carries that \
                     `empty_label_indexes` declares: rename it"
                ));
            }
        }
        let rels = match top.get("rel_types") {
            Some(v) => Self::rel_types(list(v, "`rel_types`")?, &labels)?,
            None => Vec::new(),
        };
        let mix = match top.get("write_mix") {
            Some(v) => Self::write_mix(list(v, "`write_mix`")?, &labels, &rels)?,
            None => Vec::new(),
        };
        let units_per_hour = match top.get("units_per_hour") {
            Some(v) => number(v, "`units_per_hour`")?,
            None => 0.0,
        };
        if units_per_hour < 0.0 {
            return Err(format!("`units_per_hour` is {units_per_hour}, below zero"));
        }
        Ok(Profile { labels, empty_label_indexes, rels, mix, units_per_hour })
    }

    fn labels(items: &[Value]) -> Result<Vec<LabelSpec>, String> {
        let mut labels: Vec<LabelSpec> = Vec::new();
        for (n, v) in items.iter().enumerate() {
            let m = obj(v, &format!("labels[{n}]"))?;
            let name = ident(req(m, "name", &format!("labels[{n}]"))?, &format!("labels[{n}].name"))?;
            let at = format!("label `{name}`");
            if labels.iter().any(|l| l.name == name) {
                return Err(format!("{at} is listed twice"));
            }
            let nodes = count(req(m, "nodes", &at)?, &format!("{at}.nodes"))?;
            if nodes >= 1 << LABEL_SHIFT {
                return Err(format!("{at} has {nodes} nodes, past the 2^{LABEL_SHIFT} its keys have room for"));
            }
            let range = match m.get("range") {
                Some(v) => idents(v, &format!("{at}.range"))?,
                None => Vec::new(),
            };
            for (i, p) in range.iter().enumerate() {
                if range[..i].contains(p) {
                    return Err(format!("{at} lists `{p}` twice in `range`"));
                }
            }
            let mut composite: Vec<Vec<String>> = Vec::new();
            if let Some(v) = m.get("composite") {
                for (i, c) in list(v, &format!("{at}.composite"))?.iter().enumerate() {
                    let props = idents(c, &format!("{at}.composite[{i}]"))?;
                    if props.len() < 2 {
                        return Err(format!(
                            "{at}.composite[{i}] names {} propert(ies): a composite has two or more",
                            props.len()
                        ));
                    }
                    if composite.contains(&props) {
                        return Err(format!("{at} lists the composite {props:?} twice"));
                    }
                    composite.push(props);
                }
            }
            if let Some(p) = range.iter().chain(composite.iter().flatten()).find(|p| generated(p)) {
                return Err(format!(
                    "{at} indexes `{p}`, a name this binary writes itself (pad, txt<q>, vec<q>, set<q>)"
                ));
            }
            labels.push(LabelSpec {
                fulltext: opt_count(m, "fulltext", &at, 0)?,
                vector: opt_count(m, "vector", &at, 0)?,
                wide_bytes: opt_count(m, "wide_bytes", &at, 0)?,
                name,
                nodes,
                range,
                composite,
            });
        }
        if labels.len() >= 1 << (63 - LABEL_SHIFT) {
            return Err(format!("{} labels, past the 2^{} its keys have room for", labels.len(), 63 - LABEL_SHIFT));
        }
        Ok(labels)
    }

    fn rel_types(items: &[Value], labels: &[LabelSpec]) -> Result<Vec<RelSpec>, String> {
        // The labels largest first, ties in the profile's order: the ends of
        // a type that names none.
        let mut largest: Vec<usize> = (0..labels.len()).collect();
        largest.sort_by(|a, b| labels[*b].nodes.cmp(&labels[*a].nodes).then(a.cmp(b)));
        let mut rels: Vec<RelSpec> = Vec::new();
        for (n, v) in items.iter().enumerate() {
            let m = obj(v, &format!("rel_types[{n}]"))?;
            let name = ident(req(m, "name", &format!("rel_types[{n}]"))?, &format!("rel_types[{n}].name"))?;
            let at = format!("relationship type `{name}`");
            if rels.iter().any(|r| r.name == name) {
                return Err(format!("{at} is listed twice"));
            }
            let rels_n = count(req(m, "rels", &at)?, &format!("{at}.rels"))?;
            let end = |k: &str| -> Result<Option<usize>, String> {
                match m.get(k) {
                    None => Ok(None),
                    Some(v) => label_index(labels, &ident(v, &format!("{at}.{k}"))?, &format!("{at}.{k}")).map(Some),
                }
            };
            let (from, to) = match (end("from")?, end("to")?) {
                (Some(f), Some(t)) => (f, t),
                (None, None) => {
                    let Some(&f) = largest.first() else {
                        return Err(format!("{at} names no ends, and the profile has no label to give it"));
                    };
                    (f, largest.get(1).copied().unwrap_or(f))
                }
                _ => return Err(format!("{at} names one end and not the other: name both, or neither")),
            };
            if rels_n > 0 && (labels[from].nodes == 0 || labels[to].nodes == 0) {
                return Err(format!(
                    "{at} has {rels_n} relationships from `{}` to `{}`, and one of them has no nodes",
                    labels[from].name, labels[to].name
                ));
            }
            rels.push(RelSpec { name, rels: rels_n, from, to });
        }
        Ok(rels)
    }

    fn write_mix(items: &[Value], labels: &[LabelSpec], rels: &[RelSpec]) -> Result<Vec<MixEntry>, String> {
        let mut mix = Vec::new();
        for (n, v) in items.iter().enumerate() {
            let at = format!("write_mix[{n}]");
            let m = obj(v, &at)?;
            let kind = match req(m, "shape", &at)? {
                Value::Str(s) => s.as_str(),
                other => return Err(format!("{at}.shape is {other:?}, not a name")),
            };
            let weight = count(req(m, "weight", &at)?, &format!("{at}.weight"))?;
            if weight == 0 {
                return Err(format!("{at} has weight 0"));
            }
            let set_props = opt_count(m, "set_props", &at, 1)?;
            let create_share = match m.get("create_share") {
                Some(v) => number(v, &format!("{at}.create_share"))?,
                None => 0.0,
            };
            if !(0.0..=1.0).contains(&create_share) {
                return Err(format!("{at}.create_share is {create_share}, not a share between 0 and 1"));
            }
            let label = || {
                let name = ident(req(m, "label", &at)?, &format!("{at}.label"))?;
                label_index(labels, &name, &format!("{at}.label"))
            };
            let name = |k: &str| ident(req(m, k, &at)?, &format!("{at}.{k}"));
            let at_least_one = |k: &str| -> Result<u64, String> {
                let n = count(req(m, k, &at)?, &format!("{at}.{k}"))?;
                if n == 0 { Err(format!("{at}.{k} is 0")) } else { Ok(n) }
            };
            let (kind, shape): (&'static str, Shape) = match kind {
                "upsert_node" => ("upsert_node", Shape::UpsertNode { label: label()?, set_props, create_share }),
                "upsert_node_add_labels" => {
                    let add = idents(req(m, "add", &at)?, &format!("{at}.add"))?;
                    if add.is_empty() {
                        return Err(format!("{at}.add names no label"));
                    }
                    ("upsert_node_add_labels", Shape::AddLabels { label: label()?, add, set_props, create_share })
                }
                "set_props" => ("set_props", Shape::SetProps { label: label()?, set_props }),
                "upsert_rel" => {
                    let (rel_type, from, to, loaded) = rel_ends(m, &at, labels, rels)?;
                    ("upsert_rel", Shape::UpsertRel { rel_type, from, to, loaded, set_props, create_share })
                }
                "label_sweep" => (
                    "label_sweep",
                    Shape::Sweep { label: label()?, by: name("by")?, count_type: name("count_type")?, set_props },
                ),
                "expand_limit_set" => {
                    let to = name("to")?;
                    label_index(labels, &to, &format!("{at}.to"))?;
                    (
                        "expand_limit_set",
                        Shape::Expand {
                            label: label()?,
                            rel_type: name("type")?,
                            to,
                            limit: at_least_one("limit")?,
                            set_props,
                        },
                    )
                }
                "batched_rel_creates" => {
                    let (rel_type, from, to, _) = rel_ends(m, &at, labels, rels)?;
                    ("batched_rel_creates", Shape::Batched { rel_type, from, to, batch: at_least_one("batch")? })
                }
                other => {
                    return Err(format!(
                        "{at}.shape is `{other}`: upsert_node, upsert_node_add_labels, set_props, upsert_rel, \
                         label_sweep, expand_limit_set or batched_rel_creates"
                    ));
                }
            };
            check_shape(&shape, labels).map_err(|e| format!("{at} ({kind}): {e}"))?;
            mix.push(MixEntry { kind, shape, weight });
        }
        Ok(mix)
    }
}

/// A relationship shape's type and ends: the ones it names, else the
/// profile's type's; and the profile's type of that name between exactly
/// those labels, if there is one.
fn rel_ends(
    m: &Obj,
    at: &str,
    labels: &[LabelSpec],
    rels: &[RelSpec],
) -> Result<(String, usize, usize, Option<usize>), String> {
    let rel_type = ident(req(m, "type", at)?, &format!("{at}.type"))?;
    let declared = rels.iter().position(|r| r.name == rel_type);
    let end = |k: &str| -> Result<Option<usize>, String> {
        match m.get(k) {
            None => Ok(None),
            Some(v) => label_index(labels, &ident(v, &format!("{at}.{k}"))?, &format!("{at}.{k}")).map(Some),
        }
    };
    let (from, to) = match (end("from")?, end("to")?, declared) {
        (Some(f), Some(t), _) => (f, t),
        (None, None, Some(d)) => (rels[d].from, rels[d].to),
        _ => {
            return Err(format!(
                "{at} names `{rel_type}` without both ends, and the profile's rel_types do not declare it to \
                 take them from"
            ));
        }
    };
    let loaded = declared.filter(|&d| rels[d].from == from && rels[d].to == to);
    Ok((rel_type, from, to, loaded))
}

/// A label a shape matches an existing node of by `key`: it must index `key`
/// and have nodes.
fn matched_by_key(labels: &[LabelSpec], l: usize) -> Result<(), String> {
    let spec = &labels[l];
    let l = &spec.name;
    if !spec.keyed() {
        return Err(format!(
            "it matches `{l}` by `{KEY}`, and `{l}` declares no range index on `{KEY}`, so the match would scan the \
             label. Only a node shape with create_share 1.0, which runs as CREATE, may name a label without one"
        ));
    }
    if spec.nodes == 0 {
        return Err(format!("it matches an existing `{l}` by `{KEY}`, and the profile gives `{l}` no nodes"));
    }
    Ok(())
}

/// The refusals of a shape the label's indexes cannot serve.
fn check_shape(shape: &Shape, labels: &[LabelSpec]) -> Result<(), String> {
    match shape {
        Shape::UpsertNode { label, create_share, .. } | Shape::AddLabels { label, create_share, .. } => {
            if *create_share < 1.0 {
                matched_by_key(labels, *label)?;
            }
            Ok(())
        }
        Shape::SetProps { label, .. } | Shape::Expand { label, .. } => matched_by_key(labels, *label),
        Shape::UpsertRel { from, to, .. } | Shape::Batched { from, to, .. } => {
            matched_by_key(labels, *from)?;
            matched_by_key(labels, *to)
        }
        Shape::Sweep { label, by, .. } => {
            let spec = &labels[*label];
            if by == KEY || !spec.range.contains(by) {
                return Err(format!(
                    "it sweeps `{}` by `{by}`, which is not one of its range-indexed properties other than `{KEY}`",
                    spec.name
                ));
            }
            Ok(())
        }
    }
}

// ── The data, as a function of the profile, the scale and the seed ──────────

/// `n` at `scale`, rounded, and at least 1 where `n` is not 0.
fn scaled(n: u64, scale: f64) -> u64 {
    if n == 0 { 0 } else { ((n as f64 * scale).round() as u64).max(1) }
}

/// What a load of a profile at a scale and seed holds.
struct Layout<'p> {
    p: &'p Profile,
    seed: u64,
    nodes: Vec<u64>,
    rels: Vec<u64>,
    /// Each label's valued properties, with their names' hashes.
    valued: Vec<Vec<(String, u64)>>,
}

impl<'p> Layout<'p> {
    fn new(p: &'p Profile, scale: f64, seed: u64) -> Layout<'p> {
        Layout {
            p,
            seed,
            nodes: p.labels.iter().map(|l| scaled(l.nodes, scale)).collect(),
            rels: p.rels.iter().map(|r| scaled(r.rels, scale)).collect(),
            valued: p
                .labels
                .iter()
                .map(|l| l.valued().into_iter().map(|v| { let h = name_hash(&v); (v, h) }).collect())
                .collect(),
        }
    }

    /// The key of loaded node `i` of `label`.
    fn key(label: usize, i: u64) -> String {
        format!("k{}", ((label as u64) << LABEL_SHIFT) | i)
    }

    /// The key unit `s` of run `run` creates a node with.
    fn new_key(run: u64, s: u64) -> String {
        format!("k{}", NEW_KEY_BIT | (run << LABEL_SHIFT) | s)
    }

    /// Distinct values of each valued property of `label`.
    fn cardinality(&self, label: usize) -> u64 {
        (self.nodes[label] / PER_VALUE).max(1)
    }

    /// Every property node `i` of `label` carries, `key` among them.
    fn props(&self, label: usize, i: u64, key: String) -> BTreeMap<String, Value> {
        let spec = &self.p.labels[label];
        let l = label as u64;
        let card = self.cardinality(label);
        let mut m = BTreeMap::new();
        m.insert(KEY.to_string(), Value::Str(key));
        for (p, h) in &self.valued[label] {
            m.insert(p.clone(), Value::Str(format!("v{}", hash(&[self.seed, l, *h, i]) % card)));
        }
        for q in 0..spec.fulltext {
            m.insert(format!("txt{q}"), Value::Str(words(hash(&[self.seed, l, 0x7478_7400, q, i]))));
        }
        for q in 0..spec.vector {
            m.insert(format!("vec{q}"), vector(hash(&[self.seed, l, 0x7665_6300, q, i])));
        }
        if spec.wide_bytes > 0 {
            m.insert("pad".to_string(), Value::Str(pad(hash(&[self.seed, l, 0x7061_6400, i]), spec.wide_bytes)));
        }
        m
    }

    /// The ends, as node indexes of its type's labels, of loaded
    /// relationship `e` of the type at `rel`.
    fn rel_ends(&self, rel: usize, e: u64) -> (u64, u64) {
        let r = &self.p.rels[rel];
        let t = rel as u64;
        (
            hash(&[self.seed, 0x7265_6C00, t, e, 0]) % self.nodes[r.from].max(1),
            hash(&[self.seed, 0x7265_6C00, t, e, 1]) % self.nodes[r.to].max(1),
        )
    }
}

/// Three words of a vocabulary of `WORDS`.
fn words(h: u64) -> String {
    format!("w{} w{} w{}", h % WORDS, (h >> 16) % WORDS, (h >> 32) % WORDS)
}

/// A vector of `VECTOR_DIMENSIONS` positive floats.
fn vector(h: u64) -> Value {
    let xs: Vec<Value> =
        (0..VECTOR_DIMENSIONS).map(|d| Value::Float(((h >> (d * 16)) & 0xFFFF) as f64 / 65_535.0 + 0.01)).collect();
    Value::List(xs.into())
}

/// `n` characters drawn from 32, a stream seeded by `h`.
fn pad(mut h: u64, n: u64) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let n = usize::try_from(n).unwrap_or(usize::MAX);
    let mut out = String::with_capacity(n);
    while out.len() < n {
        h = fmix(h.wrapping_add(GOLDEN));
        for k in 0..12 {
            if out.len() == n {
                break;
            }
            out.push(char::from(ALPHABET[((h >> (k * 5)) & 31) as usize]));
        }
    }
    out
}

/// About what a value occupies, for the loader's byte bound.
fn value_bytes(v: &Value) -> u64 {
    match v {
        Value::Str(s) => s.len() as u64 + 8,
        Value::List(xs) => 8 + xs.iter().map(value_bytes).sum::<u64>(),
        _ => 16,
    }
}

// ── load ────────────────────────────────────────────────────────────────────

/// One label's node ids, in load order, as runs of consecutive ids: a few
/// words a label however many nodes it has, where the loader is handed ids
/// in order.
#[derive(Default)]
struct Ids {
    /// `(index of the run's first node, its id)`.
    runs: Vec<(u64, u64)>,
    len: u64,
}

impl Ids {
    fn push(&mut self, id: u64) {
        let len = self.len;
        if self.runs.last().is_none_or(|&(at, first)| first.checked_add(len - at) != Some(id)) {
            self.runs.push((len, id));
        }
        self.len += 1;
    }

    fn get(&self, i: u64) -> u64 {
        let k = self.runs.partition_point(|&(at, _)| at <= i).saturating_sub(1);
        let (at, first) = self.runs[k];
        first + (i - at)
    }
}

/// The loader's tail: sealed and spilled to a segment file, and the log
/// checkpointed behind it, as the server's checkpoint does, at
/// `SEAL_VERSIONS` or `SEAL_BYTES`.
struct Tail<'a> {
    store: &'a Store,
    dir: &'a Path,
    cache: &'a Arc<BlockCache>,
    bytes: u64,
}

impl Tail<'_> {
    /// Note a write of about `bytes`, the `n`th of its pass.
    fn wrote(&mut self, bytes: u64, n: u64) -> Result<(), String> {
        self.bytes += bytes;
        if self.bytes >= SEAL_BYTES || (n.is_multiple_of(CHECK_EVERY) && self.store.tail_versions() >= SEAL_VERSIONS) {
            self.spill()?;
        }
        Ok(())
    }

    fn spill(&mut self) -> Result<(), String> {
        self.store.seal();
        let (_, below) = self
            .store
            .spill_sealed_into_reporting(self.dir, self.cache)
            .map_err(|e| format!("the spill to {}: {e}", self.dir.display()))?;
        if let Some(below) = below {
            match self.store.checkpoint_wal(below) {
                Ok(_) => {}
                // A boundary the log already dropped past: nothing below it
                // is left to drop.
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
                Err(e) => return Err(format!("the write-ahead log's checkpoint below {below}: {e}")),
            }
        }
        self.bytes = 0;
        Ok(())
    }
}

/// A `load: <what> N/M in S s` line about every `PROGRESS_EVERY`.
struct Progress {
    what: &'static str,
    total: u64,
    started: Instant,
    last: Instant,
}

impl Progress {
    fn new(what: &'static str, total: u64, started: Instant) -> Progress {
        Progress { what, total, started, last: Instant::now() }
    }

    fn tick(&mut self, done: u64) {
        if done.is_multiple_of(CHECK_EVERY) && self.last.elapsed() >= PROGRESS_EVERY {
            self.line(done);
        }
    }

    fn line(&mut self, done: u64) {
        println!("load: {} {done}/{} in {:.0} s", self.what, self.total, self.started.elapsed().as_secs_f64());
        self.last = Instant::now();
    }
}

/// The kinds of index a profile declares.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Range,
    Composite,
    Fulltext,
    Vector,
    Empty,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Range => "range",
            Kind::Composite => "composite",
            Kind::Fulltext => "full-text",
            Kind::Vector => "vector",
            Kind::Empty => "empty-label range",
        }
    }
}

/// One index declaration.
struct Decl {
    name: String,
    kind: Kind,
    text: String,
}

/// Every index the profile declares, in its order, named
/// `rscale_<kind letter><n>`.
fn declarations(p: &Profile) -> Vec<Decl> {
    let mut out = Vec::new();
    let mut n: BTreeMap<char, usize> = BTreeMap::new();
    let mut next_name = |tag: char| {
        let k = n.entry(tag).or_default();
        *k += 1;
        format!("rscale_{tag}{k}")
    };
    for spec in &p.labels {
        let l = &spec.name;
        for prop in &spec.range {
            let name = next_name('r');
            out.push(Decl { text: format!("CREATE INDEX {name} FOR (n:{l}) ON (n.{prop})"), name, kind: Kind::Range });
        }
        for c in &spec.composite {
            let name = next_name('c');
            let on = c.iter().map(|p| format!("n.{p}")).collect::<Vec<_>>().join(", ");
            out.push(Decl { text: format!("CREATE INDEX {name} FOR (n:{l}) ON ({on})"), name, kind: Kind::Composite });
        }
        for q in 0..spec.fulltext {
            let name = next_name('f');
            out.push(Decl {
                text: format!("CREATE FULLTEXT INDEX {name} FOR (n:{l}) ON EACH [n.txt{q}]"),
                name,
                kind: Kind::Fulltext,
            });
        }
        for q in 0..spec.vector {
            let name = next_name('v');
            out.push(Decl {
                text: format!(
                    "CREATE VECTOR INDEX {name} FOR (n:{l}) ON (n.vec{q}) OPTIONS {{indexConfig: \
                     {{`vector.dimensions`: {VECTOR_DIMENSIONS}, `vector.similarity_function`: 'cosine'}}}}"
                ),
                name,
                kind: Kind::Vector,
            });
        }
    }
    for e in 1..=p.empty_label_indexes {
        let name = next_name('e');
        out.push(Decl { text: format!("CREATE INDEX {name} FOR (n:E{e}) ON (n.{KEY})"), name, kind: Kind::Empty });
    }
    out
}

/// The names `SHOW INDEXES` lists on `g`.
fn listed_indexes(g: &Graph) -> Result<BTreeSet<String>, String> {
    let stmt = parse_any("SHOW INDEXES YIELD name RETURN name").map_err(|e| format!("SHOW INDEXES: {e}"))?;
    let rows = run_stmt(g, &stmt, BTreeMap::new()).map_err(|e| format!("SHOW INDEXES: {e}"))?.rows;
    Ok(rows
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        })
        .collect())
}

/// The bytes of every file under `p`.
fn dir_bytes(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_bytes(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// Whether two directories are one.
fn same_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn load(args: &[String]) -> Result<(), Fail> {
    let f = flags(args, &["--profile", "--dir", "--wal-dir", "--scale", "--seed", "--cache-mb"], false)?;
    let profile = read_profile(Path::new(need(&f, "--profile")?))?;
    let dir = PathBuf::from(need(&f, "--dir")?);
    let wal_dir = f.get("--wal-dir").map(PathBuf::from);
    let scale = positive(&f, "--scale", 1.0)?;
    let seed: u64 = parsed(&f, "--seed", 1)?;
    let cache_mb: usize = parsed(&f, "--cache-mb", 4096)?;

    let empty = match std::fs::read_dir(&dir) {
        Ok(mut rd) => rd.next().is_none(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("{}: {e}", dir.display()).into()),
    };
    if !empty {
        let why = format!("{} is not empty: a load writes a store of its own into an empty directory", dir.display());
        return Err(why.into());
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let holder = format!("restartscale load, pid {}", std::process::id());
    let lock = engram_store::dirlock::DirLock::acquire(&dir, &holder).map_err(|e| format!("{}: {e}", dir.display()))?;
    let log_lock = match &wal_dir {
        Some(w) => {
            std::fs::create_dir_all(w).map_err(|e| format!("{}: {e}", w.display()))?;
            if same_dir(w, &dir) {
                None
            } else {
                Some(engram_store::dirlock::DirLock::acquire(w, &holder).map_err(|e| format!("{}: {e}", w.display()))?)
            }
        }
        None => None,
    };
    let wal = engram_log::place_wal(&dir, wal_dir.as_deref()).map_err(|e| format!("the write-ahead log: {e}"))?;

    let t0 = Instant::now();
    let layout = Layout::new(&profile, scale, seed);
    let decls = declarations(&profile);
    let total_nodes: u64 = layout.nodes.iter().sum();
    let total_rels: u64 = layout.rels.iter().sum();
    println!(
        "load: {} label(s), {} relationship type(s) at scale {scale}, seed {seed}: {total_nodes} nodes, {total_rels} \
         relationships into {}; {} index(es), declared after the load",
        profile.labels.len(),
        profile.rels.len(),
        dir.display(),
        decls.len()
    );
    let (declared, segments) = {
        engram_graph::Graph::give_the_store_its_keys();
        let (store, cache) = Store::open_paged_dir_with_wal_with(&dir, cache_mb << 20, &wal, None)
            .map_err(|e| format!("the paged directory {}: {e}", dir.display()))?;
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_bulk_ingest(true).map_err(|e| format!("bulk ingest: {e}"))?;
        let mut tail = Tail { store: &store, dir: &dir, cache: &cache, bytes: 0 };

        let mut ids: Vec<Ids> = profile.labels.iter().map(|_| Ids::default()).collect();
        let mut progress = Progress::new("nodes", total_nodes, t0);
        let mut done = 0u64;
        for (j, spec) in profile.labels.iter().enumerate() {
            let names = [spec.name.clone()];
            for i in 0..layout.nodes[j] {
                let props = layout.props(j, i, Layout::key(j, i));
                let bytes = 64 + props.iter().map(|(k, v)| k.len() as u64 + value_bytes(v)).sum::<u64>();
                let id = g.create_node(&names, &props).map_err(|e| format!("node {i} of `{}`: {e}", spec.name))?;
                ids[j].push(id);
                done += 1;
                tail.wrote(bytes, done)?;
                progress.tick(done);
            }
        }
        progress.line(done);

        let none = BTreeMap::new();
        let mut progress = Progress::new("rels", total_rels, t0);
        let mut done = 0u64;
        for (t, rel) in profile.rels.iter().enumerate() {
            for e in 0..layout.rels[t] {
                let (a, b) = layout.rel_ends(t, e);
                g.create_rel(ids[rel.from].get(a), &rel.name, ids[rel.to].get(b), &none)
                    .map_err(|err| format!("relationship {e} of `{}`: {err}", rel.name))?;
                done += 1;
                tail.wrote(REL_BYTES, done)?;
                progress.tick(done);
            }
        }
        progress.line(done);
        g.set_bulk_ingest(false).map_err(|e| format!("leaving bulk ingest: {e}"))?;

        let mut declared = Vec::new();
        for d in &decls {
            let stmt = parse_any(&d.text).map_err(|e| format!("`{}` does not parse: {e}", d.text))?;
            match run_stmt(&g, &stmt, BTreeMap::new()) {
                Ok(_) => declared.push(d.name.clone()),
                Err(e) if matches!(d.kind, Kind::Fulltext | Kind::Vector) => {
                    let (kind, name, text) = (d.kind.word(), &d.name, &d.text);
                    println!("load: skipped the {kind} index {name}: the engine refused `{text}`: {e}");
                }
                Err(e) => return Err(format!("the {} index `{}` was refused: {e}", d.kind.word(), d.text).into()),
            }
        }
        let listed = listed_indexes(&g)?;
        let missing: Vec<&String> = declared.iter().filter(|n| !listed.contains(*n)).collect();
        if !missing.is_empty() {
            return Err(format!("declared and not listed by SHOW INDEXES: {missing:?}").into());
        }
        let skipped = decls.len() - declared.len();
        if skipped > 0 {
            println!("load: {skipped} index(es) skipped");
        }

        tail.spill()?;
        store.compact_paged_to_dir(&dir, &cache).map_err(|e| format!("the compaction of {}: {e}", dir.display()))?;
        let (left, resident) = (store.tail_versions(), store.resident_segment_count());
        if left > 0 || resident > 0 {
            return Err(format!(
                "{left} version(s) in the tail and {resident} segment(s) in memory after the last spill: the \
                 store is not all on disk"
            )
            .into());
        }
        (declared.len(), store.segment_count())
    };
    // Let go as the server does once its store is closed: a server started
    // next finds no record of this process.
    drop(log_lock);
    drop(lock);
    let bytes = dir_bytes(&dir) + wal_dir.as_deref().filter(|w| !same_dir(w, &dir)).map_or(0, dir_bytes);
    println!("load: {segments} segment(s) on disk, the log checkpointed behind them");
    println!(
        "load: done: nodes {total_nodes}, rels {total_rels}, indexes {declared}, {:.0} s, {bytes} bytes on disk",
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

// ── hour ────────────────────────────────────────────────────────────────────

/// One unit: its mix entry, and its statements, each the index of a text of
/// its entry with the values it is bound with.
struct Unit {
    entry: usize,
    stmts: Vec<(usize, BTreeMap<String, Value>)>,
}

/// The write mix, ready to run.
struct Plan<'p> {
    layout: Layout<'p>,
    run: u64,
    /// Each entry's statement texts.
    texts: Vec<Vec<String>>,
    /// The entries' weights, summed in order.
    cumulative: Vec<u64>,
}

fn params<const N: usize>(kv: [(&str, Value); N]) -> BTreeMap<String, Value> {
    kv.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// `n` properties to set, `set0`, `set1`, ...: integers and strings in turn.
fn set_map(n: u64, rng: &mut Rng) -> Value {
    Value::Map(
        (0..n)
            .map(|q| {
                let x = rng.next_u64();
                let v = if q.is_multiple_of(2) { Value::Int((x >> 1) as i64) } else { Value::Str(format!("u{x:x}")) };
                (format!("set{q}"), v)
            })
            .collect(),
    )
}

/// The statements a shape runs, as the module's documentation lists them.
fn statements(p: &Profile, shape: &Shape) -> Vec<String> {
    let label = move |l: usize| p.labels[l].name.as_str();
    match shape {
        Shape::UpsertNode { label: l, .. } if p.labels[*l].keyed() => {
            vec![format!("MERGE (n:{} {{{KEY}: $k}}) ON CREATE SET n += $init SET n += $set", label(*l))]
        }
        Shape::UpsertNode { label: l, .. } => vec![format!("CREATE (n:{}) SET n += $props", label(*l))],
        Shape::AddLabels { label: l, add, .. } => {
            let mut added = String::new();
            for a in add {
                added.push(':');
                added.push_str(a);
            }
            if p.labels[*l].keyed() {
                vec![format!(
                    "MERGE (n:{} {{{KEY}: $k}}) ON CREATE SET n += $init SET n{added} SET n += $set",
                    label(*l)
                )]
            } else {
                vec![format!("CREATE (n:{}{added}) SET n += $props", label(*l))]
            }
        }
        Shape::SetProps { label: l, .. } => vec![format!("MATCH (n:{} {{{KEY}: $k}}) SET n += $set", label(*l))],
        Shape::UpsertRel { rel_type, from, to, .. } => vec![format!(
            "MATCH (a:{} {{{KEY}: $a}}) MATCH (b:{} {{{KEY}: $b}}) MERGE (a)-[r:{rel_type}]->(b) SET r += $set",
            label(*from),
            label(*to)
        )],
        Shape::Sweep { label: l, by, count_type, .. } => vec![
            format!("MATCH (n:{} {{{by}: $v}}) RETURN n.{KEY}, size([(n)-[:{count_type}]->() | 1])", label(*l)),
            format!("MATCH (n:{} {{{by}: $v}}) SET n += $set", label(*l)),
        ],
        Shape::Expand { label: l, rel_type, to, limit, .. } => vec![format!(
            "MATCH (n:{} {{{KEY}: $k}})-[:{rel_type}]->(m:{to}) WITH m LIMIT {limit} SET m += $set",
            label(*l)
        )],
        Shape::Batched { rel_type, from, to, .. } => vec![format!(
            "UNWIND $pairs AS p MATCH (a:{} {{{KEY}: p.a}}) MATCH (b:{} {{{KEY}: p.b}}) CREATE (a)-[:{rel_type}]->(b)",
            label(*from),
            label(*to)
        )],
    }
}

/// What a shape names, for its summary line.
fn subject(p: &Profile, shape: &Shape) -> String {
    let label = |l: &usize| p.labels[*l].name.clone();
    match shape {
        Shape::UpsertNode { label: l, .. } | Shape::SetProps { label: l, .. } => label(l),
        Shape::AddLabels { label: l, add, .. } => format!("{}+{}", label(l), add.join("+")),
        Shape::Sweep { label: l, by, .. } => format!("{}.{by}", label(l)),
        Shape::Expand { label: l, rel_type, to, .. } => format!("{}-{rel_type}->{to}", label(l)),
        Shape::UpsertRel { rel_type, from, to, .. } | Shape::Batched { rel_type, from, to, .. } => {
            format!("{}-{rel_type}->{}", label(from), label(to))
        }
    }
}

impl<'p> Plan<'p> {
    fn new(layout: Layout<'p>, run: u64) -> Plan<'p> {
        let p = layout.p;
        let texts = p.mix.iter().map(|e| statements(p, &e.shape)).collect();
        let mut sum = 0u64;
        let cumulative = p
            .mix
            .iter()
            .map(|e| {
                sum += e.weight;
                sum
            })
            .collect();
        Plan { layout, run, texts, cumulative }
    }

    /// A loaded node of `label`, at random.
    fn existing(&self, label: usize, rng: &mut Rng) -> String {
        Layout::key(label, rng.below(self.layout.nodes[label]))
    }

    /// The key and `$init` of a node upsert: a new key and what a loaded
    /// node carries, with probability `create_share`, else a loaded key.
    fn upsert(&self, label: usize, create_share: f64, s: u64, rng: &mut Rng) -> (String, Value) {
        if rng.chance(create_share) {
            let key = Layout::new_key(self.run, s);
            let mut init = self.layout.props(label, s, key.clone());
            init.remove(KEY);
            (key, Value::Map(init))
        } else {
            (self.existing(label, rng), Value::Map(BTreeMap::new()))
        }
    }

    /// A created node's properties for a label without a key index: what a
    /// loaded node carries, a new key, and `set`.
    fn created(&self, label: usize, s: u64, set: Value) -> Value {
        let mut props = self.layout.props(label, s, Layout::new_key(self.run, s));
        if let Value::Map(m) = set {
            props.extend(m);
        }
        Value::Map(props)
    }

    /// Unit `s`: the same unit whichever client runs it.
    fn unit(&self, s: u64) -> Unit {
        let l = &self.layout;
        let p = l.p;
        let mut rng = Rng(hash(&[l.seed, self.run, s, 0x756E_6974]));
        let total = self.cumulative.last().copied().unwrap_or(0);
        let pick = rng.below(total);
        let entry = self.cumulative.partition_point(|&c| c <= pick);
        let stmts = match &p.mix[entry].shape {
            Shape::UpsertNode { label, set_props, create_share }
            | Shape::AddLabels { label, set_props, create_share, .. } => {
                let set = set_map(*set_props, &mut rng);
                if p.labels[*label].keyed() {
                    let (k, init) = self.upsert(*label, *create_share, s, &mut rng);
                    vec![(0, params([("k", Value::Str(k)), ("init", init), ("set", set)]))]
                } else {
                    vec![(0, params([("props", self.created(*label, s, set))]))]
                }
            }
            Shape::SetProps { label, set_props } => {
                let k = self.existing(*label, &mut rng);
                vec![(0, params([("k", Value::Str(k)), ("set", set_map(*set_props, &mut rng))]))]
            }
            Shape::UpsertRel { from, to, loaded, set_props, create_share, .. } => {
                let (a, b) = match loaded.filter(|&t| l.rels[t] > 0) {
                    Some(t) if !rng.chance(*create_share) => l.rel_ends(t, rng.below(l.rels[t])),
                    _ => (rng.below(l.nodes[*from]), rng.below(l.nodes[*to])),
                };
                let set = set_map(*set_props, &mut rng);
                vec![(
                    0,
                    params([
                        ("a", Value::Str(Layout::key(*from, a))),
                        ("b", Value::Str(Layout::key(*to, b))),
                        ("set", set),
                    ]),
                )]
            }
            Shape::Sweep { label, set_props, .. } => {
                let v = Value::Str(format!("v{}", rng.below(l.cardinality(*label))));
                let set = set_map(*set_props, &mut rng);
                vec![(0, params([("v", v.clone())])), (1, params([("v", v), ("set", set)]))]
            }
            Shape::Expand { label, set_props, .. } => {
                let k = self.existing(*label, &mut rng);
                vec![(0, params([("k", Value::Str(k)), ("set", set_map(*set_props, &mut rng))]))]
            }
            Shape::Batched { from, to, batch, .. } => {
                let pairs: Vec<Value> = (0..*batch)
                    .map(|_| {
                        let a = self.existing(*from, &mut rng);
                        let b = self.existing(*to, &mut rng);
                        Value::Map(params([("a", Value::Str(a)), ("b", Value::Str(b))]))
                    })
                    .collect();
                vec![(0, params([("pairs", Value::List(pairs.into()))]))]
            }
        };
        Unit { entry, stmts }
    }
}

/// The one integer of a one-row, one-column answer.
fn one_int(rows: &[Value]) -> Option<i64> {
    match rows {
        [Value::List(cols)] => match cols.as_slice() {
            [Value::Int(n)] => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// Refuse a server that does not hold what a load of this profile at this
/// scale and seed made, where the mix matches on it.
fn check_server(c: &mut Client, plan: &Plan) -> Result<(), String> {
    let l = &plan.layout;
    let p = l.p;
    let mut matched: BTreeSet<usize> = BTreeSet::new();
    let mut rel_probes: BTreeSet<usize> = BTreeSet::new();
    for e in &p.mix {
        match &e.shape {
            Shape::UpsertNode { label, create_share, .. } | Shape::AddLabels { label, create_share, .. } => {
                if *create_share < 1.0 {
                    matched.insert(*label);
                }
            }
            Shape::SetProps { label, .. } | Shape::Sweep { label, .. } | Shape::Expand { label, .. } => {
                matched.insert(*label);
            }
            Shape::UpsertRel { from, to, loaded, create_share, .. } => {
                matched.extend([*from, *to]);
                if let Some(t) = loaded.filter(|&t| l.rels[t] > 0 && *create_share < 1.0) {
                    rel_probes.insert(t);
                }
            }
            Shape::Batched { from, to, .. } => matched.extend([*from, *to]),
        }
    }
    let mismatch = "give `hour` the --scale and --seed the load was given";
    for &label in &matched {
        let name = &p.labels[label].name;
        let loaded = l.nodes[label];
        let rows = c
            .query(&format!("MATCH (n:{name}) RETURN count(n)"))
            .map_err(|e| format!("counting `{name}` on the server: {e}"))?;
        let held = one_int(&rows).ok_or_else(|| format!("counting `{name}` answered {rows:?}"))?;
        if held < 0 || (held as u64) < loaded {
            return Err(format!(
                "the server holds {held} `{name}` node(s), fewer than the {loaded} the load made: {mismatch}"
            ));
        }
        if p.labels[label].keyed() && loaded > 0 {
            let last = Layout::key(label, loaded - 1);
            let rows = c
                .query_with(
                    &format!("MATCH (n:{name} {{{KEY}: $k}}) RETURN count(n)"),
                    params([("k", Value::Str(last.clone()))]),
                )
                .map_err(|e| format!("finding `{name}` {last} on the server: {e}"))?;
            if one_int(&rows).unwrap_or(0) < 1 {
                return Err(format!("the server holds no `{name}` with key {last}, the last the load made: {mismatch}"));
            }
        }
    }
    for &t in &rel_probes {
        let r = &p.rels[t];
        let (a, b) = l.rel_ends(t, 0);
        let (from, to) = (&p.labels[r.from].name, &p.labels[r.to].name);
        let text = format!("MATCH (a:{from} {{{KEY}: $a}})-[r:{}]->(b:{to} {{{KEY}: $b}}) RETURN count(r)", r.name);
        let rows = c
            .query_with(
                &text,
                params([("a", Value::Str(Layout::key(r.from, a))), ("b", Value::Str(Layout::key(r.to, b)))]),
            )
            .map_err(|e| format!("finding the first `{}` the load made: {e}", r.name))?;
        if one_int(&rows).unwrap_or(0) < 1 {
            return Err(format!("the server holds no `{}` where the load made its first: {mismatch}", r.name));
        }
    }
    println!("hour: the server holds what the load made of the {} label(s) the mix matches on", matched.len());
    Ok(())
}

/// One run of `unit` as a managed transaction: its outcome, and how many
/// times it was run again.
fn run_unit(c: &mut Client, plan: &Plan, unit: &Unit) -> (std::io::Result<()>, u32) {
    let texts = &plan.texts[unit.entry];
    let mut seen = 0u32;
    let attempts = NonZeroU32::new(ATTEMPTS).expect("ATTEMPTS is not zero");
    let outcome = c.execute_write(attempts, |c, attempt| {
        seen = attempt;
        for (t, bound) in &unit.stmts {
            c.query_with(&texts[*t], bound.clone())?;
        }
        Ok(())
    });
    match outcome {
        Ok(managed) => (Ok(()), u32::try_from(managed.refused.len()).unwrap_or(u32::MAX)),
        Err(e) => (Err(e), seen.saturating_sub(1)),
    }
}

/// Units, retries, failures and latencies, over a window or a run.
#[derive(Default)]
struct Tally {
    units: u64,
    retries: u64,
    failed: u64,
    ms: Vec<f64>,
}

impl Tally {
    fn add(&mut self, ms: f64, retries: u32, failed: bool) {
        self.units += 1;
        self.retries += u64::from(retries);
        self.failed += u64::from(failed);
        self.ms.push(ms);
    }

    /// `(p50, p99)` of its latencies, in ms.
    fn quantiles(&self) -> (f64, f64) {
        let mut v = self.ms.clone();
        v.sort_by(f64::total_cmp);
        let at = |q: f64| {
            if v.is_empty() {
                f64::NAN
            } else {
                v[((q * (v.len() - 1) as f64).round() as usize).min(v.len() - 1)]
            }
        };
        (at(0.50), at(0.99))
    }
}

/// What every client has done, shared.
struct Stats {
    window: Tally,
    total: Tally,
    shapes: Vec<Tally>,
    /// How late the window's latest-started unit began, in seconds.
    lag: f64,
    shown: usize,
}

/// A client counted out of the running when it ends, by a return or a
/// panic, so the report loop ends with the last of them.
struct Running<'a>(&'a AtomicUsize);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One hour's run: what every client reads.
struct Hour<'a> {
    plan: &'a Plan<'a>,
    stats: &'a Mutex<Stats>,
    next: &'a AtomicU64,
    scheduled: u64,
    rate: f64,
    t0: Instant,
    end: Instant,
}

impl Hour<'_> {
    fn stats(&self) -> std::sync::MutexGuard<'_, Stats> {
        self.stats.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One client: take the next unit, wait for its time, run it, until the
    /// units or the span run out.
    fn client(&self, cid: usize, mut c: Client, target: &Target) {
        let mut broken = 0u32;
        loop {
            let s = self.next.fetch_add(1, Ordering::Relaxed);
            if s >= self.scheduled || Instant::now() >= self.end {
                return;
            }
            let due = self.t0 + Duration::from_secs_f64(s as f64 / self.rate);
            let now = Instant::now();
            if due > now {
                std::thread::sleep(due - now);
            }
            let unit = self.plan.unit(s);
            let started = Instant::now();
            let (outcome, retries) = run_unit(&mut c, self.plan, &unit);
            let ms = started.elapsed().as_secs_f64() * 1e3;
            let lag = started.saturating_duration_since(due).as_secs_f64();
            let transport = matches!(&outcome, Err(e) if failure_code(e).is_none());
            {
                let mut st = self.stats();
                let failed = outcome.is_err();
                st.window.add(ms, retries, failed);
                st.total.add(ms, retries, failed);
                st.shapes[unit.entry].add(ms, retries, failed);
                st.lag = st.lag.max(lag);
                if let Err(e) = &outcome {
                    if st.shown < FAILURES_SHOWN {
                        st.shown += 1;
                        let kind = self.plan.layout.p.mix[unit.entry].kind;
                        eprintln!("hour: unit {s} ({kind}) failed after {retries} retries: {e}");
                    }
                }
            }
            // A connection the transport broke is opened again; one that
            // cannot be, RECONNECTS times running, ends the client.
            if transport {
                match target.connect(cid) {
                    Ok(fresh) => {
                        c = fresh;
                        broken = 0;
                    }
                    Err(e) => {
                        broken += 1;
                        eprintln!("hour: client {cid} could not connect again: {e}");
                        if broken >= RECONNECTS {
                            eprintln!("hour: client {cid} stops");
                            return;
                        }
                    }
                }
            }
        }
    }

    /// A line every `REPORT_EVERY` while a client runs.
    fn report(&self, running: &AtomicUsize) {
        let mut next_line = self.t0 + REPORT_EVERY;
        while running.load(Ordering::Acquire) > 0 {
            let now = Instant::now();
            if now < next_line {
                std::thread::sleep((next_line - now).min(Duration::from_millis(200)));
                continue;
            }
            let (w, lag, total) = {
                let mut st = self.stats();
                let lag = std::mem::take(&mut st.lag);
                (std::mem::take(&mut st.window), lag, st.total.units)
            };
            let (p50, p99) = w.quantiles();
            println!(
                "hour: {:.0} s: units {} ({total} total), {:.1} units/s, retries {}, failed {}, p50 {p50:.1} ms, p99 \
                 {p99:.1} ms, lag {lag:.1} s",
                next_line.duration_since(self.t0).as_secs_f64(),
                w.units,
                w.units as f64 / REPORT_EVERY.as_secs_f64(),
                w.retries,
                w.failed
            );
            next_line += REPORT_EVERY;
        }
    }
}

fn hour(args: &[String], argv: &[String]) -> Result<(), Fail> {
    let f = flags(
        args,
        &["--profile", "--bolt", "--scale", "--seed", "--run", "--minutes", "--rate-scale", "--clients"],
        true,
    )?;
    let profile = read_profile(Path::new(need(&f, "--profile")?))?;
    let bolt = need(&f, "--bolt")?;
    let scale = positive(&f, "--scale", 1.0)?;
    let seed: u64 = parsed(&f, "--seed", 1)?;
    let run: u64 = parsed(&f, "--run", 0)?;
    let minutes = positive(&f, "--minutes", 60.0)?;
    let rate_scale = positive(&f, "--rate-scale", 1.0)?;
    let clients: usize = parsed(&f, "--clients", 4)?;
    if clients == 0 {
        return Err(Fail::Usage("--clients takes at least 1".into()));
    }
    if run >= 1 << (63 - LABEL_SHIFT) {
        return Err(Fail::Usage(format!("--run takes a number below 2^{}", 63 - LABEL_SHIFT)));
    }
    if profile.mix.is_empty() {
        return Err(Fail::Run("the profile has no write_mix to run".into()));
    }
    let rate = profile.units_per_hour * rate_scale / 3600.0;
    let span = minutes * 60.0;
    let scheduled = (rate * span).floor() as u64;
    if scheduled == 0 {
        return Err(Fail::Usage(format!(
            "{} units an hour for {minutes} minute(s) is no unit: raise --minutes or --rate-scale",
            profile.units_per_hour * rate_scale
        )));
    }
    let target = target_from_args(bolt, argv).map_err(Fail::Usage)?;
    let plan = Plan::new(Layout::new(&profile, scale, seed), run);

    // Every client connected before the clock starts.
    let mut conns = Vec::with_capacity(clients);
    for cid in 0..clients {
        conns.push(target.connect(cid).map_err(|e| format!("cannot reach {bolt}: {e}"))?);
    }
    check_server(&mut conns[0], &plan)?;
    println!(
        "hour: {bolt}: {scheduled} unit(s) over {minutes} min at {rate:.2}/s ({} an hour x {rate_scale}), {clients} \
         client(s), scale {scale}, seed {seed}, run {run}",
        profile.units_per_hour
    );

    let stats = Mutex::new(Stats {
        window: Tally::default(),
        total: Tally::default(),
        shapes: profile.mix.iter().map(|_| Tally::default()).collect(),
        lag: 0.0,
        shown: 0,
    });
    let next = AtomicU64::new(0);
    let running = AtomicUsize::new(clients);
    let t0 = Instant::now();
    let state = Hour {
        plan: &plan,
        stats: &stats,
        next: &next,
        scheduled,
        rate,
        t0,
        end: t0 + Duration::from_secs_f64(span),
    };
    std::thread::scope(|scope| {
        for (cid, c) in conns.into_iter().enumerate() {
            let (state, running, target) = (&state, &running, target.clone());
            scope.spawn(move || {
                let _out = Running(running);
                state.client(cid, c, &target);
            });
        }
        state.report(&running);
    });
    let secs = t0.elapsed().as_secs_f64();

    let st = stats.into_inner().unwrap_or_else(|e| e.into_inner());
    let (p50, p99) = st.total.quantiles();
    println!(
        "hour: done: units {} of {scheduled} scheduled in {secs:.0} s, {:.2} units/s (target {rate:.2}), retries {}, \
         failed {}, p50 {p50:.1} ms, p99 {p99:.1} ms",
        st.total.units,
        st.total.units as f64 / secs.max(1e-9),
        st.total.retries,
        st.total.failed
    );
    for (i, (e, t)) in profile.mix.iter().zip(&st.shapes).enumerate() {
        let (p50, p99) = t.quantiles();
        println!(
            "hour: shape {i} {} {}: units {}, retries {}, failed {}, p50 {p50:.1} ms, p99 {p99:.1} ms",
            e.kind,
            subject(&profile, &e.shape),
            t.units,
            t.retries,
            t.failed
        );
    }
    if st.total.failed > 0 {
        return Err(Fail::Run(format!("{} unit(s) failed after their retries", st.total.failed)));
    }
    Ok(())
}

// ── checkpoint ──────────────────────────────────────────────────────────────

fn checkpoint(args: &[String], argv: &[String]) -> Result<(), Fail> {
    let f = flags(args, &["--bolt"], true)?;
    let bolt = need(&f, "--bolt")?;
    let target = target_from_args(bolt, argv).map_err(Fail::Usage)?;
    let mut c = target.connect(0).map_err(|e| format!("cannot reach {bolt}: {e}"))?;
    let t = Instant::now();
    let rows = c
        .query(
            "CALL engram.checkpoint() YIELD spilled, segments, resident, tail \
             RETURN spilled, segments, resident, tail",
        )
        .map_err(|e| format!("engram.checkpoint() was refused: {e}"))?;
    let ms = t.elapsed().as_millis();
    let cols = match rows.as_slice() {
        [Value::List(cols)] => cols.as_slice(),
        other => return Err(format!("engram.checkpoint() answered {other:?}, not one row").into()),
    };
    let int = |i: usize| match cols.get(i) {
        Some(Value::Int(n)) => Ok(*n),
        other => Err(format!("engram.checkpoint()'s column {i} is {other:?}, not an integer")),
    };
    let (spilled, segments, resident, tail) = (int(0)?, int(1)?, int(2)?, int(3)?);
    println!("checkpoint: spilled {spilled}, segments {segments}, resident {resident}, tail {tail} in {ms} ms");
    if resident != 0 {
        let why = format!("{resident} sealed segment(s) are still resident after the checkpoint: it is not durable");
        return Err(why.into());
    }
    Ok(())
}

// ── The command line ────────────────────────────────────────────────────────

/// The flags of `args`, each `--name value`: those in `known`, and with
/// `target`, the Bolt floor's (`TARGET_FLAGS`), which `target_from_args`
/// reads itself.
fn flags(args: &[String], known: &[&str], target: bool) -> Result<BTreeMap<String, String>, Fail> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let ours = known.contains(&a);
        let reach = target && TARGET_FLAGS.contains(&a);
        if !(ours || reach) {
            return Err(Fail::Usage(format!("unknown option {a:?}")));
        }
        let Some(v) = args.get(i + 1) else {
            return Err(Fail::Usage(format!("{a} takes a value, and was given none")));
        };
        if ours {
            out.insert(a.to_string(), v.clone());
        }
        i += 2;
    }
    Ok(out)
}

fn need<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, Fail> {
    f.get(k).map(String::as_str).ok_or_else(|| Fail::Usage(format!("{k} is required")))
}

fn parsed<T: std::str::FromStr>(f: &BTreeMap<String, String>, k: &str, default: T) -> Result<T, Fail> {
    match f.get(k) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| Fail::Usage(format!("{k} {v:?} is not a number it takes"))),
    }
}

fn positive(f: &BTreeMap<String, String>, k: &str, default: f64) -> Result<f64, Fail> {
    let v: f64 = parsed(f, k, default)?;
    if v.is_finite() && v > 0.0 { Ok(v) } else { Err(Fail::Usage(format!("{k} takes a positive number"))) }
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let rest = argv.get(2..).unwrap_or(&[]);
    let outcome = match argv.get(1).map(String::as_str) {
        Some("load") => load(rest),
        Some("hour") => hour(rest, &argv),
        Some("checkpoint") => checkpoint(rest, &argv),
        _ => Err(Fail::Usage("name a step: load, hour or checkpoint".into())),
    };
    match outcome {
        Ok(()) => {}
        Err(Fail::Usage(why)) => {
            eprintln!("restartscale: {why}\n{USAGE}");
            std::process::exit(2);
        }
        Err(Fail::Run(why)) => {
            eprintln!("restartscale: {why}");
            std::process::exit(1);
        }
    }
}
