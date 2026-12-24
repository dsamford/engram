#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `checkpointcost <corpus dir> [--rounds N] [--queries q1,q3] [--family snb-interactive --params FILE]`
//! — what the cancellation checkpoints cost the LSQB battery, or SNB
//! Interactive's reads, in process (remediation plan §4, RP3; V12).
//!
//! RP3's budget is "none measurable on LSQB and SNB SF1". This loads a
//! corpus in the `nodes.jsonl` / `rels.jsonl` form (`load_export`) into one
//! graph and runs a battery from the statement catalogue on it, in two arms
//! interleaved round by round, the order swapped each round: no flag
//! installed, as an embedding runs a statement, and a clear flag installed,
//! as the server installs one for every statement. Medians of the rounds,
//! with their ranges. A query faster than about 20 ms is run several times a
//! round, the same number in both arms, and the round's figure is their mean.
//!
//! The battery is the nine LSQB counting queries, or, with `--family
//! snb-interactive`, the SNB Interactive reads, short and complex, each bound
//! with the values `--params` names: the file `snbparams` derives from a
//! server holding the same corpus, read as `harness` reads it. A query the
//! catalogue declares unmappable, or one the file does not parameterise, is
//! not run, and one this engine answers with an error is not measured; each
//! is named on standard error, and none is averaged into another's figure.
//!
//! Both arms pay each checkpoint's thread-local read; what the checkpoints
//! cost against none is this binary built with `--features
//! no-cancel-checkpoints`, which compiles them out. Each process names its
//! build by what a set flag does to the first query — the checked build
//! answers `Cancelled` and fires the checkpoint's event, the compiled-out one
//! answers its rows — and `twobuilds` runs the two builds interleaved:
//!
//! ```text
//! cargo run --release -p engram-bench --bin twobuilds -- --feature no-cancel-checkpoints --runs 5 \
//!   -- build --release -p engram-bench --bin checkpointcost -- datasets/sf0.1 --rounds 5
//! cargo run --release -p engram-bench --bin twobuilds -- --feature no-cancel-checkpoints --runs 5 \
//!   -- build --release -p engram-bench --bin checkpointcost -- datasets/sf0.1 --rounds 5 \
//!   --family snb-interactive --params interactive-sf0.1.json
//! ```
//!
//! Each query's two arms must answer the same rows, and the answer is
//! printed beside its times. No Bolt, no server: the checkpoints are the
//! engine's, and the wire would add only its noise.

// THE ALLOCATOR THE SERVER RUNS ON. The corpus is loaded and the battery run
// in this process, so on musl, without the server's allocator, both builds
// would be timed on musl's malloc, which collapses under a multi-GB load's
// churn and serialises allocation on one lock (engram-bench's Cargo.toml),
// and neither would measure what the server does. musl-only, as in
// `engram-server` and `libfloor`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use engram_bench::backend::Params;
use engram_bench::catalogue::{Catalogue, Dialect, Status, has_unbound, render, variant_key};
use engram_bench::params::{IdSpace, TemporalEncoding};
use engram_cypher::stmt::Stmt;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The event a checkpoint fires when it stops a statement.
const STOPPED: &str = "interp.a cancelled statement stopped at a checkpoint";

const BUILD: &str = if cfg!(feature = "no-cancel-checkpoints") {
    "checkpoints compiled out"
} else {
    "checkpoints checked"
};

/// About how long one sample of a query lasts, in milliseconds: a query
/// faster than this is run several times a sample, and a sample's figure is
/// their mean. A battery query slower than it is run once.
const SAMPLE_MS: f64 = 20.0;

/// The most runs one sample takes, however fast the query.
const MAX_RUNS_PER_SAMPLE: usize = 5_000;

/// One query of the battery, as it is run: its name (a variant's key where
/// the query has several), its statement, and the values it is bound with.
struct Query {
    name: String,
    stmt: Stmt,
    params: Params,
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// The nine LSQB counting queries, unparameterised.
fn lsqb(only: Option<&[&str]>) -> Vec<Query> {
    let catalogue = Catalogue::load().expect("the compiled-in statement catalogue");
    let mut queries = Vec::new();
    for name in catalogue.lsqb_names().expect("the catalogue's LSQB queries") {
        if only.is_some_and(|o| !o.contains(&name.as_str())) {
            continue;
        }
        let entry = catalogue.lsqb(&name, Dialect::Cypher).expect("an LSQB entry");
        if let Status::Unsupported(why) = entry.status {
            eprintln!("[checkpointcost] {name}: not run, the catalogue says {why}");
            continue;
        }
        let stmt = parse_any(&entry.text).expect("an LSQB statement parses");
        queries.push(Query {
            name,
            stmt,
            params: Params::new(),
        });
    }
    queries
}

/// The parameter file `snbparams` writes, read as `harness` reads it:
/// `{"<query>": {"<parameter>": "<text>"}}`, its `_temporal_encoding` saying
/// how the corpus holds its dates. The values stay text, and are coerced to
/// the type the catalogue declares when they are bound.
fn read_params(path: &str) -> (BTreeMap<String, BTreeMap<String, String>>, TemporalEncoding) {
    let src = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("the parameter file {path}: {e}"));
    let Ok(Value::Map(top)) = engram_cypher::json::from_json(&src) else {
        panic!("the parameter file {path} is not a JSON object");
    };
    let mut encoding = TemporalEncoding::Typed;
    let mut supplied = BTreeMap::new();
    for (query, v) in top {
        if query == "_temporal_encoding" {
            let Value::Str(e) = &v else {
                panic!("{path}: `_temporal_encoding` is not a string");
            };
            encoding = TemporalEncoding::parse(e)
                .unwrap_or_else(|| panic!("{path}: `_temporal_encoding` is `{e}`, not `typed` or `epoch_millis`"));
            continue;
        }
        // Keys beginning `_` are the file's own notes, not a query.
        if query.starts_with('_') {
            continue;
        }
        let Value::Map(values) = v else {
            panic!("{path}: `{query}` is not an object of parameters");
        };
        let values = values
            .into_iter()
            .map(|(name, v)| match v {
                Value::Str(s) => (name, s),
                Value::Int(n) => (name, n.to_string()),
                other => panic!("{path}: {query}.{name} is {other:?}, not a string or a number"),
            })
            .collect();
        supplied.insert(query, values);
    }
    (supplied, encoding)
}

/// SNB Interactive's reads, each variant bound with the file's values.
fn snb_interactive(params_file: &str, only: Option<&[&str]>) -> Vec<Query> {
    let family = engram_bench::catalogue::family("snb-interactive").expect("the snb-interactive family");
    let catalogue = family.load().expect("the compiled-in snb-interactive catalogue");
    let path = family.queries_path;
    let (supplied, encoding) = read_params(params_file);
    let mut queries = Vec::new();
    for name in catalogue.query_names(path).expect("the family's queries") {
        let entry = catalogue.query(path, &name, Dialect::Cypher).expect("an snb-interactive entry");
        if let Status::Unsupported(why) = &entry.status {
            eprintln!("[checkpointcost] {name}: not run, the catalogue says {why}");
            continue;
        }
        let variants = catalogue.variants(path, &name).expect("the query's declared parameters");
        for (label, specs) in &variants {
            let key = if variants.len() > 1 {
                variant_key(&name, label)
            } else {
                name.clone()
            };
            if only.is_some_and(|o| !o.contains(&key.as_str()) && !o.contains(&name.as_str())) {
                continue;
            }
            let values = supplied.get(&key).or_else(|| supplied.get(&name)).cloned().unwrap_or_default();
            let bound = match engram_bench::params::bind(&key, specs, &values, encoding, IdSpace::Dense) {
                Ok(bound) => bound,
                Err(why) => {
                    eprintln!("[checkpointcost] {key}: not run, unparameterised: {why}");
                    continue;
                }
            };
            // As `harness` does: a template transcribed from an upstream that
            // substitutes (`${personId}`) is rendered with the bound values;
            // the rest is bound.
            let (text, params) = if has_unbound(&entry.text) {
                let pairs: Vec<(&str, String)> =
                    bound.iter().map(|(k, v)| (k.as_str(), engram_bench::params::render_text(v))).collect();
                let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
                (render(&entry.text, &refs), Params::new())
            } else {
                (entry.text.clone(), bound)
            };
            match parse_any(&text) {
                Ok(stmt) => queries.push(Query { name: key, stmt, params }),
                Err(e) => eprintln!("[checkpointcost] {key}: not run, it does not parse: {e:?}"),
            }
        }
    }
    queries
}

/// The rows, in an order that does not depend on the run: the arms must
/// answer the same rows, and a tie a query's ordering leaves open may fall
/// either way between two runs of one arm.
fn sorted(mut rows: Vec<Vec<Value>>) -> Vec<Vec<Value>> {
    rows.sort_by_cached_key(|r| format!("{r:?}"));
    rows
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(dir) = argv.first().filter(|a| !a.starts_with("--")) else {
        eprintln!(
            "usage: checkpointcost <corpus dir> [--rounds N] [--queries q1,q3] \
             [--family snb-interactive --params FILE]"
        );
        std::process::exit(2);
    };
    let flag = |name: &str| argv.iter().position(|a| a == name).and_then(|i| argv.get(i + 1));
    let rounds: usize = flag("--rounds").and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(5);
    let only: Option<Vec<&str>> = flag("--queries").map(|s| s.split(',').collect());
    let family = flag("--family").map_or("lsqb", String::as_str);
    let queries = match (family, flag("--params")) {
        ("lsqb", None) => lsqb(only.as_deref()),
        ("snb-interactive", Some(file)) => snb_interactive(file, only.as_deref()),
        ("snb-interactive", None) => {
            eprintln!(
                "[checkpointcost] snb-interactive is parameterised: name the file `snbparams` derived from \
                 this corpus with --params"
            );
            std::process::exit(2);
        }
        ("lsqb", Some(_)) => {
            eprintln!("[checkpointcost] the LSQB battery takes no parameters; --params is for snb-interactive");
            std::process::exit(2);
        }
        (other, _) => {
            eprintln!("[checkpointcost] --family takes `lsqb` or `snb-interactive`, not `{other}`");
            std::process::exit(2);
        }
    };

    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let loaded = engram_bench::load_export(&g, std::path::Path::new(dir));
    eprintln!(
        "[checkpointcost] {BUILD}: {} nodes, {} relationships loaded in {} ms; {} {family} queries, {rounds} rounds",
        loaded.nodes,
        loaded.rels,
        loaded.load_ms,
        queries.len()
    );
    let run = |q: &Query, flag: Option<Arc<AtomicBool>>| -> Result<QueryResult, RunError> {
        with_cancel(flag, || run_stmt(&g, &q.stmt, q.params.clone()))
    };

    // The build, as a set flag shows it on the first query this engine
    // answers: one it answers with an error cannot tell the builds apart.
    let first = queries.iter().find(|q| run(q, None).is_ok()).expect("a query this engine answers");
    let (answer, trace) = engram_observe::with_trace(|| run(first, Some(Arc::new(AtomicBool::new(true)))));
    let stopped = trace.sometimes_hit().contains(STOPPED);
    let told = matches!(
        (cfg!(feature = "no-cancel-checkpoints"), &answer, stopped),
        (true, Ok(_), false) | (false, Err(RunError::Cancelled), true)
    );
    assert!(
        told,
        "{}: a set flag answered {:?} and fired the checkpoint's event: {stopped}, which is not \
         what the {BUILD} build does",
        first.name,
        answer.as_ref().map(|r| r.rows.len())
    );
    println!("{{\"build\":\"{BUILD}\"}}");

    for q in &queries {
        let name = &q.name;
        // The arms answer alike, and the first run warms what the query builds.
        let rows = match run(q, None) {
            Ok(r) => sorted(r.rows),
            Err(e) => {
                eprintln!("[checkpointcost] {name}: not measured, it answered {e:?}");
                continue;
            }
        };
        assert_eq!(
            sorted(run(q, Some(Arc::new(AtomicBool::new(false)))).expect("runs").rows),
            rows,
            "{name}: the arms answer alike"
        );
        let answer = match rows.as_slice() {
            [one] => format!("{one:?}"),
            many => format!("{} rows", many.len()),
        };
        // A sample is as many runs as last about SAMPLE_MS, the same count in
        // both arms: a short read is otherwise timed at the clock's grain.
        let once = {
            let t = Instant::now();
            std::hint::black_box(run(q, None).expect("runs"));
            t.elapsed().as_secs_f64() * 1e3
        };
        let runs = ((SAMPLE_MS / once.max(1e-3)).ceil() as usize).clamp(1, MAX_RUNS_PER_SAMPLE);
        let mut times: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        for round in 0..rounds {
            let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                let t = Instant::now();
                for _ in 0..runs {
                    let flag = (arm == 1).then(|| Arc::new(AtomicBool::new(false)));
                    std::hint::black_box(run(q, flag).expect("runs"));
                }
                times[arm].push(t.elapsed().as_secs_f64() * 1e3 / runs as f64);
            }
        }
        let [none, clear] = times;
        let ((a, alo, ahi), (b, blo, bhi)) = (median(none), median(clear));
        eprintln!(
            "{name:<5} {answer}  {runs} run(s) a sample  no flag {a:>9.3} ms [{alo:.3}-{ahi:.3}]   clear flag \
             {b:>9.3} ms [{blo:.3}-{bhi:.3}]   {:+.2}%",
            (b / a - 1.0) * 100.0
        );
        let shape = format!("{family} {name}");
        println!("{{\"build\":\"{BUILD}\",\"shape\":\"{shape}\",\"arm\":\"no flag\",\"value\":{a},\"unit\":\"ms\"}}");
        println!("{{\"build\":\"{BUILD}\",\"shape\":\"{shape}\",\"arm\":\"clear flag\",\"value\":{b},\"unit\":\"ms\"}}");
    }
}
