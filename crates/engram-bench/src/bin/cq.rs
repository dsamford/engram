//! `cq` — run Cypher statements against a live server and print the rows.
//!
//! The smallest possible Bolt client: `cq <addr> <statement> [statement...]`,
//! one statement per argument, rows printed one per line, and after them the
//! plan an `EXPLAIN` or a `PROFILE` returned, one operator a line. A secured server is
//! reached as the harnesses reach one (`engram_bench::floor::TARGET_FLAGS`):
//! `--tls <ca.pem>` over TLS, presenting `--tls-client-cert <cert.pem>` and
//! `--tls-client-key <key.pem>` to a server that asks for a client
//! certificate, and `--auth basic:<user>:<password-file>` as that account,
//! its password read from the file.
//!
//! Written because the stress harness can only run its own PROFILES, and
//! investigating a harness finding needs the ability to ask the server a
//! question the harness did not think of. The w6 sweep reported
//! "577054 edge(s) but only 586126 bind both endpoints", which is the wrong
//! shape for the defect it names, and settling that needs exactly this: two
//! counts, on a quiescent store, repeatable.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

// THE ALLOCATOR THE SERVER RUNS ON (ledger L-1637). The benchmark machine runs this
// binary built for musl, whose system allocator is a single arena: every
// allocating thread queues on its one lock, and multi-GB churn collapses it
// (engram-server's Cargo.toml). Here it administers the server a run times,
// and runs where the timed clients run. engram-server installs mimalloc there,
// and so does every binary the pod's build makes
// (`measurements/pod/build-v12-pod.sh` refuses one that does not). musl-only;
// on every other target this compiles away.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    // `cq --shape <statement>...` (ledger L-2353): each statement's shape
    // digest (the slow line's, and the key of the server's
    // `/statement-shapes`) and its shape, literals masked, tab-separated, one
    // line a statement; no server. A reading maps another engine's statement
    // texts to engram's own response times by it.
    if std::env::args().nth(1).as_deref() == Some("--shape") {
        for statement in std::env::args().skip(2) {
            let digest: String = engram_bolt::statement_digest(&statement)[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("{digest}\t{}", engram_bolt::statement_shape(&statement));
        }
        return;
    }
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| {
        eprintln!("usage: cq <addr> [--param k=v]... [--auth basic:<user>:<password-file>] [--tls <ca.pem>] <statement> [statement...]");
        std::process::exit(2);
    });
    // `--param k=v` before or between statements. A value that parses as an
    // integer is sent as one: FinBench's `truncationLimit` is compared as a
    // number, and a string "100" would silently fail to match rather than
    // refuse, which is the failure this tool exists to avoid.
    //
    // `--param k:TYPE=v` binds `v` as the harness binds a catalogue parameter
    // of that type (`engram_bench::params::coerce`): `date:DATETIME=2011-05-
    // 09T06:21:15.141Z` arrives a DATETIME, as the benchmark sends it. A
    // decomposition probe that wrote the date as a `datetime('…')` literal
    // instead measured SNB BI bi4 at 27 s against the harness's 13 s.
    //
    // `--repeat N` runs each statement N times on the one connection and
    // prints each run's client-side milliseconds; the rows are printed for the
    // first run only. A decomposition of a 40 ms statement cannot be timed
    // from a shell: the benchmark machine's clock is `/proc/uptime`, 10 ms a tick.
    let mut statements: Vec<String> = Vec::new();
    let mut params: std::collections::BTreeMap<String, engram_cypher::Value> = Default::default();
    let mut repeat: usize = 1;
    // The flags that say how the server is reached and logged on to, each
    // with its value.
    let mut reach: Vec<String> = Vec::new();
    let mut rest: Vec<String> = args.collect();
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--repeat" {
            match rest.get(i + 1).map(|n| n.parse::<usize>()) {
                Some(Ok(n)) if n >= 1 => repeat = n,
                _ => {
                    eprintln!("cq: --repeat takes a count of at least 1");
                    std::process::exit(2);
                }
            }
            i += 2;
        } else if engram_bench::floor::TARGET_FLAGS.contains(&rest[i].as_str()) {
            let Some(v) = rest.get(i + 1) else {
                eprintln!("cq: {} needs a value", rest[i]);
                std::process::exit(2);
            };
            reach.extend([rest[i].clone(), v.clone()]);
            i += 2;
        } else if rest[i] == "--param" {
            let Some(kv) = rest.get(i + 1) else {
                eprintln!("cq: --param needs key=value");
                std::process::exit(2);
            };
            let Some((k, v)) = kv.split_once('=') else {
                eprintln!("cq: --param takes key=value, got `{kv}`");
                std::process::exit(2);
            };
            let (k, val) = match k.split_once(':') {
                Some((name, ty)) => match engram_bench::params::coerce(v, ty) {
                    Ok(val) => (name, val),
                    Err(e) => {
                        eprintln!("cq: --param {kv}: {e}");
                        std::process::exit(2);
                    }
                },
                None => (
                    k,
                    match v.parse::<i64>() {
                        Ok(n) => engram_cypher::Value::Int(n),
                        Err(_) => engram_cypher::Value::Str(v.to_string()),
                    },
                ),
            };
            params.insert(k.to_string(), val);
            i += 2;
        } else {
            statements.push(std::mem::take(&mut rest[i]));
            i += 1;
        }
    }
    if statements.is_empty() {
        eprintln!("usage: cq <addr> [--param k=v]... [--repeat N] <statement> [statement...]");
        std::process::exit(2);
    }
    let target = engram_bench::floor::target_from_args(&addr, &reach).unwrap_or_else(|e| {
        eprintln!("cq: {e}");
        std::process::exit(2);
    });
    let mut c = match target.connect(0) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("connect {addr}: {e}");
            std::process::exit(1);
        }
    };
    let mut failed = false;
    for s in &statements {
        println!("--- {s}");
        for run in 0..repeat {
            let started = std::time::Instant::now();
            let got = c.query_with(s, params.clone());
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            match got {
                Ok(rows) => {
                    if repeat > 1 {
                        println!("[cq] run {} {ms:.2} ms {} row(s)", run + 1, rows.len());
                    }
                    if run == 0 {
                        for r in rows {
                            println!("{r:?}");
                        }
                        // An EXPLAIN's or a PROFILE's plan is on the stream's last
                        // SUCCESS, not in a row (ledger L-2439): an EXPLAIN has no
                        // row, and printed nothing at all.
                        for line in plan_lines(c.last_summary()) {
                            println!("{line}");
                        }
                    }
                }
                Err(e) => {
                    println!("ERROR {e}");
                    failed = true;
                    break;
                }
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

/// The plan a statement's summary carries, as lines to print: the statement's
/// `type`, then one line an operator, indented by its depth, with its
/// arguments in the server's own words (`Details`, `EstimatedRows`, and under
/// PROFILE `Ran`, `Won`, `Claimed`) and, under PROFILE, its measured figures
/// where they are not zero, its time in milliseconds. Nothing for a summary with no `plan` or
/// `profile`, which is every statement that is neither an EXPLAIN nor a
/// PROFILE. The root's planner and runtime names and versions are left out:
/// they say nothing of the statement.
fn plan_lines(summary: &std::collections::BTreeMap<String, engram_cypher::Value>) -> Vec<String> {
    use engram_cypher::Value;
    let Some((word, Value::Map(root))) = ["plan", "profile"].iter().find_map(|w| summary.get(*w).map(|v| (*w, v)))
    else {
        return Vec::new();
    };
    let mut out = vec![match summary.get("type") {
        Some(Value::Str(t)) => format!("[{word}] type {t}"),
        _ => format!("[{word}]"),
    }];
    fn operator(word: &str, op: &std::collections::BTreeMap<String, Value>, depth: usize, out: &mut Vec<String>) {
        const UNSAID: [&str; 5] = ["planner", "runtime", "planner-version", "runtime-version", "version"];
        const MEASURED: [&str; 5] = ["rows", "dbHits", "time", "pageCacheHits", "pageCacheMisses"];
        let text = |v: &Value| match v {
            Value::Str(s) => s.clone(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => f.to_string(),
            Value::Bool(b) => b.to_string(),
            other => format!("{other:?}"),
        };
        let mut line = format!("[{word}] {}", "  ".repeat(depth));
        line.push_str(&op.get("operatorType").map_or_else(|| "?".to_string(), text));
        if let Some(Value::Map(args)) = op.get("args") {
            for (k, v) in args {
                if !UNSAID.contains(&k.as_str()) {
                    line.push_str(&format!(" | {k}: {}", text(v)));
                }
            }
        }
        for k in MEASURED {
            match op.get(k) {
                Some(Value::Int(0)) | None => {}
                // PROFILE's `time` is in nanoseconds: said in milliseconds, with
                // its unit, so a reading is not off by a factor of a million.
                Some(Value::Int(ns)) if k == "time" => {
                    line.push_str(&format!(" | time {}.{:03} ms", ns / 1_000_000, (ns / 1_000) % 1_000));
                }
                Some(v) => line.push_str(&format!(" | {k} {}", text(v))),
            }
        }
        out.push(line);
        if let Some(Value::List(children)) = op.get("children") {
            for c in children.iter() {
                if let Value::Map(c) = c {
                    operator(word, c, depth + 1, out);
                }
            }
        }
    }
    operator(word, root, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::plan_lines;
    use engram_cypher::Value;
    use std::collections::BTreeMap;

    fn map(entries: &[(&str, Value)]) -> Value {
        Value::Map(entries.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect::<BTreeMap<_, _>>())
    }

    /// AN EXPLAIN'S PLAN IS PRINTED, ONE OPERATOR A LINE (ledger L-2439): the
    /// type, each operator under its parent with what the server says of
    /// it, a PROFILE's figures where it measured any, and nothing for a
    /// summary that carries no plan.
    #[test]
    fn a_plan_is_printed_one_operator_a_line_and_no_plan_prints_nothing() {
        let scan = map(&[
            ("operatorType", Value::Str("NodeByLabelScan".into())),
            ("args", map(&[("Details", Value::Str("c:Crate".into())), ("EstimatedRows", Value::Float(4.0))])),
            ("children", Value::List(std::sync::Arc::new(Vec::new()))),
        ]);
        let root = map(&[
            ("operatorType", Value::Str("ProduceResults".into())),
            (
                "args",
                map(&[
                    ("planner", Value::Str("ENGRAM".into())),
                    ("version", Value::Str("CYPHER 5".into())),
                    ("Details", Value::Str("n".into())),
                ]),
            ),
            ("rows", Value::Int(4)),
            ("dbHits", Value::Int(0)),
            ("time", Value::Int(12_345_678)),
            ("children", Value::List(std::sync::Arc::new(vec![scan]))),
        ]);
        let mut summary: BTreeMap<String, Value> = BTreeMap::new();
        summary.insert("type".into(), Value::Str("r".into()));
        summary.insert("profile".into(), root.clone());
        assert_eq!(
            plan_lines(&summary),
            vec![
                "[profile] type r".to_string(),
                "[profile] ProduceResults | Details: n | rows 4 | time 12.345 ms".to_string(),
                "[profile]   NodeByLabelScan | Details: c:Crate | EstimatedRows: 4".to_string(),
            ]
        );
        let mut explained: BTreeMap<String, Value> = BTreeMap::new();
        explained.insert("plan".into(), root);
        assert_eq!(plan_lines(&explained)[0], "[plan]", "a summary with no type says the word alone");
        assert_eq!(plan_lines(&explained).len(), 3);
        let mut plain: BTreeMap<String, Value> = BTreeMap::new();
        plain.insert("bookmark".into(), Value::Str("b".into()));
        assert!(plan_lines(&plain).is_empty(), "a statement that asked for no plan printed one");
    }
}
