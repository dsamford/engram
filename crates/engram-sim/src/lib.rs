//! The DST harness — R14's home-grown pieces, over the real store.
//!
//! One seed = one run: a seeded, swarm-configured workload on the simulated
//! shard, ending in the invariant checks every run must pass. The sweep runs
//! many seeds and enforces the COVERAGE FLOOR across them: every `sometimes!`
//! event the swept subsystems declare must fire at least once per sweep, or
//! the sweep FAILS — a simulation that never injects a fault passes
//! everything, and this is the mechanism that makes that impossible.
//!
//! The floor has already paid for itself once, against this very file: the
//! first sweep failed with seven never-fired events, and every one was a real
//! harness gap — tamper checks running outside the trace, a workload that
//! never constructed a contended CAS, a codec function nothing exercised, and
//! two executor states no scenario reached. The fixes are the named blocks in
//! [`run_seed`].
//!
//! # Swarm configuration
//!
//! The per-seed [`Config`] is DERIVED FROM THE SEED — op mix, key spread,
//! seal/compact cadence, crash arming, tamper checks. A fixed config explores
//! one narrow slice forever; R14 asks for the config itself to vary per seed
//! so the sweep walks the configuration space as well as the schedule space.
//!
//! # What a failing seed gives you
//!
//! The seed. Every run is deterministic (the harness inherits the runtime's
//! guarantee), so `SEED=n` reproduces the failure exactly — a failure here is
//! a repro, never a flake.

#![forbid(unsafe_code)]

use std::time::Duration;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Subsystem, Trace, with_crash_at, with_trace};
use engram_runtime::{Rng, Runtime, Shard, SimRuntime};
use engram_store::{Store, StoredValue};

/// Per-seed run shape, derived from the seed.
#[derive(Debug, Clone)]
pub struct Config {
    /// Cooperative writer tasks.
    pub writers: u32,
    /// Ops each writer attempts.
    pub ops_per_writer: u32,
    /// Distinct logical keys the workload touches.
    pub key_space: u32,
    /// Seal roughly every N ops (0 = never).
    pub seal_every: u32,
    /// Compact after sealing, roughly every N seals (0 = never).
    pub compact_every: u32,
    /// Whether this run injects a crash at a WAL boundary and recovers.
    pub inject_crash: bool,
    /// Whether this run tampers with a COPY of the log and requires detection.
    pub tamper_check: bool,
    /// Whether a snapshot reader pins the watermark for the whole run.
    pub pinned_reader: bool,
}

impl Config {
    /// Derive a configuration from the seed — the swarm in swarm testing.
    pub fn derive(seed: u64) -> Config {
        let mut rng = Rng::new(seed ^ 0xC0FF_EE00_0000_0000);
        Config {
            writers: 2 + (rng.below(7) as u32),
            ops_per_writer: 4 + (rng.below(12) as u32),
            key_space: 1 + (rng.below(6) as u32),
            seal_every: rng.below(8) as u32,
            compact_every: rng.below(3) as u32,
            inject_crash: rng.below(3) == 0,
            tamper_check: rng.below(3) == 0,
            pinned_reader: rng.below(2) == 0,
        }
    }
}

/// One run's verdict, with everything a failure needs to be acted on.
#[derive(Debug)]
pub struct RunReport {
    /// The seed. THE repro handle.
    pub seed: u64,
    /// The derived config, printed with failures so a repro does not have to
    /// re-derive it to be understood.
    pub config: Config,
    /// The observability trace, for the sweep's coverage floor.
    pub trace: Trace,
    /// Invariant violations. Empty = the run passed.
    pub violations: Vec<String>,
}

fn prefix(realm: u32, kind: Kind) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind,
        partition: Partition(1),
    }
}

/// Held by a run for its whole length.
///
/// One scenario raises the engine's memory ceiling, whose flag is the
/// process's (`engram_graph::interp::MEMORY_CEILING_REACHED`): raised while
/// another test thread ran a seed, it would refuse that run's statements, and
/// the seed would fail for no fault of its own. Runs within a sweep are
/// sequential already; this keeps runs in other threads off them too.
static ONE_RUN_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Run one seed end to end and check every invariant.
///
/// EVERYTHING happens inside one trace — workload and invariant checks alike.
/// The first version traced only the workload; the tamper checks ran outside
/// it, their `sometimes!` events reached no trace, and the coverage floor
/// correctly reported them never-fired. The floor found the harness bug.
pub fn run_seed(seed: u64) -> RunReport {
    let _one = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let outer_config = Config::derive(seed);

    let (violations, trace) = with_trace(|| {
        let cfg = Config::derive(seed);
        let mut violations: Vec<String> = Vec::new();

        // ── The workload ────────────────────────────────────────────────
        let rt = SimRuntime::new(seed);
        let store = Store::new();
        let pin = if cfg.pinned_reader {
            Some(store.pin_snapshot())
        } else {
            None
        };

        // The contended-CAS phase: every writer races the SAME create — the
        // only workload shape that reliably produces lock contention and CAS
        // losses. Scattered per-key writes almost never collide; the first
        // sweep measured exactly that, with both events never-fired.
        for w in 0..cfg.writers {
            let rt2 = rt.clone();
            let store = store.clone();
            rt.spawn(async move {
                rt2.sleep(Duration::from_millis(u64::from(w % 2))).await;
                let _ = store
                    .cas(
                        &prefix(3, Kind::KV),
                        b"lease",
                        None,
                        StoredValue::Plain(vec![w as u8]),
                    )
                    .await;
            });
        }

        // The stale-timer scenario: a task completes while its long timer is
        // still in the heap (its race resolved on the short arm). The timer
        // later fires against the dead id, and `woke a completed task` is how
        // the sweep observes the executor shrugging correctly.
        {
            let rt2 = rt.clone();
            rt.spawn(async move {
                let mut long = Box::pin(rt2.sleep(Duration::from_millis(500)));
                let mut short = Box::pin(rt2.sleep(Duration::from_millis(1)));
                std::future::poll_fn(move |cx| {
                    use std::future::Future as _;
                    if short.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    long.as_mut().poll(cx).map(|_| ())
                })
                .await;
            });
        }

        // The general writers.
        for w in 0..cfg.writers {
            let rt2 = rt.clone();
            let store = store.clone();
            let cfg = cfg.clone();
            rt.spawn(async move {
                let mut rng = Rng::new(seed.wrapping_mul(0x9E37).wrapping_add(u64::from(w)));
                for op in 0..cfg.ops_per_writer {
                    rt2.sleep(Duration::from_millis(rng.below(5))).await;
                    let key = [rng.below(u64::from(cfg.key_space)) as u8];
                    let p = prefix(1, Kind::NODE);
                    match rng.below(10) {
                        0..=5 => {
                            let _ =
                                store.put(&p, &key, StoredValue::Plain(vec![w as u8, op as u8]));
                        }
                        6 => {
                            let _ = store.delete(&p, &key);
                        }
                        7..=8 => {
                            let cur = store.get(&p, &key);
                            let _ = store
                                .cas(
                                    &p,
                                    &key,
                                    cur.as_deref(),
                                    StoredValue::Plain(vec![0xCA, w as u8]),
                                )
                                .await;
                        }
                        _ => {
                            // A protected put — Plain must refuse, Sealed must land.
                            let pp = prefix(1, Kind::PROTECTED_PROPERTY);
                            if store.put(&pp, &key, StoredValue::Plain(vec![1])).is_ok() {
                                engram_observe::unreachable_hit!("sim.protected plaintext landed");
                            }
                            let env = engram_crypto::Sealer::new(
                                engram_crypto::derive_dek(&[2; 32], Realm(1)),
                                // One stream per (writer, op): a fresh sealer
                                // per write must not restart a stream another
                                // write under this key already used.
                                engram_crypto::StreamId(w << 16 | op),
                            )
                            .seal(&engram_crypto::Secret::new(vec![2]));
                            let _ = store.put(&pp, &key, StoredValue::Sealed(env));
                        }
                    }
                    if cfg.seal_every > 0 && rng.below(u64::from(cfg.seal_every) + 1) == 0 {
                        let _ = store.seal();
                        if cfg.compact_every > 0 && rng.below(u64::from(cfg.compact_every) + 1) == 0
                        {
                            store.compact();
                        }
                    }
                }
            });
        }

        match rt.run(1_000_000) {
            Ok(_) => {}
            Err(e) => engram_observe::unreachable_hit!(match e {
                engram_runtime::RunError::Stalled { .. } => "sim.run stalled",
                engram_runtime::RunError::BudgetExhausted { .. } => "sim.run exhausted its budget",
            }),
        }
        drop(pin);

        // ── The deliberate-stall probe ──────────────────────────────────
        // `executor.stalled` fires only when a run wedges, which is a failure
        // everywhere else. A SEPARATE runtime hosts one never-woken task and
        // the harness requires the executor to SAY SO — a runtime returning
        // Ok here is reporting a deadlock as a clean run.
        {
            let stall_rt = SimRuntime::new(seed ^ 0x57A1_57A1);
            stall_rt.spawn(async { std::future::pending::<()>().await });
            if !matches!(
                stall_rt.run(1_000),
                Err(engram_runtime::RunError::Stalled { .. })
            ) {
                violations.push("the deliberate stall was not reported as a stall".into());
            }
        }

        // ── The var-bytes round trip ────────────────────────────────────
        // No v1 key component is variable-length, so no store path can fire
        // the escape event — but the codec ships, and shipping unexercised is
        // how escaping rots. Seeded payloads with embedded zeros round-trip
        // here, inside the trace.
        {
            let mut rng = Rng::new(seed ^ 0x0B0B);
            for _ in 0..4 {
                let len = 1 + rng.below(5) as usize;
                let payload: Vec<u8> = (0..len)
                    .map(|_| if rng.below(2) == 0 { 0x00 } else { 0x41 })
                    .collect();
                let mut enc = Vec::new();
                engram_key::encode_var_bytes(&payload, &mut enc);
                match engram_key::decode_var_bytes(&enc) {
                    Some((back, n)) if back == payload && n == enc.len() => {}
                    _ => violations.push(format!("var-bytes round trip failed for {payload:?}")),
                }
            }
        }

        // ── The adjacency scenario ──────────────────────────────────────
        // Contended edge-adds on one node (fires the CAS retry through real
        // interleaving), a small-capacity-equivalent rollover via enough
        // edges... rollover needs CHUNK_CAPACITY+ edges, which at 1024 is too
        // hot for every seed — so ONE deterministic fill runs here, sized to
        // just cross the boundary, and the half-edge window is opened by an
        // armed crash and then FOUND, every seed.
        {
            use engram_store::{EdgeDir, EdgeType, NodeAt, add_edge, chunk_stats, find_half_edges};
            let astore = Store::new();
            let art = SimRuntime::new(seed ^ 0xAD7A);
            let at = |id: u64| NodeAt {
                realm: Realm(1),
                ns: Namespace(1),
                partition: Partition(1),
                node: id,
            };
            let et = EdgeType(1);

            // Contended adds: every writer targets node 1.
            for w in 0..4u64 {
                let store = astore.clone();
                let rt2 = art.clone();
                art.spawn(async move {
                    rt2.sleep(Duration::from_millis(w % 2)).await;
                    let _ = add_edge(&store, at(1), EdgeType(1), at(100 + w)).await;
                });
            }
            if art.run(1_000_000).is_err() {
                violations.push("adjacency scenario did not complete".into());
            }
            match engram_store::degree(&astore, at(1), EdgeDir::Out, et) {
                Ok(4) => {}
                other => violations.push(format!("contended adds lost an edge: {other:?}")),
            }

            // Rollover: fill past one chunk on a second runtime, once.
            let rt2 = SimRuntime::new(seed ^ 0x0117);
            {
                let store = astore.clone();
                rt2.spawn(async move {
                    for id in 0..(engram_store::adjacency::CHUNK_CAPACITY as u64 + 8) {
                        let _ = add_edge(&store, at(2), EdgeType(1), at(10_000 + id)).await;
                    }
                });
            }
            if rt2.run(20_000_000).is_err() {
                violations.push("rollover fill did not complete".into());
            }
            match chunk_stats(&astore, at(2), EdgeDir::Out, et) {
                Ok((chunks, raw)) => {
                    if chunks < 2 {
                        violations.push("the posting list never rolled over".into());
                    }
                    if raw != engram_store::adjacency::CHUNK_CAPACITY + 8 {
                        violations.push(format!("rollover lost or doubled entries: {raw}"));
                    }
                }
                Err(e) => violations.push(format!("chunk stats failed: {e}")),
            }

            // The half-edge window: crash between the two direction writes,
            // then REQUIRE the checker to find the damage.
            let crash_store = Store::new();
            let cs = crash_store.clone();
            let crashed = with_crash_at("adjacency.between_out_and_in", || {
                let rt3 = SimRuntime::new(seed ^ 0xC8A5);
                let inner = cs.clone();
                rt3.spawn(async move {
                    let _ = add_edge(&inner, at(5), EdgeType(1), at(6)).await;
                });
                let _ = rt3.run(1_000_000);
            });
            if crashed.is_ok() {
                violations.push("the adjacency crash point never fired".into());
            }
            match find_half_edges(&crash_store, at(5), et, at(6)) {
                Ok(f) if f.len() == 1 => {}
                other => violations.push(format!("the half edge was not found: {other:?}")),
            }
        }

        // ── The semi-mask scenario ──────────────────────────────────────
        // Seeded candidate sets through the operator, with the empty
        // intersection reached deliberately (its event is on the floor) and
        // the count identity asserted on every application.
        {
            use engram_exec::{OffsetList, RowIdSet, semi_mask};
            let mut rng = Rng::new(seed ^ 0x5E31);
            let cap = 64 + rng.below(128) as usize;
            let input_offs: Vec<usize> = (0..rng.below(20))
                .map(|_| rng.below(cap as u64) as usize)
                .collect();
            let mask_offs: Vec<usize> = (0..rng.below(20))
                .map(|_| rng.below(cap as u64) as usize)
                .collect();
            let input = RowIdSet::from_offsets(cap, &input_offs).expect("input in range");
            match semi_mask(&input, &OffsetList(&mask_offs)) {
                Ok((out, r)) => {
                    if r.input != r.output + r.masked_out || out.count() != r.output {
                        violations.push("semi-mask measurement identity broke".into());
                    }
                }
                Err(e) => violations.push(format!("semi-mask refused valid input: {e}")),
            }
            // The empty intersection, deterministically.
            let a = RowIdSet::from_offsets(64, &[1, 2, 3]).expect("a");
            let (out, _) = semi_mask(&a, &OffsetList(&[40, 41])).expect("mask");
            if out.count() != 0 {
                violations.push("a disjoint mask left candidates".into());
            }
        }

        // ── The Expand scenario ─────────────────────────────────────────
        // A tiny seeded graph expanded through directories, with one peer
        // deliberately OUTSIDE the destination group so the declared event
        // fires and the carried-not-dropped contract is asserted per seed.
        {
            use engram_exec::{GroupAt, RowDirectory, expand};
            use engram_store::{EdgeDir, EdgeType, NodeAt, add_edge};
            let gstore = Store::new();
            let grt = SimRuntime::new(seed ^ 0xE4B);
            let gs = gstore.clone();
            grt.spawn(async move {
                let at = |id: u64| NodeAt {
                    realm: Realm(1),
                    ns: Namespace(1),
                    partition: Partition(1),
                    node: id,
                };
                let _ = add_edge(&gs, at(1), EdgeType(1), at(10)).await;
                let _ = add_edge(&gs, at(1), EdgeType(1), at(20)).await;
            });
            if grt.run(1_000_000).is_err() {
                violations.push("expand scenario graph build failed".into());
            }
            let src = RowDirectory::from_ids([1]);
            let dst = RowDirectory::from_ids([10]); // 20 is outside, on purpose
            let (input, _) = src.to_set(&[1]).expect("input maps");
            match expand(
                &gstore,
                GroupAt {
                    realm: Realm(1),
                    ns: Namespace(1),
                    partition: Partition(1),
                },
                &src,
                &input,
                EdgeDir::Out,
                EdgeType(1),
                &dst,
                Namespace(1),
            ) {
                Ok((out, r)) => {
                    if out.count() != 1 || r.outside_group != vec![(1, 20)] {
                        violations.push(format!("expand mis-carried the frontier: {r:?}"));
                    }
                }
                Err(e) => violations.push(format!("expand refused valid input: {e}")),
            }

            // The pipeline shell over the same graph, with the set emptied
            // mid-run so the skip event (on the floor) fires, and the report
            // asserted to name every planned stage — skipped or not.
            {
                use engram_exec::{Pipeline, RowIdSet, StageDetail};
                let (seed_set, _) = src.to_set(&[1]).expect("seed maps");
                match Pipeline::seed(&gstore, &src, seed_set, "seed")
                    .and_then(|p| p.mask(&RowIdSet::empty(1), "kill"))
                    .and_then(|p| {
                        p.expand_hop(
                            GroupAt {
                                realm: Realm(1),
                                ns: Namespace(1),
                                partition: Partition(1),
                            },
                            EdgeDir::Out,
                            EdgeType(1),
                            &dst,
                            Namespace(1),
                            "hop",
                        )
                    })
                    .and_then(|p| p.finish())
                {
                    Ok((ids, report)) => {
                        if !ids.is_empty() || report.stages.len() != 3 {
                            violations.push(format!("pipeline mis-reported: {report:?}"));
                        }
                        if report.stages[2].detail != StageDetail::Skipped {
                            violations
                                .push("the skipped expand was not reported as skipped".into());
                        }
                    }
                    Err(e) => violations.push(format!("pipeline refused valid input: {e}")),
                }
            }
        }

        // ── The index scenario ──────────────────────────────────────────
        // A range index built over seeded typed rows plus one deliberately
        // unorderable row, a vector, which has a key on no road, so the
        // declared event fires and the answer's floor contract is asserted
        // per seed. And a boolean, which has a key and no order: in no range
        // of the numbers, and found under its own.
        {
            use engram_key::value::Tag;
            use engram_store::{IndexDef, IndexKey, PropertyId, RangeIndex, Record, encode_f32_vector};
            // A graph gives the store what a boolean's key is made by, once a
            // process: here, or the first seed of a run would have none.
            drop(engram_graph::Graph::new(Store::new(), Realm(1), Namespace(1)));
            let istore = Store::new();
            let ig = KeyPrefix {
                realm: Realm(1),
                namespace: Namespace(1),
                kind: Kind::NODE,
                partition: Partition(7),
            };
            let prop = PropertyId(3);
            let mut rng = Rng::new(seed ^ 0x1DE);
            let n = 3 + rng.below(6);
            for i in 0..n {
                let mut r = Record::new();
                let v = (rng.below(100) as i64) - 50;
                let mut tagged = vec![Tag::INT64.byte()];
                tagged.extend_from_slice(&v.to_le_bytes());
                r.set(prop, tagged);
                let _ = istore.put(&ig, &[i as u8], StoredValue::Plain(r.encode()));
            }
            let boolean = vec![Tag::BOOL.byte(), 1];
            for (row, tagged) in [(&b"boolrow"[..], boolean.clone()), (&b"vectorrow"[..], encode_f32_vector(&[1.0, 0.5]))] {
                let mut r = Record::new();
                r.set(prop, tagged);
                let _ = istore.put(&ig, row, StoredValue::Plain(r.encode()));
            }

            let idx = RangeIndex::build(&istore, &ig, IndexDef::new(1, prop), istore.now_ts());
            let ans = idx.range(&IndexKey::Int(i64::MIN), &IndexKey::Int(i64::MAX));
            if ans.unindexable != 1 {
                violations.push(format!(
                    "the unorderable row was not counted: {}",
                    ans.unindexable
                ));
            }
            if ans.bodies.len() != n as usize {
                violations.push(format!(
                    "index lost typed rows: {} of {n}",
                    ans.bodies.len()
                ));
            }
            if ans.bodies.iter().any(|b| b == b"boolrow" || b == b"vectorrow") {
                violations.push("a row that is no number came in the range of all numbers".into());
            }
            let under_its_own = IndexKey::from_tagged(&boolean).map(|key| idx.range(&key, &key.successor()).bodies);
            if under_its_own != Some(vec![b"boolrow".to_vec()]) {
                violations.push(format!("a boolean was not found under its own key: {under_its_own:?}"));
            }
        }

        // ── The columnar scenario ───────────────────────────────────────
        // The head/tail layout under the sweep: a blockable population plus
        // one non-canonical row, compacted, then read through every path.
        // The per-seed invariant is the module's one property — the layout
        // changes WHERE bytes live, never WHAT a reader sees — and the six
        // declared columnar events fire here.
        {
            use engram_key::value::Tag;
            use engram_store::COLUMNAR_MIN_ROWS;
            use engram_store::{PropertyId, Record};
            let cstore = Store::new();
            let cg = KeyPrefix {
                realm: Realm(1),
                namespace: Namespace(1),
                kind: Kind::NODE,
                partition: Partition(9),
            };
            let mut rng = Rng::new(seed ^ 0xC01);
            let n = COLUMNAR_MIN_ROWS as u64 + rng.below(16);
            let make = |i: u64, salt: u64| -> Vec<u8> {
                let mut r = Record::new();
                let mut tagged = vec![Tag::INT64.byte()];
                tagged.extend_from_slice(&((i ^ salt) as i64).to_le_bytes());
                r.set(PropertyId(1), tagged);
                r.encode()
            };
            for i in 0..n {
                let _ = cstore.put(&cg, &i.to_be_bytes(), StoredValue::Plain(make(i, 0)));
            }
            // A record with ids OUT of order: decodes, re-encodes sorted —
            // blocking it would change its bytes, so it must stay a row.
            let mut nc = Vec::new();
            nc.extend_from_slice(&2u32.to_le_bytes());
            nc.extend_from_slice(&9u32.to_le_bytes());
            nc.extend_from_slice(&[Tag::BOOL.byte(), 1]);
            nc.extend_from_slice(&3u32.to_le_bytes());
            nc.extend_from_slice(&[Tag::BOOL.byte(), 0]);
            let _ = cstore.put(&cg, b"noncanon", StoredValue::Plain(nc.clone()));
            let _ = cstore.seal();
            cstore.compact();
            let (blocks, rows) = cstore.columnar_stats();
            if blocks < 1 || rows != n as usize {
                violations.push(format!(
                    "columnar head did not block: {blocks} block(s), {rows} of {n} rows"
                ));
            }
            let probe = rng.below(n);
            if cstore.get(&cg, &probe.to_be_bytes()) != Some(make(probe, 0)) {
                violations.push("a blocked row's bytes changed".into());
            }
            if cstore.get(&cg, b"noncanon") != Some(nc) {
                violations.push("the non-canonical row's bytes changed".into());
            }
            // A later write must shadow its block row on every read path.
            let over = rng.below(n);
            let newer = make(over, 0xDEAD);
            let _ = cstore.put(&cg, &over.to_be_bytes(), StoredValue::Plain(newer.clone()));
            let scan = cstore.scan_at(&cg, u64::MAX);
            if scan.len() != n as usize + 1 {
                violations.push(format!("columnar scan row count changed: {}", scan.len()));
            }
            let col = cstore.scan_column_at(&cg, &[], 1, u64::MAX);
            if col.len() != n as usize {
                violations.push(format!("column scan lost rows: {} of {n}", col.len()));
            }
            let over_body = over.to_be_bytes().to_vec();
            let want = Record::decode(&newer)
                .ok()
                .and_then(|r| r.get(PropertyId(1)).map(<[u8]>::to_vec));
            let got = col
                .iter()
                .find(|(b, _)| *b == over_body)
                .map(|(_, v)| v.clone());
            if got != want {
                violations.push("the overwrite did not win the column scan".into());
            }
        }

        // ── The log-truncation scenario ─────────────────────────────────
        // The shipped boundary: reads survive, seq allocation is unchanged,
        // and a from-genesis recovery of the retained suffix REFUSES —
        // fail closed, asserted per seed.
        {
            let tstore = Store::new();
            let tg = KeyPrefix {
                realm: Realm(1),
                namespace: Namespace(1),
                kind: Kind::NODE,
                partition: Partition(11),
            };
            let mut rng = Rng::new(seed ^ 0x7A0);
            let n = 4 + rng.below(12);
            for i in 0..n {
                let _ = tstore.put(&tg, &[i as u8], StoredValue::Plain(vec![i as u8]));
            }
            let cut = 1 + rng.below(n - 1);
            tstore.truncate_log_below(cut);
            for i in 0..n {
                if tstore.get(&tg, &[i as u8]) != Some(vec![i as u8]) {
                    violations.push(format!("truncation changed a read at {i}"));
                }
            }
            if tstore.log_len() != n {
                violations.push("truncation changed seq allocation".into());
            }
            if Store::recover(&tstore.log_tail(0)).is_ok() {
                violations.push("a truncated suffix recovered from genesis — must refuse".into());
            }

            // Bulk contract: an unlogged put reads back like any other write,
            // and a log replay NEVER sees it — durability is by re-ingest.
            let bstore = Store::new();
            let _ = bstore.put(&tg, b"logged", StoredValue::Plain(vec![1]));
            let bn = 1 + rng.below(4);
            for i in 0..bn {
                let _ =
                    bstore.put_unlogged(&tg, &[0xB0, i as u8], StoredValue::Plain(vec![i as u8]));
            }
            for i in 0..bn {
                if bstore.get(&tg, &[0xB0, i as u8]) != Some(vec![i as u8]) {
                    violations.push("an unlogged put did not read back".into());
                }
            }
            if bstore.unlogged_count() != bn {
                violations.push("unlogged_count disagrees with the puts made".into());
            }
            match Store::recover(&bstore.log_tail(0)) {
                Ok(replayed) => {
                    if replayed.get(&tg, b"logged") != Some(vec![1]) {
                        violations.push("replay lost a LOGGED row".into());
                    }
                    for i in 0..bn {
                        if replayed.get(&tg, &[0xB0, i as u8]).is_some() {
                            violations.push("replay saw an UNLOGGED row — the log heard it".into());
                        }
                    }
                }
                Err(_) => violations.push("an untruncated log refused to recover".into()),
            }
        }

        // ── The vector scenario ─────────────────────────────────────────
        // Seeded vectors + one unindexable row per seed; the search must rank
        // the exact-match vector first, and the answer must carry the count.
        {
            use engram_store::{PropertyId, Record, VectorIndex, encode_f32_vector};
            let vstore = Store::new();
            let vg = KeyPrefix {
                realm: Realm(1),
                namespace: Namespace(1),
                kind: Kind::NODE,
                partition: Partition(9),
            };
            let vprop = PropertyId(4);
            let mut rng = Rng::new(seed ^ 0x7EC);
            let n = 4 + rng.below(6);
            let target = rng.below(n);
            for i in 0..n {
                let mut r = Record::new();
                // Distinct, well-separated directions: basis-vector-ish.
                let mut v = vec![0.05f32; 8];
                v[(i % 8) as usize] = 1.0;
                if i >= 8 {
                    v[((i + 3) % 8) as usize] = 0.9;
                }
                r.set(vprop, encode_f32_vector(&v));
                let _ = vstore.put(&vg, &[i as u8], StoredValue::Plain(r.encode()));
            }
            let mut r = Record::new();
            r.set(vprop, encode_f32_vector(&[0.0; 8])); // zero norm: unindexable
            let _ = vstore.put(&vg, b"zerovec", StoredValue::Plain(r.encode()));

            let idx = VectorIndex::build(&vstore, &vg, vprop, vstore.now_ts());
            let mut q = vec![0.05f32; 8];
            q[(target % 8) as usize] = 1.0;
            if target >= 8 {
                q[((target + 3) % 8) as usize] = 0.9;
            }
            match idx.search(&q, 1) {
                Ok(ans) => {
                    if ans.unindexable != 1 {
                        violations.push(format!(
                            "the zero vector was not counted: {}",
                            ans.unindexable
                        ));
                    }
                    if ans.hits.first().map(|(b, _)| b.as_slice()) != Some(&[target as u8][..]) {
                        violations.push(format!("vector search missed its own target {target}"));
                    }
                }
                Err(e) => violations.push(format!("vector search refused valid input: {e}")),
            }
        }

        // ── The crypto scenario ─────────────────────────────────────────
        // Seal a seeded secret, round-trip it, refuse a tamper — the refusal
        // event is on the floor and the refusal itself is asserted per seed.
        {
            use engram_crypto::{Sealer, Secret, StreamId, derive_dek, open};
            let master = {
                let mut m = [0u8; 32];
                m[..8].copy_from_slice(&seed.to_be_bytes());
                m
            };
            let mut sealer = Sealer::new(derive_dek(&master, Realm(1)), StreamId(0));
            let mut rng = Rng::new(seed ^ 0xC0DE);
            let plain: Vec<u8> = (0..8 + rng.below(24))
                .map(|_| rng.below(256) as u8)
                .collect();
            let env = sealer.seal(&Secret::new(plain.clone()));
            match open(&derive_dek(&master, Realm(1)), &env) {
                Ok(back) if back.expose() == plain.as_slice() => {}
                _ => violations.push("crypto round trip failed".into()),
            }
            let mut tampered = env.to_vec();
            let idx = (rng.below(tampered.len() as u64)) as usize;
            tampered[idx] ^= 0x01;
            if open(&derive_dek(&master, Realm(1)), &tampered).is_ok() {
                violations.push(format!("a tampered envelope authenticated (byte {idx})"));
            }
            if open(&derive_dek(&master, Realm(2)), &env).is_ok() {
                violations.push("a foreign realm opened the envelope".into());
            }
        }

        // ── The key-ring scenario ───────────────────────────────────────
        // Random tenant keys wrapped by the built-in keystore's custodian, per
        // seed: more realms than the resident cap (eviction), more sealers
        // than a stream block (reservation), a rotation and a shred, an
        // offline table that must read as unavailable and never as destroyed,
        // and both crash windows — then the keystore's two refusals.
        {
            use engram_crypto::{
                DeterministicKeyRng, KeyEpoch, KeyError, KeyId, KeyRing, KeyRingConfig, KeyRng,
                KeyTable, MemoryKeyTable, OpenOutcome, Secret,
            };
            use engram_keystore::{CreateOptions, Keystore, KeystoreError, UnlockSource};
            use std::sync::Arc;

            let mut rng = Rng::new(seed ^ 0x4B52);
            let krng: Arc<dyn KeyRng> = Arc::new(DeterministicKeyRng::from_seed(seed ^ 0x4B53));
            let dir = std::env::temp_dir().join(format!(
                "engram-sim-keystore-{}-{}",
                std::process::id(),
                seed
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("scratch dir");

            // The keystore refuses unlock material on the data's filesystem.
            let unlock = UnlockSource::File(dir.join("unlock"));
            match Keystore::create(
                &dir.join("keystore"),
                &unlock,
                Some(&dir),
                krng.as_ref(),
                CreateOptions::default(),
            ) {
                Err(KeystoreError::UnlockFileBesideData { .. }) => {}
                other => violations.push(format!(
                    "unlock material beside the data was not refused: {:?}",
                    other.map(|_| ())
                )),
            }
            let (ks, _recovery) = Keystore::create(
                &dir.join("keystore"),
                &unlock,
                None,
                krng.as_ref(),
                CreateOptions::default(),
            )
            .expect("create the keystore");
            // A second keystore's unlock file does not open the first.
            let other = UnlockSource::File(dir.join("other-unlock"));
            Keystore::create(
                &dir.join("other"),
                &other,
                None,
                krng.as_ref(),
                CreateOptions::default(),
            )
            .expect("create the second keystore");
            if Keystore::open(&dir.join("keystore"), &other, None).is_ok() {
                violations.push("a keystore opened under another keystore's unlock".into());
            }

            let table = Arc::new(MemoryKeyTable::new());
            let realms = 2 + rng.below(3) as u32;
            let cfg = KeyRingConfig {
                max_resident: 1 + rng.below(realms as u64 - 1) as usize,
                stream_block: 1 + rng.below(3) as u32,
                ..KeyRingConfig::default()
            };
            let ring = KeyRing::new(
                Arc::new(ks.custodian(Arc::clone(&krng))),
                Arc::clone(&table) as Arc<dyn KeyTable>,
                Arc::clone(&krng),
                cfg,
            );
            let mut sealed = Vec::new();
            for r in 1..=realms {
                ring.provision(Realm(r), 0).expect("provision");
                for w in 0..(1 + rng.below(4)) {
                    let plain = format!("realm {r} writer {w}").into_bytes();
                    let env = ring
                        .sealer(Realm(r))
                        .expect("sealer")
                        .seal(&Secret::new(plain.clone()));
                    sealed.push((Realm(r), env, plain));
                }
            }
            if ring.resident().len() > cfg.max_resident {
                violations.push("the key ring held more keys than its cap".into());
            }
            for (realm, env, plain) in &sealed {
                match ring.open(*realm, env, &[]) {
                    Ok(OpenOutcome::Opened(s)) if s.expose() == plain.as_slice() => {}
                    other => violations.push(format!("a sealed row did not open: {other:?}")),
                }
            }
            // No two writers in one realm were handed the same stream: the
            // nonce's first four bytes are the stream id.
            let mut streams = std::collections::BTreeSet::new();
            for (realm, env, _) in &sealed {
                if !streams.insert((*realm, env[6..10].to_vec())) {
                    violations.push(format!("two writers in {realm:?} shared a nonce stream"));
                }
            }

            // Rotate realm 1, shred its first generation: the old rows are
            // Shredded, the new generation opens.
            ring.rotate(Realm(1), 10).expect("rotate");
            let fresh = ring
                .sealer(Realm(1))
                .expect("sealer")
                .seal(&Secret::new(b"after".to_vec()));
            ring.destroy(
                KeyId::new(Realm(1), KeyEpoch(1)),
                20,
            )
            .expect("destroy");
            for (realm, env, _) in sealed.iter().filter(|(r, ..)| *r == Realm(1)) {
                if !matches!(ring.open(*realm, env, &[]), Ok(OpenOutcome::Shredded(_))) {
                    violations.push("a destroyed generation's row did not read as shredded".into());
                }
            }
            if !matches!(ring.open(Realm(1), &fresh, &[]), Ok(OpenOutcome::Opened(_))) {
                violations.push("the generation after a shred did not open".into());
            }

            // An unanswerable table is Unavailable, never Destroyed.
            ring.evict(Realm(2));
            table.set_offline(true);
            let probe = sealed.iter().find(|(r, ..)| *r == Realm(2)).expect("a realm-2 row");
            match ring.open(Realm(2), &probe.1, &[]) {
                Err(KeyError::Unavailable { .. }) => {}
                other => violations.push(format!("an offline table answered {other:?}")),
            }
            table.set_offline(false);
            if !matches!(ring.open(Realm(2), &probe.1, &[]), Ok(OpenOutcome::Opened(_))) {
                violations.push("a realm did not recover when its table came back".into());
            }

            // Crash between wrapping and persisting: nothing half-made.
            let crashed = with_crash_at("keyring.between_wrap_and_persist", || {
                ring.provision(Realm(realms + 1), 30)
            });
            if crashed.is_ok() {
                violations.push("the wrap/persist crash point did not fire".into());
            }
            match table.epochs(Realm(realms + 1)) {
                Ok(e) if e.is_empty() => {}
                other => violations.push(format!("a crashed provision left rows: {other:?}")),
            }
            if ring.provision(Realm(realms + 1), 31).is_err() {
                violations.push("a crashed provision could not be retried".into());
            }
            // Crash between reserving and using a block: a later ring over the
            // same table never re-issues a reserved stream.
            let crashed = with_crash_at("keyring.between_reserve_and_use", || {
                ring.sealer(Realm(realms + 1)).map(|s| s.stream())
            });
            if crashed.is_ok() {
                violations.push("the reserve/use crash point did not fire".into());
            }
            let after = KeyRing::new(
                Arc::new(ks.custodian(Arc::clone(&krng))),
                Arc::clone(&table) as Arc<dyn KeyTable>,
                Arc::clone(&krng),
                cfg,
            )
            .sealer(Realm(realms + 1))
            .expect("sealer after the crash")
            .stream();
            if after.0 < cfg.stream_block {
                violations.push(format!(
                    "stream {} was issued again after a crash reserved it",
                    after.0
                ));
            }

            // A realm under a REMOTE custodian — a customer-held key — is
            // resolved at the statement boundary, asked again past the TTL,
            // and taken offline, never destroyed, while its custodian refuses.
            struct Remote {
                inner: engram_crypto::LocalCustodian,
                down: std::sync::atomic::AtomicBool,
            }
            impl engram_crypto::Custodian for Remote {
                fn name(&self) -> &str {
                    "remote:sim"
                }
                fn root_epoch(&self) -> u32 {
                    self.inner.root_epoch()
                }
                fn is_remote(&self) -> bool {
                    true
                }
                fn wrap(&self, id: KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, KeyError> {
                    let mut w = self.inner.wrap(id, m)?;
                    w.custodian = self.name().to_string();
                    Ok(w)
                }
                fn unwrap(&self, id: KeyId, w: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, KeyError> {
                    if self.down.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(KeyError::Unavailable { detail: "the customer revoked access".into() });
                    }
                    self.inner.unwrap(id, w)
                }
            }
            let remote = Arc::new(Remote {
                inner: engram_crypto::LocalCustodian::new(vec![(1, [seed as u8; 32])], Arc::clone(&krng)),
                down: std::sync::atomic::AtomicBool::new(false),
            });
            let held = Realm(realms + 2);
            ring.register(Arc::clone(&remote) as Arc<dyn engram_crypto::Custodian>);
            ring.bind_realm(held, Arc::clone(&remote) as Arc<dyn engram_crypto::Custodian>);
            ring.provision(held, 40).expect("provision under the remote custodian");
            if ring.prepare(held, 40).is_err() {
                violations.push("a reachable remote custodian's realm was not prepared".into());
            }
            remote.down.store(true, std::sync::atomic::Ordering::Relaxed);
            let past = 40 + cfg.remote_ttl_ms + rng.below(1000);
            match ring.prepare(held, past) {
                Err(KeyError::Unavailable { .. }) => {}
                other => violations.push(format!("a refusing remote custodian answered {other:?}")),
            }
            if !ring.is_offline(held) || ring.is_shredded(held).unwrap_or(true) {
                violations.push("a refusing custodian's realm was not offline, or read as shredded".into());
            }
            remote.down.store(false, std::sync::atomic::Ordering::Relaxed);
            if ring.prepare(held, past + 1).is_err() || ring.is_offline(held) {
                violations.push("a realm did not come back when its custodian answered".into());
            }
            // Inside a statement a remote key the ring does not hold is
            // refused as pending, never fetched; the next statement's start
            // resolves it (remediation plan M26).
            ring.evict(held);
            let generation = ring.current_epoch(held).map(|e| KeyId::new(held, e));
            match generation {
                Ok(id) => {
                    let inside = {
                        let _statement = engram_crypto::hold_remote_unwraps();
                        ring.key(id)
                    };
                    if !matches!(inside, Err(KeyError::Pending(_))) {
                        let answered = inside.map(|_| "its key");
                        violations.push(format!("a remote key missed inside a statement answered {answered:?}"));
                    }
                    match ring.resolve(held, &[], past + 2) {
                        Ok(r) if r.get(id).is_some() => {}
                        other => violations.push(format!("a statement's start did not resolve its key: {other:?}")),
                    }
                }
                Err(e) => violations.push(format!("the remote realm has no generation: {e}")),
            }

            // The resident cache is shared by realm: a realm making many
            // keys evicts its own, never a quieter realm's; and a realm
            // asking for one takes it from the realm holding the most.
            let shared = KeyRing::new(
                Arc::new(ks.custodian(Arc::clone(&krng))),
                Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
                Arc::clone(&krng),
                KeyRingConfig {
                    max_resident: 4,
                    ..cfg
                },
            );
            let quiet = shared.provision(Realm(1), 0).expect("provision");
            shared.key(quiet).expect("resident");
            for _ in 0..(6 + rng.below(8)) {
                let k = shared.create_column_key(Realm(2), 0).expect("a column key");
                shared.key(k).expect("resident");
            }
            let asking = shared.provision(Realm(3), 0).expect("provision");
            shared.key(asking).expect("resident");
            let resident = shared.resident();
            if !resident.contains(&quiet) || !resident.contains(&asking) || resident.len() > 4 {
                violations.push(format!("a busy realm's keys crowded others out of the cache: {resident:?}"));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        // ── The authorization scenario ──────────────────────────────────
        // A seeded catalogue and principal; every refusal the model makes is
        // asserted, not only reached: absence, a deny over an allow, a deny
        // on a missing attribute, a conditioned allow, an expired grant, a
        // role carried across realms, a lockout (and a crash inside its
        // bookkeeping), an unbound certificate, login backoff, and the
        // unauthenticated-slot gate.
        {
            use engram_authz::{
                Action, AttrPredicate, AuthError, Authenticator, CertificateAuthenticator,
                Credentials, Effect, GateRefusal, Grant, LocalAccount, LocalAuthenticator,
                Lockout, LoginThrottle, PeerCert, PolicySnapshot, Principal, PrincipalParts,
                Resource, SessionPolicy, SourceGate, ThrottleConfig, hash_password,
            };
            use engram_crypto::DeterministicKeyRng;

            let mut rng = Rng::new(seed ^ 0xA7A7);
            let realm = Realm(1 + rng.below(50) as u32);
            let ns = Namespace(1 + rng.below(4) as u32);
            let now = 1_000_000 + rng.below(1_000_000);
            let prop = |p: &str| Resource::Property {
                realm,
                ns,
                property: p.into(),
            };
            let mut cat = PolicySnapshot::new();
            let _ = cat.declare_role("analyst", Some(realm));
            let grants = [
                Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(realm)),
                Grant::new("analyst", Effect::Deny, Action::Read, prop("salary")),
                Grant::new("analyst", Effect::Deny, Action::Read, prop("ssn")).and_then(|g| {
                    g.when(vec![AttrPredicate::Eq("clearance".into(), "high".into())])
                }),
                Grant::new("analyst", Effect::Allow, Action::Write, Resource::Realm(realm))
                    .map(|g| g.valid_until(now - 1)),
                // A conditioned allow grants to the principals it matches,
                // and to no other.
                Grant::new("analyst", Effect::Allow, Action::SchemaWrite, Resource::Realm(realm)).and_then(|g| {
                    g.when(vec![AttrPredicate::Eq("clearance".into(), "high".into())])
                }),
            ];
            for g in grants {
                match g.map(|g| cat.grant(g)) {
                    Ok(Ok(())) => {}
                    other => violations.push(format!("a valid grant was refused: {other:?}")),
                }
            }
            let principal = |realms: &[Realm], roles: &[&str], at: u64| {
                Principal::new(PrincipalParts {
                    subject: format!("user-{seed}"),
                    issuer: "https://idp.sim".into(),
                    realms: realms.iter().copied().collect(),
                    roles: roles.iter().map(|r| r.to_string()).collect(),
                    authenticated_at_ms: at,
                    ..PrincipalParts::default()
                })
            };
            match SessionPolicy::compile(&principal(&[realm], &["analyst"], now), &cat, now) {
                Ok(pol) => {
                    if !pol.may(Action::Read, &prop("name")) {
                        violations.push("a realm grant did not read an undenied property".into());
                    }
                    if pol.may(Action::Read, &prop("salary")) {
                        violations.push("a deny did not beat the allow".into());
                    }
                    if pol.may(Action::Read, &prop("ssn")) {
                        violations.push("a deny on a missing attribute did not apply".into());
                    }
                    if pol.may(Action::Write, &Resource::Realm(realm)) {
                        violations.push("an expired grant still wrote".into());
                    }
                    if pol.may(Action::SchemaWrite, &Resource::Realm(realm)) {
                        violations.push("a conditioned allow granted a principal without the attribute".into());
                    }
                    if pol.may(Action::Read, &Resource::Realm(Realm(realm.0 + 1000))) {
                        violations.push("a session read outside its realms".into());
                    }
                }
                Err(e) => violations.push(format!("a valid principal did not compile: {e:?}")),
            }
            let cleared = Principal::new(PrincipalParts {
                subject: format!("user-{seed}"),
                issuer: "https://idp.sim".into(),
                realms: [realm].into_iter().collect(),
                roles: ["analyst".to_string()].into_iter().collect(),
                attrs: [("clearance".to_string(), ["high".to_string()].into_iter().collect())]
                    .into_iter()
                    .collect(),
                authenticated_at_ms: now,
                ..PrincipalParts::default()
            });
            match SessionPolicy::compile(&cleared, &cat, now) {
                Ok(pol) if !pol.may(Action::SchemaWrite, &Resource::Realm(realm)) => {
                    violations.push("a conditioned allow did not grant a principal it matches".into());
                }
                Ok(pol) if pol.may(Action::Read, &prop("ssn")) => {
                    violations.push("a conditioned deny spared a principal it matches".into());
                }
                Ok(_) => {}
                Err(e) => violations.push(format!("a principal with an attribute did not compile: {e:?}")),
            }
            // An attribute past its bound compiles no policy: a condition is
            // never decided on the part of it that fits.
            let values: std::collections::BTreeSet<String> = (0..engram_authz::identity::MAX_ATTR_VALUES
                + 1
                + rng.below(4) as usize)
                .map(|i| format!("g{i}"))
                .collect();
            let wide = Principal::new(PrincipalParts {
                subject: format!("user-{seed}"),
                issuer: "https://idp.sim".into(),
                realms: [realm].into_iter().collect(),
                roles: ["analyst".to_string()].into_iter().collect(),
                attrs: [
                    ("clearance".to_string(), ["high".to_string()].into_iter().collect()),
                    ("groups".to_string(), values),
                ]
                .into_iter()
                .collect(),
                authenticated_at_ms: now,
                ..PrincipalParts::default()
            });
            if SessionPolicy::compile(&wide, &cat, now).err() != Some(engram_authz::CompileError::AttributesOverBounds) {
                violations.push("a principal with an attribute past its bound compiled a policy".into());
            }
            let outsider = principal(&[Realm(realm.0 + 1000)], &["analyst"], now);
            match SessionPolicy::compile(&outsider, &cat, now) {
                Ok(pol) if pol.roles().is_empty() => {}
                other => violations.push(format!("a confined role crossed realms: {other:?}")),
            }
            // Absence: no roles, nothing.
            if let Ok(pol) = SessionPolicy::compile(&principal(&[realm], &[], now), &cat, now) {
                if pol.may_read_ns(realm, ns) {
                    violations.push("a principal with no grants read a namespace".into());
                }
            }
            // Separation of duties: a server role and the realm's data role
            // held together — as a token of an operator's organisation bound
            // to the realm carries them — read none of the realm, and keep
            // the server role's rights.
            let server_role = ["server_admin", "security_admin", "key_admin", "auditor"][rng.below(4) as usize];
            match SessionPolicy::compile(&principal(&[realm], &[server_role, "analyst"], now), &cat, now) {
                Ok(pol) => {
                    if pol.may(Action::Read, &prop("name")) || pol.may_read_ns(realm, ns) {
                        violations.push(format!("a session holding {server_role} read a tenant's data"));
                    }
                    if pol.rights().is_empty() {
                        violations.push(format!("a session holding {server_role} lost its rights"));
                    }
                }
                Err(e) => violations.push(format!("a server administrator did not compile: {e:?}")),
            }

            // Local accounts: lock after N failures, and a crash inside the
            // bookkeeping never tears it.
            let krng = DeterministicKeyRng::from_seed(seed ^ 0xA7A8);
            let cheap = (64, 1, 1);
            let limit = 2 + rng.below(3) as u32;
            let local = LocalAuthenticator::with_kdf(
                vec![LocalAccount {
                    subject: "root".into(),
                    verifier: hash_password("pw", &krng, cheap).unwrap_or_default(),
                    realms: [realm].into_iter().collect(),
                    roles: Default::default(),
                    disabled: false,
                }],
                Lockout {
                    after_failures: limit,
                    for_ms: 60_000,
                },
                &krng,
                cheap,
            );
            let bad = Credentials::Basic {
                principal: "root",
                password: "wrong",
            };
            // The crash comes at the failure that would lock the account: one
            // published by it, or before it, would show as a lock. On a first
            // failure it could not: no lockout here is under two failures.
            let short = u64::from(limit - 1);
            for i in 0..short {
                let _ = local.authenticate(&bad, now + i);
            }
            let crashed = with_crash_at("authz.between_deciding_a_failure_and_publishing_it", || {
                local.authenticate(&bad, now + short)
            });
            if crashed.is_ok() || local.is_locked("root", now + short + 1) {
                violations.push("the lockout crash window misbehaved".into());
            }
            let last = now + short + 1;
            let _ = local.authenticate(&bad, last);
            if !local.is_locked("root", last + 1) {
                violations.push(format!("{limit} failures did not lock the account"));
            }
            let good = Credentials::Basic {
                principal: "root",
                password: "pw",
            };
            // Locked from its last published failure, so nothing the crash
            // left moved the lock's time.
            match local.authenticate(&good, last + 1) {
                Err(AuthError::LockedOut { until_ms }) if until_ms == last + 60_000 => {}
                other => violations.push(format!("a locked account answered {other:?}")),
            }
            // Per account and source (remediation plan M7): a source the
            // account has logged on from answers to its own failures alone.
            // A stranger who knows its name, failing from elsewhere, locks it
            // out of every source it has not logged on from and not out of
            // its own; a crash inside the bookkeeping at its own source tears
            // nothing; and its own failures there lock it there.
            let owner = LocalAuthenticator::with_kdf(
                vec![LocalAccount {
                    subject: "owner".into(),
                    verifier: hash_password("pw", &krng, cheap).unwrap_or_default(),
                    realms: [realm].into_iter().collect(),
                    roles: Default::default(),
                    disabled: false,
                }],
                Lockout { after_failures: limit, for_ms: 60_000 },
                &krng,
                cheap,
            );
            let (good, bad) = (
                Credentials::Basic { principal: "owner", password: "pw" },
                Credentials::Basic { principal: "owner", password: "wrong" },
            );
            let home = format!("10.7.{}.{}", seed % 250, 1 + rng.below(200));
            let at = |t: u64| now + 1_000 + t;
            if owner.authenticate_from(&good, &home, at(0)).is_err() {
                violations.push("an account could not log on from its own source".into());
            }
            for i in 0..u64::from(limit) {
                let _ = owner.authenticate_from(&bad, &format!("203.0.113.{}", 1 + i % 200), at(1 + i));
            }
            let after = at(1 + u64::from(limit));
            if !matches!(owner.authenticate_from(&good, "203.0.113.250", after), Err(AuthError::LockedOut { .. }))
                || !owner.is_locked("owner", after)
            {
                violations.push("a stranger's failures did not lock the account out of a source it never logged on from".into());
            }
            if owner.authenticate_from(&good, &home, after).is_err() {
                violations.push("a stranger's failures from elsewhere locked an account out of its own source".into());
            }
            // The crash at its own source comes at the failure that would
            // lock it there. Published — by the crash, or the source's count
            // apart from its time — that failure locks the source, and the
            // good logon after it is refused. A success there forgives the
            // source's count, so a crash on the first failure after one could
            // show nothing.
            let short = u64::from(limit - 1);
            for i in 0..short {
                let _ = owner.authenticate_from(&bad, &home, after + 1 + i);
            }
            let crashed = with_crash_at("authz.between_deciding_a_failure_and_publishing_it", || {
                owner.authenticate_from(&bad, &home, after + 1 + short)
            });
            let opened = after + 2 + short;
            if crashed.is_ok() || owner.authenticate_from(&good, &home, opened).is_err() {
                violations.push("a crash in a known source's failure bookkeeping tore the account's state".into());
            }
            // And the crash loses nothing published before it: one failure
            // short again, a crash, and one more failure lock the source,
            // until a lock taken from that last failure.
            for i in 0..short {
                let _ = owner.authenticate_from(&bad, &home, opened + 1 + i);
            }
            let crashed = with_crash_at("authz.between_deciding_a_failure_and_publishing_it", || {
                owner.authenticate_from(&bad, &home, opened + 1 + short)
            });
            let last = opened + 2 + short;
            let _ = owner.authenticate_from(&bad, &home, last);
            match owner.authenticate_from(&good, &home, last + 1) {
                Err(AuthError::LockedOut { until_ms }) if crashed.is_err() && until_ms == last + 60_000 => {}
                other => violations.push(format!(
                    "{limit} failures published at an account's own source, and one lost to a crash among them, did \
                     not lock it there from the last: {other:?}"
                )),
            }

            // A verified certificate bound to no one.
            let peer = PeerCert {
                subject_dn: "CN=nobody".into(),
                san_uris: vec![format!("spiffe://sim/{seed}")],
                spki_sha256: [seed as u8; 32],
                root_spki_sha256: None,
                administrative: false,
                not_after_ms: None,
                chain_serials: Vec::new(),
            };
            if CertificateAuthenticator::new(vec![])
                .authenticate(&Credentials::Certificate(&peer), now)
                .is_ok()
            {
                violations.push("an unbound certificate authenticated".into());
            }

            // Backoff, and a bounded throttle map.
            let cap = 4 + rng.below(4) as usize;
            let mut t = LoginThrottle::new(ThrottleConfig {
                free_failures: 1,
                base_ms: 100,
                max_ms: 10_000,
                capacity: cap,
            });
            for i in 0..3 {
                t.record_failure("src", Some("root"), now + i);
            }
            if t.check("src", Some("root"), now + 3).is_ok() {
                violations.push("repeated failures did not back off".into());
            }
            for i in 0..(cap as u64 * 2) {
                t.record_failure(&format!("s{i}"), None, now + i);
            }
            if t.sizes().iter().any(|n| *n > cap) {
                violations.push("the throttle map exceeded its cap".into());
            }
            // One address, two tenants: the failures of one, past what the
            // source frees, hold back accounts never logged on from it — and
            // not the other tenant's, which has.
            t.record_success("shared", "tenant-a");
            for (i, who) in ["tenant-b-1", "tenant-b-2"].into_iter().enumerate() {
                t.record_failure("shared", Some(who), now + 100 + i as u64);
            }
            if t.check("shared", Some("tenant-b-3"), now + 102).is_ok() {
                violations.push("a source failing against many accounts did not back off".into());
            }
            if t.check("shared", Some("tenant-a"), now + 102).is_err() {
                violations.push("another tenant's failed logins delayed a principal known good at their source".into());
            }

            // The unauthenticated-slot gate.
            let per = 1 + rng.below(3) as usize;
            let mut gate = SourceGate::new(per, per + 1);
            for _ in 0..per {
                let _ = gate.try_admit("flood");
            }
            if gate.try_admit("flood") != Err(GateRefusal::PerSource) {
                violations.push("a source exceeded its share of unauthenticated slots".into());
            }
            let _ = gate.try_admit("other");
            if gate.try_admit("third") != Err(GateRefusal::Total) {
                violations.push("unauthenticated connections exceeded the total".into());
            }
        }

        // ── Encryption at rest ──────────────────────────────────────────
        // A store sealing at rest under a seeded key ring: its log carries no
        // plaintext value, a keyless replica applies and verifies the stream,
        // the keys recover it exactly, another ring's keys are refused, and a
        // shredded realm replays as absent beside an untouched neighbour.
        {
            use engram_crypto::{
                DeterministicKeyRng, KeyRing, KeyRingConfig, KeyRng, KeyTable, LocalCustodian,
                MemoryKeyTable,
            };
            use engram_key::{KeyPrefix, Kind, Partition};
            use engram_store::{AtRest, RecoverError, Replica};
            use std::sync::Arc;

            let mut rng = Rng::new(seed ^ 0xA7E5);
            let ring_for = |s: u64, root: u8| {
                let krng: Arc<dyn KeyRng> = Arc::new(DeterministicKeyRng::from_seed(s));
                Arc::new(KeyRing::new(
                    Arc::new(LocalCustodian::new(vec![(1, [root; 32])], Arc::clone(&krng))),
                    Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
                    krng,
                    KeyRingConfig::default(),
                ))
            };
            let ring = ring_for(seed ^ 0xA7E6, 5);
            let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
            let primary = Store::with_at_rest(Arc::clone(&at_rest));
            let px = |realm: u32| KeyPrefix {
                realm: Realm(realm),
                namespace: Namespace(1),
                kind: Kind::NODE,
                partition: Partition(1),
            };
            let token = format!("sim-at-rest-{seed:016x}");
            let n = 2 + rng.below(6) as u32;
            for i in 0..n {
                let v = format!("{token}-{i}").into_bytes();
                if primary.put(&px(1 + i % 2), &i.to_be_bytes(), StoredValue::Plain(v)).is_err() {
                    violations.push("a sealed put was refused".into());
                }
            }
            let stream = primary.log_tail(0);
            if stream.iter().any(|e| e.payload.windows(token.len()).any(|w| w == token.as_bytes())) {
                violations.push("a value reached the log in plaintext".into());
            }
            let mut replica = Replica::new();
            if replica.apply(&stream).is_err() {
                violations.push("a keyless replica refused a sealed stream".into());
            }
            match Store::recover_with(&stream, Some(Arc::clone(&at_rest))) {
                Ok(r) => {
                    if r.get(&px(1), &0u32.to_be_bytes()) != Some(format!("{token}-0").into_bytes()) {
                        violations.push("a store recovered with its keys answered differently".into());
                    }
                }
                Err(e) => violations.push(format!("a sealed log did not recover with its keys: {e}")),
            }
            // A sealed value presented at a key too short to name a realm — a
            // fault no path makes, the store composing every key it holds from
            // a whole prefix, made here by the store's fault hook (ledger
            // L-700). A store's own tail holds its values opened, so the
            // opener meets one at a replay and at a change feed's read. Both
            // are refused as a key that names no realm, by that name (ledger
            // L-1528), never as an envelope that did not open — and the read,
            // under a view of the value's own realm, would be refused as
            // outside the view had it been tried under realm 0 — and the
            // fault gone, both answer.
            {
                use engram_store::{AtRestError, KeyView, StoreError, with_key_view, with_keys_presented_short_for_test};
                let replayed = with_keys_presented_short_for_test(|| Store::recover_with(&stream, Some(Arc::clone(&at_rest))));
                if !matches!(replayed, Err(RecoverError::AtRest { error: AtRestError::NoRealm, .. })) {
                    violations.push(format!(
                        "a replay that met a sealed value at a key that names no realm was not refused: {:?}",
                        replayed.err()
                    ));
                }
                let again = Store::recover_with(&stream, Some(Arc::clone(&at_rest)));
                if again.map(|r| r.get(&px(1), &0u32.to_be_bytes())).ok().flatten() != Some(format!("{token}-0").into_bytes()) {
                    violations.push("a sealed log did not replay once the fault was gone".into());
                }
                match stream.iter().find(|e| e.header.realm == Realm(1) && e.header.op == engram_log::Op::Put) {
                    Some(entry) => {
                        let read = || {
                            with_key_view(KeyView::statement((Realm(1), Namespace(1)), &[]), || primary.log_entry_opened(entry))
                        };
                        let short = with_keys_presented_short_for_test(read);
                        if short != Err(StoreError::ReadRefused(AtRestError::NoRealm)) {
                            violations.push(format!(
                                "a change feed's read of a sealed value at a key that names no realm was not refused \
                                 by that name: {short:?}"
                            ));
                        }
                        if !matches!(read(), Ok(Some((_, Some(v)))) if v.starts_with(token.as_bytes())) {
                            violations.push("a change feed's read of a sealed value did not answer once the fault was gone".into());
                        }
                    }
                    None => violations.push("a sealed store's log held no put of realm 1".into()),
                }
            }
            let stranger = AtRest::new(ring_for(seed ^ 0xA7E7, 6), Arc::new(|| 1));
            // A key for the same realm, namespace and generation, from another
            // ring: the envelope names a key that exists, and it still does
            // not open. Values are sealed under their namespace's key
            // (remediation plan NEW-3), so the other ring holds one too.
            let _ = stranger.ring().provision(Realm(1), 1);
            let _ = stranger.ring().namespace_key(Realm(1), Namespace(1), 1);
            if !matches!(
                Store::recover_with(&stream, Some(stranger)),
                Err(RecoverError::AtRest { .. })
            ) {
                violations.push("another ring's keys opened a sealed log".into());
            }
            if at_rest.shred(Realm(2)).is_err() {
                violations.push("the shred was refused".into());
            }
            // A shred is recorded and final (remediation plan NEW-8): no key
            // is made for the realm again, by a first write or a rotation.
            if at_rest.ring().provision(Realm(2), 1).is_ok()
                || at_rest.ring().rotate(Realm(2), 1).is_ok()
                || at_rest.ring().stable_key(Realm(2), 1).is_ok()
            {
                violations.push("a shredded realm was given a key again".into());
            }
            // The keyed schema dictionary: a graph on the sealing store keys
            // its names; a dictionary written before the keyed form is kept.
            {
                use engram_cypher::parse_statement;
                use engram_graph::{Graph, run_query};
                let keyed_store = Store::with_at_rest(Arc::clone(&at_rest));
                let g = Graph::new(keyed_store.clone(), Realm(7), Namespace(1));
                let label = format!("SimLabel{}", rng.below(1000));
                let q = format!("CREATE (:{label} {{simprop: 1}})");
                if run_query(&g, &parse_statement(&q).expect("parses"), Default::default()).is_err() {
                    violations.push("a keyed dictionary refused a mint".into());
                }
                if keyed_store
                    .log_tail(0)
                    .iter()
                    .any(|e| e.payload.windows(label.len()).any(|w| w == label.as_bytes()))
                {
                    violations.push("a keyed dictionary logged a schema name".into());
                }
                let plain = Store::new();
                let pg = Graph::new(plain.clone(), Realm(7), Namespace(1));
                let _ = run_query(&pg, &parse_statement(&q).expect("parses"), Default::default());
                // A plaintext log replayed into a store that seals: refused,
                // by name, as anything a writer without the keys could have
                // written is (remediation plan M20) — unless the open is the
                // one that opts the directory in, which adopts it.
                if !matches!(
                    Store::recover_with(&plain.log_tail(0), Some(Arc::clone(&at_rest))),
                    Err(RecoverError::InTheClear { .. })
                ) {
                    violations.push("a sealed store replayed a plaintext log it was not opting in".into());
                }
                let opting_in = AtRest::new(Arc::clone(at_rest.ring()), Arc::new(|| 1));
                opting_in.set_opting_in(true);
                match Store::recover_with(&plain.log_tail(0), Some(opting_in)) {
                    Ok(reopened) => {
                        let rg = Graph::new(reopened, Realm(7), Namespace(1));
                        let m = format!("MATCH (n:{label}) RETURN count(n)");
                        let ok = run_query(&rg, &parse_statement(&m).expect("parses"), Default::default())
                            .is_ok_and(|r| r.rows.len() == 1);
                        if !ok {
                            violations.push("a plaintext dictionary stopped resolving under encryption".into());
                        }
                    }
                    Err(e) => violations.push(format!("a plaintext log did not recover: {e}")),
                }
            }
            match Store::recover_with(&stream, Some(at_rest)) {
                Ok(r) => {
                    if n > 1 && r.get(&px(2), &1u32.to_be_bytes()).is_some() {
                        violations.push("a shredded realm's value replayed".into());
                    }
                    if r.get(&px(1), &0u32.to_be_bytes()).is_none() {
                        violations.push("the shred reached a neighbour realm".into());
                    }
                }
                Err(e) => violations.push(format!("a log with a shredded realm did not replay: {e}")),
            }
        }

        // ── Column encryption ───────────────────────────────────────────
        // A graph with a RANDOMIZED and a SEARCHABLE column under seeded
        // column keys: a session without DECRYPT reads them as absent and is
        // refused every use of their values, a searching session is answered
        // from the blind index, order is refused by the mode, no index may be
        // declared over one, a backfill crashed between rows is finished by
        // running it again, and a destroyed column key reads as nothing.
        {
            use engram_crypto::column::Mode;
            use engram_crypto::{DeterministicKeyRng, KeyRing, KeyRingConfig, KeyRng, KeyTable, LocalCustodian, MemoryKeyTable};
            use engram_cypher::{Value, parse_any, parse_statement};
            use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, RunError, run_query, run_stmt};
            use engram_store::AtRest;
            use std::sync::Arc;

            let mut rng = Rng::new(seed ^ 0xC01C);
            let krng: Arc<dyn KeyRng> = Arc::new(DeterministicKeyRng::from_seed(seed ^ 0xC01D));
            let ring = Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [9; 32])], Arc::clone(&krng))),
                Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
                krng,
                KeyRingConfig::default(),
            ));
            let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
            let g = Graph::new(store, Realm(7), Namespace(1));
            let _ = ring.provision(Realm(7), 1);
            let n = 4 + rng.below(12) as i64;
            let q = |g: &Graph, gr: &ColumnGrants, text: &str| {
                let stmt = parse_any(text).expect("parses");
                g.with_columns(gr, || run_stmt(g, &stmt, Default::default()))
                    .map(|(r, _)| r)
                    .unwrap_or_else(|e| Err(RunError::Graph(e)))
            };
            let none = ColumnGrants::default();
            // Populated before it is encrypted: the backfill's work.
            for i in 0..n {
                let _ = q(&g, &none, &format!("CREATE (:P {{id: {i}, salary: {}, email: 'u{}@sim'}})", 100 + i, i % 3));
            }
            let keys = (ring.create_column_key(Realm(7), 2), ring.create_column_key(Realm(7), 2));
            if let (Ok(salary_key), Ok(email_key)) = keys {
            // A session's transaction open across the encryption, writing the
            // property in the clear as the catalogue then said.
            let open = g.open_txn();
            let (open, _) = g.with_txn(open, || q(&g, &none, "CREATE (:P {id: -1, salary: 1, email: 'late@sim'})"));
            let mut cat = ColumnCatalog::default();
            cat.columns.insert("salary".into(), ColumnDef { mode: Mode::Randomized, keys: vec![salary_key], audit_reads: false, state: ColumnPhase::Pending });
            cat.columns.insert("email".into(), ColumnDef { mode: Mode::Searchable, keys: vec![email_key], audit_reads: false, state: ColumnPhase::Pending });
            if g.set_columns(cat).is_err() {
                violations.push("a graph refused its columns".into());
            }
            if !matches!(g.commit_owned(open), Err(GraphError::TxnConflict)) {
                violations.push("a transaction open across ENCRYPT committed its plaintext".into());
            }
            // Before the backfill, and part of the way through it, the
            // catalogue withholds the column whatever its stored form.
            let crashed = with_crash_at("columns.between_backfilled_rows", || g.encrypt_existing("salary"));
            if crashed.is_ok() {
                violations.push("the backfill crash point did not fire".into());
            }
            match q(&g, &none, "MATCH (p:P) RETURN p") {
                Ok(r) if r.rows.iter().all(|row| matches!(&row[0], Value::Node { props, .. } if !props.contains_key("salary") && !props.contains_key("email"))) => {}
                other => violations.push(format!("a session without DECRYPT read a value the backfill had not reached: {other:?}")),
            }
            let _ = g.encrypt_existing("salary");
            let _ = g.encrypt_existing("email");
            if !matches!(g.plaintext_count("salary"), Ok(0)) || !matches!(g.plaintext_count("email"), Ok(0)) {
                violations.push("a re-run backfill left a plaintext value".into());
            }
            let decrypt = ColumnGrants {
                decrypt: ["salary".to_string(), "email".to_string()].into_iter().collect(),
                search: ["email".to_string()].into_iter().collect(),
            };
            let search = ColumnGrants {
                decrypt: Default::default(),
                search: ["email".to_string()].into_iter().collect(),
            };
            let total: i64 = (0..n).map(|i| 100 + i).sum();
            match q(&g, &decrypt, "MATCH (p:P) RETURN sum(p.salary)") {
                Ok(r) if r.rows == vec![vec![Value::Int(total)]] => {}
                other => violations.push(format!("a DECRYPT session summed {other:?}, not {total}")),
            }
            match q(&g, &none, "MATCH (p:P) RETURN p") {
                Ok(r) if r.rows.iter().all(|row| matches!(&row[0], Value::Node { props, .. } if !props.contains_key("salary") && !props.contains_key("email"))) => {}
                other => violations.push(format!("a session without DECRYPT saw an encrypted column: {other:?}")),
            }
            if !matches!(q(&g, &none, "MATCH (p:P) RETURN p.salary"), Err(RunError::Forbidden(_))) {
                violations.push("a value use without DECRYPT was not refused".into());
            }
            if !matches!(q(&g, &decrypt, "MATCH (p:P) WHERE p.email STARTS WITH 'u' RETURN p"), Err(RunError::Semantic(_))) {
                violations.push("an order-dependent shape was not refused by the mode".into());
            }
            // The same order, and a read, hidden behind an alias and an
            // UNWIND (remediation plan M24): a value computed from an
            // encrypted property is used as the property is, and one read off
            // a variable the checker cannot type is refused, never missing.
            if !matches!(q(&g, &decrypt, "MATCH (p:P) RETURN p.email AS e ORDER BY e"), Err(RunError::Semantic(_))) {
                violations.push("an order over an aliased encrypted property was answered".into());
            }
            if !matches!(q(&g, &none, "MATCH (p:P) WITH collect(p) AS ps UNWIND ps AS x RETURN x.salary"), Err(RunError::Forbidden(_))) {
                violations.push("an encrypted property read off an untyped variable was read as missing".into());
            }
            // Nor may a SEARCH filter on one, whatever the session holds: an
            // in-index filter holds its values in the clear (M24).
            if !matches!(
                q(&g, &decrypt, "MATCH (p:P) SEARCH p IN (VECTOR INDEX pv FOR [1.0, 0.0] WHERE p.salary > 1 LIMIT 3) RETURN p.id"),
                Err(RunError::Semantic(e)) if e.contains("SEARCH cannot filter")
            ) {
                violations.push("a SEARCH filtering on an encrypted property was not refused".into());
            }
            // Exports (the security plan's NEW-11): a file asked of an engine
            // no server gave an export directory is refused by name; and a
            // cleartext file naming a column the session cannot decrypt is
            // refused before its sink is asked for a byte — here a sink that
            // keeps nothing, and refuses whatever reaches it.
            {
                use engram_graph::export::{ExportFile, ExportSink, ExportWriter};
                struct Keeps;
                impl ExportSink for Keeps {
                    fn create(&self, _: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
                        Err("the simulation keeps no export".into())
                    }
                }
                let file = "CALL engram.export.file('P', 'p.jsonl', {cleartext: true, properties: ['salary']}) \
                            YIELD rows RETURN rows";
                if !matches!(q(&g, &decrypt, file), Err(RunError::Semantic(m)) if m.contains("[export] dir")) {
                    violations.push("a file export with no export directory was not refused by name".into());
                }
                g.set_export_sink(Some(Arc::new(Keeps)));
                if !matches!(q(&g, &none, file), Err(RunError::Forbidden(m)) if m.contains("DECRYPT")) {
                    violations.push("a cleartext export of a column the session cannot decrypt was not refused".into());
                }
                g.set_export_sink(None);
            }
            // A SEARCH looks up at most 64 values in one statement.
            let many: Vec<String> = (0..=64).map(|i| format!("'u{i}@sim'")).collect();
            let wide = format!("MATCH (p:P) WHERE p.email IN [{}] RETURN count(p)", many.join(", "));
            if !matches!(q(&g, &search, &wide), Err(RunError::Forbidden(_))) {
                violations.push("a SEARCH looked up 65 values in one statement".into());
            }
            let want = (0..n).filter(|i| i % 3 == 1).count() as i64;
            match q(&g, &search, "MATCH (p:P {email: 'u1@sim'}) RETURN count(p)") {
                Ok(r) if r.rows == vec![vec![Value::Int(want)]] => {}
                other => violations.push(format!("the blind index answered {other:?}, not {want}")),
            }
            if !matches!(q(&g, &decrypt, "CREATE INDEX FOR (p:P) ON (p.email)"), Err(RunError::Graph(_))) {
                violations.push("an index over an encrypted property was declared".into());
            }
            // A deleted node leaves the blind index with it.
            let _ = q(&g, &none, "MATCH (p:P {id: 1}) DETACH DELETE p");
            let want = want - i64::from(n > 1);
            match q(&g, &search, "MATCH (p:P {email: 'u1@sim'}) RETURN count(p)") {
                Ok(r) if r.rows == vec![vec![Value::Int(want)]] => {}
                other => violations.push(format!("a deleted node stayed in the blind index: {other:?}")),
            }
            // ROTATE COLUMN KEY … RESEAL (remediation plan NEW-7): a
            // transaction open across the new generation's start is refused
            // at commit, every email is resealed under it, the old one is
            // destroyed, and the blind index answers under the new one alone.
            let mut email_now = email_key;
            if let Ok(next) = ring.create_column_key(Realm(7), 2) {
                let open = g.open_txn();
                let (open, _) = g.with_txn(open, || q(&g, &none, "CREATE (:P {id: -2, email: 'u1@sim'})"));
                let mut rotated = g.column_catalog();
                if let Some(d) = rotated.columns.get_mut("email") {
                    d.keys.push(next);
                }
                if g.set_columns(rotated).is_err() {
                    violations.push("a graph refused a rotated column".into());
                }
                if !matches!(g.commit_owned(open), Err(GraphError::TxnConflict)) {
                    violations.push("a transaction open across a rotation committed under the generation before".into());
                }
                match g.reseal_existing("email", &[email_key], &mut |_, _| Ok(())) {
                    Ok(k) if k > 0 => {}
                    other => violations.push(format!("a reseal rewrote nothing: {other:?}")),
                }
                if !matches!(g.sealed_count_under("email", &[email_key]), Ok(0)) {
                    violations.push("a reseal left a value under the generation it retires".into());
                }
                let _ = ring.destroy(email_key, 3);
                let mut retired = g.column_catalog();
                if let Some(d) = retired.columns.get_mut("email") {
                    d.keys = vec![next];
                }
                if g.set_columns(retired).is_err() {
                    violations.push("a graph refused a resealed column".into());
                }
                match q(&g, &search, "MATCH (p:P {email: 'u1@sim'}) RETURN count(p)") {
                    Ok(r) if r.rows == vec![vec![Value::Int(want)]] => {}
                    other => violations.push(format!("a resealed column's blind index answered {other:?}, not {want}")),
                }
                email_now = next;
            }
            // The column shred: nothing opens; the rows remain.
            let _ = ring.destroy(salary_key, 3);
            match q(&g, &decrypt, "MATCH (p:P) RETURN count(p.salary), count(p)") {
                Ok(r) if r.rows.first().is_some_and(|row| row[0] == Value::Int(0)) => {}
                other => violations.push(format!("a destroyed column key still opened: {other:?}")),
            }
            let _ = run_query(&g, &parse_statement("MATCH (p:P) RETURN count(p)").expect("parses"), Default::default());
            // DROP COLUMN KEY … CASCADE: both properties stay in the catalogue,
            // shredded — a write to one is refused, not stored in the clear —
            // and their blind rows go.
            let _ = ring.destroy(email_key, 3);
            let _ = ring.destroy(email_now, 3);
            let mut shredded = g.column_catalog();
            for c in shredded.columns.values_mut() {
                c.state = ColumnPhase::Shredded;
                c.keys.clear();
            }
            if g.set_columns(shredded).is_err() {
                violations.push("a graph refused its shredded columns".into());
            }
            if !matches!(q(&g, &decrypt, "MATCH (p:P {id: 0}) SET p.salary = 5"), Err(RunError::Forbidden(_))) {
                violations.push("a write to a shredded property was not refused".into());
            }
            match g.settle_column_writers().and_then(|()| g.shred_blind_rows_with(&["email".to_string()], &mut |_| Ok(()))) {
                Ok(k) if k > 0 => {}
                other => violations.push(format!("a shredded column's blind rows were not deleted: {other:?}")),
            }
            // DECRYPT FORCE of the shredded email: out of the catalogue, its
            // sealed values still open for no one, and nothing is rewritten.
            let email_def = g.column_catalog().columns["email"].clone();
            let mut rest = g.column_catalog();
            rest.columns.remove("email");
            if g.set_columns(rest).is_err() {
                violations.push("a graph refused its columns".into());
            }
            match q(&g, &none, "MATCH (p:P) RETURN p") {
                Ok(r) if r.rows.iter().all(|row| matches!(&row[0], Value::Node { props, .. } if !props.contains_key("email"))) => {}
                other => violations.push(format!("a value under a destroyed column key was read: {other:?}")),
            }
            if !matches!(g.decrypt_existing("email", &email_def), Ok(0)) {
                violations.push("a value under a destroyed column key was decrypted".into());
            }
            } else {
                violations.push("a column key was not created".into());
            }
        }

        // ── The audit scenario ──────────────────────────────────────────
        // A seeded run of records under a real audit key: every payload
        // sealed, the chain verified with no key, a truncation caught by the
        // beacon, a rotation (and a legal hold stopping one), an erasure that
        // leaves the chain whole, and the crash window between sealing and
        // appending.
        {
            use engram_audit::{
                Actor, AuditEvent, AuditLog, BeaconCheck, EventClass, KeyRingCipher,
                MemoryBeacons, Retention, check_against,
            };
            use engram_crypto::{
                DeterministicKeyRng, KeyRing, KeyRingConfig, KeyRng, KeyTable, LocalCustodian,
                MemoryKeyTable,
            };
            use engram_log::{ChainVerify, CommitLog};
            use std::sync::Arc;

            let mut rng = Rng::new(seed ^ 0xAD17);
            let krng: Arc<dyn KeyRng> = Arc::new(DeterministicKeyRng::from_seed(seed ^ 0xAD18));
            let ring = Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [3; 32])], Arc::clone(&krng))),
                Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
                Arc::clone(&krng),
                KeyRingConfig::default(),
            ));
            match KeyRingCipher::new(ring, 0) {
                Err(e) => violations.push(format!("the audit key was not provisioned: {e}")),
                Ok(cipher) => {
                    let mut per_class = std::collections::BTreeMap::new();
                    per_class.insert(EventClass::Session, 100);
                    let mut log = AuditLog::in_memory(
                        Arc::new(cipher),
                        Arc::clone(&krng),
                        Retention {
                            default_ms: 1_000_000,
                            per_class,
                        },
                        Box::new(MemoryBeacons::default()),
                        1 + rng.below(4),
                    );
                    let held = Realm(900 + rng.below(9) as u32);
                    let subject = format!("user-{seed}@sim.example");
                    let actor = Actor {
                        realm: Realm(1),
                        issuer: "https://idp.sim",
                        subject: &subject,
                    };
                    let n = 3 + rng.below(6);
                    for i in 0..n {
                        let _ = log.record(i, Realm(1), Some(actor), None, AuditEvent::session_opened(false));
                    }
                    let _ = log.record(n, held, None, None, AuditEvent::auth_failed("basic", "sim"));
                    for e in log.entries_from(0) {
                        if e.payload.windows(subject.len()).any(|w| w == subject.as_bytes()) {
                            violations.push("a subject reached the audit chain in plaintext".into());
                        }
                    }
                    if !matches!(log.verify(), ChainVerify::Intact { .. }) {
                        violations.push("the audit chain did not verify".into());
                    }
                    // Truncation: the chain alone cannot see it; the beacon can.
                    match log.beacon() {
                        Ok(b) => {
                            let mut prefix = CommitLog::new();
                            let keep = rng.below(log.len());
                            for e in &log.entries_from(0)[..keep as usize] {
                                prefix.append(e.header, e.payload.clone());
                            }
                            if !matches!(prefix.verify(), ChainVerify::Intact { .. }) {
                                violations.push("a prefix of the chain did not verify".into());
                            }
                            if !matches!(check_against(&prefix, b), BeaconCheck::Truncated { .. }) {
                                violations.push("a truncated chain passed its beacon".into());
                            }
                        }
                        Err(e) => violations.push(format!("no beacon: {e}")),
                    }
                    // A hold on the realm of the auth failure stops rotation at
                    // it; the expired sessions before it still go.
                    let _ = log.legal_hold(held, true, n + 1);
                    match log.rotate(n + 10_000_000) {
                        Ok(dropped) if dropped == n => {}
                        other => violations.push(format!("rotation under a hold dropped {other:?} of {n}")),
                    }
                    // Erasure: unresolvable, chain whole.
                    match log.erase_subject(Realm(1), "https://idp.sim", &subject, n + 2) {
                        Ok(Some(p)) if log.resolve(p).is_none() => {}
                        other => violations.push(format!("an erasure did not take: {other:?}")),
                    }
                    if !matches!(log.verify(), ChainVerify::Intact { .. }) {
                        violations.push("an erasure broke the chain".into());
                    }
                    // The crash window leaves the chain as it was.
                    let before = log.len();
                    let crashed = with_crash_at("audit.between_sealing_and_appending", || {
                        let _ = log.record(n + 3, Realm(1), None, None, AuditEvent::privileged("TRACE"));
                    });
                    if crashed.is_ok() || log.len() != before {
                        violations.push("a crash between sealing and appending changed the chain".into());
                    }
                }
            }
        }

        // ── The object-storage scenario ─────────────────────────────────
        // Sealed round trip, the mis-tier refusal, a corrupt fetch, the
        // stale-discovery refusal, an under-answered presence query — every
        // declared objstore event, per seed — then the crash window.
        {
            use engram_crypto::{Sealer, Secret, StreamId, derive_dek};
            use engram_objstore::{
                DiscoverError, Discovered, FaultPlan, FaultTier, MemoryTier, Placement, RootBeacon,
                SealedObject, SegmentKind, StoreRefused, TierError, TierPolicy, advance_root,
                discover_root, resumable_put,
                seal::{fetch_sealed, store_sealed},
            };
            let master = {
                let mut m = [0u8; 32];
                m[..8].copy_from_slice(&seed.to_be_bytes());
                m
            };
            let policy =
                TierPolicy::new(Placement::Tier1, Placement::Tier0Pinned).expect("valid policy");
            let mut rng = Rng::new(seed ^ 0x0B57);
            let payload: Vec<u8> = (0..8 + rng.below(24))
                .map(|_| rng.below(256) as u8)
                .collect();
            let roots = 1 + rng.below(5);
            let tier = MemoryTier::new();
            let faults = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));

            let (t, f, p) = (tier.clone(), faults.clone(), payload.clone());
            let ort = SimRuntime::new(seed ^ 0x0B58);
            ort.spawn(async move {
                let push = |m: String| f.borrow_mut().push(m);
                let mut sealer = Sealer::new(derive_dek(&master, Realm(1)), StreamId(1));
                let what = SealedObject::Segment { seq: seed };

                // Round trip through the tier.
                let name = match store_sealed(
                    &t,
                    &policy,
                    SegmentKind::Plain,
                    what,
                    &mut sealer,
                    &Secret::new(p.clone()),
                )
                .await
                {
                    Ok(n) => n,
                    Err(e) => {
                        push(format!("store_sealed refused a valid segment: {e}"));
                        return;
                    }
                };
                match fetch_sealed(&t, &derive_dek(&master, Realm(1)), &name, what).await {
                    Ok(back) if back.expose() == p.as_slice() => {}
                    other => push(format!("sealed round trip failed: {other:?}")),
                }
                // The same object fetched as another one refuses (L7).
                let other = SealedObject::Segment { seq: seed ^ 1 };
                if fetch_sealed(&t, &derive_dek(&master, Realm(1)), &name, other).await.is_ok() {
                    push("a sealed segment opened as another segment".into());
                }

                // The mis-tier refusal (vector segments never leave tier 0).
                match store_sealed(
                    &t,
                    &policy,
                    SegmentKind::Vector,
                    what,
                    &mut sealer,
                    &Secret::new(p.clone()),
                )
                .await
                {
                    Err(StoreRefused::PinnedToTier0) => {}
                    other => push(format!("a vector segment was not pinned: {other:?}")),
                }

                // A flipped byte must refuse as corrupt, bytes withheld.
                let flipping = FaultTier::new(
                    t.clone(),
                    FaultPlan {
                        flip_byte: 255,
                        ..FaultPlan::none()
                    },
                    seed,
                );
                match fetch_sealed(&flipping, &derive_dek(&master, Realm(1)), &name, what).await {
                    Err(engram_objstore::FetchError::Tier(TierError::Corrupt { .. })) => {}
                    other => push(format!("a flipped byte was not refused: {other:?}")),
                }

                // Beacons: advance, then a fresh site discovers the newest.
                for s in 1..=roots {
                    let mut manifest = [0u8; 32];
                    manifest[..8].copy_from_slice(&s.to_be_bytes());
                    if advance_root(&t, RootBeacon { seq: s, manifest })
                        .await
                        .is_err()
                    {
                        push(format!("advance_root {s} refused"));
                    }
                }
                match discover_root(&t.fresh_site(), Some(roots)).await {
                    Ok(Discovered::Root(b)) if b.seq == roots => {}
                    other => push(format!(
                        "the restore drill missed the newest root: {other:?}"
                    )),
                }
                // A truncated listing below the floor must refuse, not rewind.
                let truncating = FaultTier::new(
                    t.clone(),
                    FaultPlan {
                        truncate_listing: 255,
                        ..FaultPlan::none()
                    },
                    seed,
                );
                match discover_root(&truncating, Some(roots)).await {
                    Err(DiscoverError::Stale { .. }) => {}
                    other => push(format!("a truncated listing was believed: {other:?}")),
                }

                // An under-answered presence query refuses as indeterminate.
                let under = FaultTier::new(
                    t.clone(),
                    FaultPlan {
                        under_answer: 255,
                        ..FaultPlan::none()
                    },
                    seed,
                );
                let chunks = vec![(name, Vec::new())];
                match resumable_put(&under, &chunks).await {
                    Err(TierError::Indeterminate { .. }) => {}
                    other => push(format!("an under-answer was read as an answer: {other:?}")),
                }
            });
            if ort.run(10_000_000).is_err() {
                violations.push("objstore scenario stalled".into());
            }
            violations.extend(faults.borrow().iter().cloned());

            // The crash window: seal → CRASH → put loses the upload, never
            // publishes a reference. Armed OUTSIDE the runtime above so the
            // one-shot disarm cannot race another op.
            let crash_tier = MemoryTier::new();
            let ct = crash_tier.clone();
            let crashed =
                engram_observe::with_crash_at("objstore.between_seal_and_put", move || {
                    let rt = SimRuntime::new(seed ^ 0x0B59);
                    rt.spawn(async move {
                        let mut sealer = Sealer::new(derive_dek(&master, Realm(1)), StreamId(2));
                        let _ = store_sealed(
                            &ct,
                            &policy,
                            SegmentKind::Plain,
                            SealedObject::Segment { seq: 0 },
                            &mut sealer,
                            &Secret::new(b"doomed".to_vec()),
                        )
                        .await;
                    });
                    let _ = rt.run(10_000_000);
                });
            if crashed.is_ok() {
                violations.push("the objstore crash point never fired".into());
            }
            if crash_tier.object_count() != 0 {
                violations.push("a crashed upload left bytes in the bucket".into());
            }
        }

        // ── The blob scenario ───────────────────────────────────────────
        // Chunked round trip + a seeded chunk tamper, dedup, the lease
        // suppression, the resurrection spare, and the unknown-aborts sweep —
        // every declared blob event, per seed.
        {
            use engram_blob::{
                Liveness, SweepPlan, Tier, acquire_lease, add_ref, content_key, manifest_prefix,
                open_range, plan_sweep, process_tombstones, remove_ref, seal_chunked,
                tombstone_prefix,
            };
            use engram_crypto::{Sealer, Secret, StreamId, derive_dek};
            let master = {
                let mut m = [0u8; 32];
                m[..8].copy_from_slice(&seed.to_be_bytes());
                m
            };
            let mut rng = Rng::new(seed ^ 0xB10B);

            // Chunks: round trip a seeded payload, then tamper one chunk.
            let payload: Vec<u8> = (0..64 + rng.below(192))
                .map(|_| rng.below(256) as u8)
                .collect();
            let mut sealer = Sealer::new(derive_dek(&master, Realm(1)), StreamId(3));
            let blob_id = content_key(&payload);
            let blob = seal_chunked(&mut sealer, &blob_id, &Secret::new(payload.clone()), 32)
                .expect("seeded seal");
            let dek = derive_dek(&master, Realm(1));
            match open_range(&dek, &blob_id, &blob, 0, payload.len() as u64) {
                Ok((out, _)) if out == payload => {}
                other => violations.push(format!("chunked round trip failed: {other:?}")),
            }
            let victim = (rng.below(blob.chunk_count() as u64)) as u32;
            let mut tampered = blob.clone();
            let mut env = tampered.swap_chunk(victim, Vec::new());
            let flip = (rng.below(env.len() as u64)) as usize;
            env[flip] ^= 0x01;
            let _ = tampered.swap_chunk(victim, env);
            if open_range(&dek, &blob_id, &tampered, 0, payload.len() as u64).is_ok() {
                violations.push(format!("a tampered chunk {victim} authenticated"));
            }

            // Manifest lifecycle on the seeded store runtime.
            let bstore = Store::new();
            let mp = manifest_prefix(Realm(1), Namespace(1), Partition(2));
            let tp = tombstone_prefix(Realm(1), Namespace(1), Partition(2));
            let bfaults = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
            let (bs, bf) = (bstore.clone(), bfaults.clone());
            let brt = SimRuntime::new(seed ^ 0xB10C);
            brt.spawn(async move {
                let push = |m: String| bf.borrow_mut().push(m);
                let dedup_key = content_key(b"dedup me");
                for expect in [1u32, 2] {
                    match add_ref(&bs, &mp, &dedup_key, 8, Tier::T1Engine, None, vec![1]).await {
                        Ok(rc) if rc == expect => {}
                        other => push(format!("add_ref expected {expect}: {other:?}")),
                    }
                }
                // The lease suppression: zero refs, live lease, no tombstone.
                let leased_key = content_key(b"leased");
                let _ = add_ref(&bs, &mp, &leased_key, 8, Tier::T1Engine, None, vec![]).await;
                let _ = acquire_lease(&bs, &mp, &leased_key, u64::MAX).await;
                match remove_ref(&bs, &mp, &tp, &leased_key, 0).await {
                    Ok(o) if !o.tombstoned => {}
                    other => push(format!("a leased blob was tombstoned: {other:?}")),
                }
                // The resurrection spare: tombstone, re-add, worker spares.
                let lazarus = content_key(b"lazarus");
                let _ = add_ref(&bs, &mp, &lazarus, 8, Tier::T1Engine, None, vec![]).await;
                let _ = remove_ref(&bs, &mp, &tp, &lazarus, 0).await;
                let _ = add_ref(&bs, &mp, &lazarus, 8, Tier::T1Engine, None, vec![]).await;
                let report = process_tombstones(&bs, &mp, &tp, 0, |_| {
                    Err("unlink must not run for a live entry".into())
                });
                if report.spared != 1 || report.unlinked != 0 {
                    push(format!("the resurrected blob was not spared: {report:?}"));
                }
            });
            if brt.run(20_000_000).is_err() {
                violations.push("blob scenario stalled".into());
            }
            violations.extend(bfaults.borrow().iter().cloned());

            // The unknown-aborts sweep, with a seeded mix.
            let answers: Vec<([u8; 32], Liveness)> = (0..3 + rng.below(5))
                .map(|i| {
                    let l = match rng.below(3) {
                        0 => Liveness::Live,
                        1 => Liveness::Dead,
                        _ => Liveness::Unknown,
                    };
                    (content_key(&[i as u8]), l)
                })
                .chain([(content_key(b"forced unknown"), Liveness::Unknown)])
                .collect();
            match plan_sweep(&answers) {
                SweepPlan::Aborted { unknowns } if unknowns >= 1 => {}
                other => violations.push(format!("an unknown did not abort: {other:?}")),
            }
        }

        // ── The Cypher scenario ─────────────────────────────────────────
        // A seeded differential check (parse+eval vs direct arithmetic), the
        // load-bearing null case, and every declared refusal — per seed.
        {
            use engram_cypher::{Scope, Value, eval, parse_expression, tokenize};
            let mut rng = Rng::new(seed ^ 0xC1FE);
            let (a, b, c) = (
                (rng.below(2000) as i64) - 1000,
                (rng.below(2000) as i64) - 1000,
                (rng.below(2000) as i64) - 1000,
            );
            let src = format!("{a} + {b} * {c} - ({a} % 7)");
            let expect = a + b * c - (a % 7);
            match parse_expression(&src).map(|e| eval(&e, &Scope::default())) {
                Ok(Ok(Value::Int(got))) if got == expect => {}
                other => violations.push(format!("`{src}` expected {expect}: {other:?}")),
            }
            // The load-bearing case, every seed: null = 'x' is NULL.
            match parse_expression("null = 'x'").map(|e| eval(&e, &Scope::default())) {
                Ok(Ok(Value::Null)) => {}
                other => violations.push(format!("null = 'x' must be null: {other:?}")),
            }
            // A miss against a null element propagates (the declared event).
            match parse_expression(&format!("{} IN [null]", rng.below(100)))
                .map(|e| eval(&e, &Scope::default()))
            {
                Ok(Ok(Value::Null)) => {}
                other => violations.push(format!("IN [null] must be null: {other:?}")),
            }
            // Every refusal event, deliberately.
            if tokenize("SELECT ~ FROM").is_ok() {
                violations.push("the lexer accepted `~`".into());
            }
            if parse_expression("1 +").is_ok() {
                violations.push("the parser accepted a truncated expression".into());
            }
            match parse_expression("no_such_fn_ever(1)").map(|e| eval(&e, &Scope::default())) {
                Ok(Err(engram_cypher::EvalError::UnknownFunction(_))) => {}
                other => {
                    violations.push(format!("unknown function must refuse by name: {other:?}"))
                }
            }
            // A seeded statement, round-tripped through the clause parser.
            let lim = 1 + rng.below(50);
            let stmt = format!(
                "MATCH (n:Label{} {{k: {}}})-[:R*1..{}]->(m) WHERE m.x > {} \
                 RETURN m.x AS x ORDER BY x DESC LIMIT {lim}",
                rng.below(10),
                rng.below(100),
                1 + rng.below(3),
                rng.below(100),
            );
            match engram_cypher::parse_statement(&stmt) {
                Ok(engram_cypher::Query::Single(q)) if q.clauses.len() == 2 => {}
                other => violations.push(format!("seeded statement mis-parsed: {other:?}")),
            }
            // `<-[:R]->` — arrowheads on BOTH ends — is openCypher's redundant
            // spelling of an UNDIRECTED relationship, not a syntax error. This
            // invariant previously asserted the refusal; the TCK's
            // `Two bound nodes pointing to the same node` and
            // `Handling mixed relationship patterns and directions 2` both
            // require it to parse, so the invariant was wrong, not the parser.
            // It is kept, inverted, because the SHAPE still needs pinning: a
            // regression that made it directed would be silent otherwise.
            match engram_cypher::parse_statement("MATCH (a)<-[:R]->(b) RETURN b") {
                Ok(engram_cypher::Query::Single(q)) => {
                    let undirected = matches!(
                        q.clauses.first(),
                        Some(engram_cypher::stmt::Clause::Match { pattern, .. })
                            if pattern.paths.first().is_some_and(|p| p
                                .hops
                                .first()
                                .is_some_and(|(rel, _)| rel.dir
                                    == engram_cypher::stmt::RelDir::Undirected))
                    );
                    if !undirected {
                        violations.push("a double-headed arrow is not undirected".into());
                    }
                }
                other => {
                    violations.push(format!("a double-headed arrow must parse: {other:?}"));
                }
            }
        }

        // ── The text-search and algorithm scenario ──────────────────────
        // Every state the trigram index, the BM25 term index, the procedure
        // catalogue and the algorithm layer DECLARE as reachable, reached —
        // because a `sometimes!` nobody can reach is a claim nobody tested,
        // and the coverage floor is what says so.
        {
            use engram_cypher::{Value, parse_any, parse_statement};
            use engram_graph::algo::{AlgoConfig, Algorithm, ProjectionKey};
            use engram_graph::{Dir, Graph, ScopedExec, run_query, run_stmt};

            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            g.set_wall_ms(1_600_000_000_000 + (seed as i64) * 3_600_000);
            let ddl = |src: &str| {
                let _ = run_stmt(&g, &parse_any(src).expect("ddl parses"), Default::default());
            };
            // ASSERTS SUCCESS. It discarded the result AND the error before,
            // which made every statement in this scenario a test that could
            // not fail: a `CALL` that errored on every seed still counted as
            // coverage, because nothing looked. "Executed" is not "verified",
            // and the difference is one `expect`.
            let q = |src: &str| {
                run_query(
                    &g,
                    &parse_statement(src).expect("statement parses"),
                    Default::default(),
                )
                .unwrap_or_else(|e| panic!("sim statement failed: {src}
  {e:?}"));
            };
            // The deliberate refusals. Naming them separately is what keeps
            // `q` able to assert: a scenario that mixes "this must work" and
            // "this must not" into one helper can assert neither.
            let q_refused = |src: &str| {
                let r = run_query(
                    &g,
                    &parse_statement(src).expect("statement parses"),
                    Default::default(),
                );
                assert!(
                    r.is_err(),
                    "expected a refusal but the statement succeeded: {src}"
                );
            };

            // A corpus big enough for a seek to be worth probing at all — the
            // planner declines below `PROPERTY_SEEK_MIN_LABEL`, so a smaller
            // one would exercise only the decline.
            let mut rng = Rng::new(seed ^ 0x7E27);
            let n = 520 + rng.below(40);
            for i in 0..n {
                let mut m = std::collections::BTreeMap::new();
                m.insert("path".to_string(), Value::Str(format!("f{i}.rs")));
                m.insert(
                    "content".to_string(),
                    Value::Str(if i % 97 == 0 {
                        format!("a zqx marker on line {i} in file{i}.rs")
                    } else {
                        format!("ordinary text on line {i} with nothing special")
                    }),
                );
                let _ = g.create_node(&["Doc".into()], &m);
            }
            ddl("CREATE TRIGRAM INDEX doc_content FOR (d:Doc) ON (d.content)");
            ddl("CREATE FULLTEXT INDEX doc_ft FOR (d:Doc) ON EACH [d.content]");

            // A selective predicate SEEKS; an unselective one and a
            // match-everything pattern DECLINE, each for its own reason.
            q("MATCH (d:Doc) WHERE d.content CONTAINS 'zqx' RETURN count(d)");
            q("MATCH (d:Doc) WHERE d.content CONTAINS 'ordinary' RETURN count(d)");
            q("MATCH (d:Doc) WHERE d.content =~ '.*' RETURN count(d)");
            q("MATCH (d:Doc) WHERE d.content =~ '.*zqx.*' RETURN count(d)");
            q("MATCH (d:Doc) WHERE d.content ENDS WITH '.rs' RETURN count(d)");
            // A shape the columnar lane does not recognise — a relationship in
            // the pattern — so the INTERPRETER's seed chooses the index.
            q("MATCH (d:Doc)-[:TOWS]->(o) WHERE d.content CONTAINS 'zqx' RETURN count(o)");
            q("MATCH (d:Doc) WHERE d.content CONTAINS 'zqx' RETURN d.path ORDER BY d.path");

            // A write inside the same statement as the probe: the buffered row
            // is not in the store, so its id joins the candidate set unfiltered.
            q("CREATE (d:Doc {path: 'txn.rs', content: 'a zqx inside a statement'}) \
               WITH d MATCH (x:Doc) WHERE x.content CONTAINS 'zqx' RETURN count(x)");

            // A node that GAINS the label after the index was built: the
            // membership moved and no property was written.
            q("CREATE (d:Draft {path: 'late.rs', content: 'a zqx arriving late'})");
            q("MATCH (d:Draft {path: 'late.rs'}) SET d:Doc");
            q("MATCH (d:Doc) WHERE d.content CONTAINS 'zqx' RETURN count(d)");

            // A non-string under the indexed property: the trigram index
            // disables itself, the fulltext index counts it and carries on.
            q("CREATE (d:Doc {path: 'num.rs', content: 42})");
            q("MATCH (d:Doc) WHERE d.content CONTAINS 'zqx' RETURN count(d)");
            q("CALL db.index.fulltext.queryNodes('doc_ft', 'zqx') YIELD node, score \
               RETURN count(node)");

            // The fulltext index declining, so the scan answers.
            g.set_bm25_scoring(false);
            q("CALL db.index.fulltext.queryNodes('doc_ft', 'ordinary') YIELD score \
               RETURN count(score)");
            g.set_bm25_scoring(true);

            // The regex compile cache, past its capacity.
            for i in 0..80 {
                let _ = run_query(
                    &g,
                    &parse_statement(&format!(
                        "MATCH (d:Doc) WHERE d.path =~ 'f{i}[0-9]*\\.rs' RETURN count(d)"
                    ))
                    .expect("parses"),
                    Default::default(),
                );
            }

            // A standalone CALL, and one refused for not being last.
            q("CALL dbms.components()");
            let _ = run_query(
                &g,
                &parse_statement("CALL db.labels() RETURN 1 AS one").expect("parses"),
                Default::default(),
            );

            // ── The algorithm layer ─────────────────────────────────────
            let a = g.create_node(&["A".into()], &Default::default()).expect("a");
            let b = g.create_node(&["A".into()], &Default::default()).expect("b");
            let c = g.create_node(&["A".into()], &Default::default()).expect("c");
            let outside = g.create_node(&["B".into()], &Default::default()).expect("o");
            for (x, y) in [(a, b), (b, c), (c, a)] {
                let _ = g.create_rel(x, "R", y, &Default::default());
            }
            // An edge whose other end is NOT in the projection.
            let _ = g.create_rel(a, "R", outside, &Default::default());
            // One relationship WITH the weight property and one without: the
            // property must exist for the weighted build to look for it at
            // all, and the one lacking it is what reaches the missing-weight
            // path.
            let mut wprops = std::collections::BTreeMap::new();
            wprops.insert("w".to_string(), Value::Float(2.0));
            let _ = g.create_rel(c, "R", b, &wprops);
            let _ = g.create_rel(b, "R", a, &Default::default());

            struct Wide(usize);
            impl ScopedExec for Wide {
                fn width(&self) -> usize {
                    self.0
                }
                fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
                    for i in 0..n {
                        f(i);
                    }
                }
            }

            let proj = ProjectionKey {
                labels: vec!["A".into()],
                types: vec!["R".into()],
                dir: Dir::Out,
                weight: None,
            };
            // More than one morsel, and a fixpoint that converges.
            let cfg = AlgoConfig {
                projection: proj.clone(),
                max_iterations: 50,
                ..AlgoConfig::default()
            };
            let _ = g.algo_run(Algorithm::PageRank, &cfg, &Wide(4));
            // A fixpoint that hits its cap instead.
            let capped = AlgoConfig {
                projection: proj.clone(),
                max_iterations: 1,
                tolerance: 0.0,
                ..AlgoConfig::default()
            };
            let _ = g.algo_run(Algorithm::PageRank, &capped, &Wide(1));
            // A weighted run over relationships that carry no weight.
            let weighted = AlgoConfig {
                projection: ProjectionKey {
                    weight: Some("w".into()),
                    ..proj.clone()
                },
                ..AlgoConfig::default()
            };
            let _ = g.algo_run(Algorithm::Degree, &weighted, &Wide(1));
            // Label propagation over a bipartite-ish shape, which is where
            // synchronous propagation can oscillate.
            let bip: Vec<u64> = (0..8)
                .map(|_| g.create_node(&["A".into()], &Default::default()).expect("n"))
                .collect();
            for i in 0..4 {
                let _ = g.create_rel(bip[i], "R", bip[i + 4], &Default::default());
                let _ = g.create_rel(bip[i + 4], "R", bip[(i + 1) % 4], &Default::default());
            }
            let _ = g.algo_run(Algorithm::LabelPropagation, &cfg, &Wide(2));
            let _ = g.algo_run(Algorithm::Louvain, &cfg, &Wide(1));

            // mutate, then read back after a write so the result reports stale;
            // and a write mode batched across more than one transaction.
            q("CALL engram.algo.wcc.mutate({nodeLabels: ['A'], mutateKey: 'k'}) \
               YIELD mutateKey RETURN mutateKey");
            let _ = g.create_node(&["A".into()], &Default::default());
            q("CALL engram.algo.result.list() YIELD stale RETURN stale");
            q("CALL engram.algo.degree.write({nodeLabels: ['A'], writeProperty: 'deg', \
               writeBatchSize: 2}) YIELD nodesWritten RETURN nodesWritten");

            // ── The path procedures ─────────────────────────────────────
            // A diamond, so `allShortestPaths` has more than one route to
            // return and Yen runs out of distinct routes before its `k`.
            let d: Vec<u64> = (0..4)
                .map(|_| g.create_node(&["P".into()], &Default::default()).expect("p"))
                .collect();
            for (x, y) in [(0usize, 1usize), (0, 2), (1, 3), (2, 3)] {
                let _ = g.create_rel(d[x], "Q", d[y], &Default::default());
            }
            q(&format!(
                "MATCH p = allShortestPaths((a)-[*]->(b)) WHERE id(a) = {} AND id(b) = {} \
                 RETURN count(p)",
                d[0], d[3]
            ));
            q(&format!(
                "CALL engram.algo.kshortestpaths.stream({{nodeLabels: ['P'], \
                 relationshipTypes: ['Q'], sourceNode: {}, targetNode: {}, k: 9}}) \
                 YIELD index RETURN count(index)",
                d[0], d[3]
            ));
            // Betweenness, and its all-pairs refusal.
            q("CALL engram.algo.betweenness.stream({nodeLabels: ['P'], \
               relationshipTypes: ['Q'], orientation: 'UNDIRECTED'}) \
               YIELD score RETURN count(score)");
            // The all-pairs ceiling REFUSING: a state worth reaching, and not a
            // statement that should succeed.
            g.set_algo_work_ceiling(1);
            q_refused("CALL engram.algo.betweenness.stats({nodeLabels: ['P']}) \
               YIELD nodeCount RETURN nodeCount");
            g.set_algo_work_ceiling(10_000_000_000);
        }

        // ── The interpreter scenario ────────────────────────────────────
        // Seeded statements end to end against a real store, firing every
        // declared graph/interp event, with decoded values asserted.
        {
            use engram_cypher::{Value, parse_any, parse_statement};
            use engram_graph::{Graph, GraphError, RunError, run_query, run_stmt};
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            g.set_degree_table_after(0);
            g.set_wall_ms(1_600_000_000_000 + (seed as i64) * 86_400_000);
            let run = |src: &str| -> Result<engram_graph::QueryResult, RunError> {
                run_stmt(
                    &g,
                    &parse_any(src).expect("scenario statements parse"),
                    Default::default(),
                )
            };
            // The row budget: a seeded cartesian must REFUSE under a tight
            // budget (the OOM killer refuses nothing) and answer exactly
            // once the budget lifts.
            {
                let mut brng = Rng::new(seed ^ 0xB4D6);
                let n = 6 + brng.below(6);
                for i in 0..n {
                    let _ = run(&format!("CREATE (:BX {{i: {i}}}), (:BY {{i: {i}}})"));
                }
                // Streaming makes the folded cartesian FREE of the budget…
                g.set_row_budget(Some((n * n / 2) as usize));
                match run("MATCH (a:BX), (b:BY) RETURN count(*) AS c") {
                    Ok(r) => {
                        if r.rows != vec![vec![Value::Int((n * n) as i64)]] {
                            violations
                                .push(format!("streamed cartesian count wrong: {:?}", r.rows));
                        }
                    }
                    Err(e) => violations.push(format!("streamed cartesian refused: {e:?}")),
                }
                // …while the PROJECTED product still refuses: buffered
                // output rows are what the budget guards.
                match run("MATCH (a:BX), (b:BY) RETURN a.i, b.i") {
                    Err(e) => {
                        if !format!("{e:?}").contains("row budget") {
                            violations.push(format!("budget refusal named wrong: {e:?}"));
                        }
                    }
                    Ok(_) => {
                        violations.push("the row budget did not refuse buffered output".into())
                    }
                }
                g.set_row_budget(None);
            }
            // An unbound WHERE variable refuses BEFORE any scan, naming
            // the variable — the alternative was measured: full-database
            // materialisation and the OOM killer.
            match run("MATCH (q:BX) WHERE q.i = unbound_name RETURN q") {
                Err(e) => {
                    if !format!("{e:?}").contains("unbound_name") {
                        violations.push(format!("scope refusal named wrong: {e:?}"));
                    }
                }
                Ok(_) => violations.push("an unbound WHERE variable did not refuse".into()),
            }
            // A query concluding with a reading clause refuses by name.
            match run("MATCH (q:BX)") {
                Err(e) => {
                    if !format!("{e:?}").contains("conclude with MATCH") {
                        violations.push(format!("conclude refusal named wrong: {e:?}"));
                    }
                }
                Ok(_) => violations.push("a concluding MATCH did not refuse".into()),
            }
            // The count fast path answers the bare shapes and must AGREE
            // with a shape the general path serves.
            match (
                run("MATCH (q:BX) RETURN count(q) AS c"),
                run("MATCH (q:BX) WHERE true RETURN count(q) AS c"),
            ) {
                (Ok(fast), Ok(general)) => {
                    if fast.rows != general.rows {
                        violations.push(format!(
                            "count fast path disagreed: {:?} vs {:?}",
                            fast.rows, general.rows
                        ));
                    }
                }
                other => violations.push(format!("count paths errored: {other:?}")),
            }
            // The planner's seeds hold their answers: a two-label pattern
            // (smallest-label pick) and a rel-driven typed count.
            let _ = run("CREATE (:BX:BXtra {i: 900}), (:BX:BXtra {i: 901})");
            // A projection, not an aggregate: the columnar scan would take a
            // count and the planner's smallest-label seed would never run. The
            // bare `WITH t` keeps the projection scan off it too (rev 60).
            match run("MATCH (t:BX:BXtra) RETURN count(t) AS c") {
                Ok(r) => {
                    if r.rows != vec![vec![Value::Int(2)]] {
                        violations.push(format!("two-label seed count wrong: {:?}", r.rows));
                    }
                }
                Err(e) => violations.push(format!("two-label seed failed: {e:?}")),
            }
            match run("MATCH (t:BX:BXtra) WITH t RETURN t.i ORDER BY t.i") {
                Ok(r) => {
                    if r.rows != vec![vec![Value::Int(900)], vec![Value::Int(901)]] {
                        violations.push(format!("two-label seed projection wrong: {:?}", r.rows));
                    }
                }
                Err(e) => violations.push(format!("two-label seed projection failed: {e:?}")),
            }
            let _ = run("MATCH (a:BX {i: 900}), (b:BX {i: 901}) CREATE (a)-[:BR]->(b)");
            // The WHERE keeps this off the hop-count fast path (which the
            // coverage floor proved was swallowing the sweep's only
            // Seed::Rels statement) — the rel-driven scan itself must run.
            match run("MATCH ()-[r:BR]->() WHERE true RETURN count(r) AS c") {
                Ok(r) => {
                    if r.rows != vec![vec![Value::Int(1)]] {
                        violations.push(format!("rel-driven count wrong: {:?}", r.rows));
                    }
                }
                Err(e) => violations.push(format!("rel-driven seed failed: {e:?}")),
            }
            // A bounded `*1..2` whose end node the breaker consumes DISTINCT-only
            // runs as a frontier BFS; over the single BR edge it reaches 901 once.
            match run("MATCH (a:BX {i: 900})-[:BR*1..2]->(b:BX) WITH DISTINCT b RETURN b.i AS i") {
                Ok(r) => {
                    if r.rows != vec![vec![Value::Int(901)]] {
                        violations.push(format!("frontier BFS wrong: {:?}", r.rows));
                    }
                }
                Err(e) => violations.push(format!("frontier BFS failed: {e:?}")),
            }
            // The index seed answers a point lookup identically.
            match run("MATCH (q:BX {i: 900}) RETURN count(q) AS c") {
                Ok(r) => {
                    if r.rows != vec![vec![Value::Int(1)]] {
                        violations.push(format!("index seed count wrong: {:?}", r.rows));
                    }
                }
                Err(e) => violations.push(format!("index seed failed: {e:?}")),
            }
            // Pushed conjuncts prune the cartesian without changing it.
            match run("MATCH (a:BX), (b:BX) WHERE a.i = 900 AND b.i = 901 RETURN count(*) AS c") {
                Ok(r) => {
                    if r.rows != vec![vec![Value::Int(1)]] {
                        violations.push(format!("pushed conjunct count wrong: {:?}", r.rows));
                    }
                }
                Err(e) => violations.push(format!("pushed conjunct failed: {e:?}")),
            }
            // Top-k pushdown pages identically to the full sort.
            match run("MATCH (t:BX) WITH t RETURN t.i AS i ORDER BY i LIMIT 1") {
                Ok(r) => {
                    if r.rows.len() != 1 {
                        violations.push(format!("top-k row count wrong: {:?}", r.rows.len()));
                    }
                }
                Err(e) => violations.push(format!("top-k failed: {e:?}")),
            }
            // The clause-scan memo, its equality index, and the bound-bound
            // exists probe: a cartesian OPTIONAL MATCH with a correlated string
            // equality over several outer rows fires all three, and the answer
            // is small enough to assert exactly.
            {
                for (i, k) in [("x", "K1"), ("y", "K2"), ("z", "K1")] {
                    let _ = run(&format!("CREATE (:BMC {{i: '{i}', k: '{k}'}})"));
                }
                for k in ["K1", "K1", "K3"] {
                    let _ = run(&format!("CREATE (:BMS {{k: '{k}'}})"));
                }
                match run(
                    "MATCH (c:BMC) OPTIONAL MATCH (s:BMS) WHERE s.k = c.k RETURN c.i, count(s) ORDER BY c.i",
                ) {
                    Ok(res) => {
                        let want = vec![
                            vec![Value::Str("x".into()), Value::Int(2)],
                            vec![Value::Str("y".into()), Value::Int(0)],
                            vec![Value::Str("z".into()), Value::Int(2)],
                        ];
                        if res.rows != want {
                            violations.push(format!(
                                "memoised cartesian answered {:?}, wanted {:?}",
                                res.rows, want
                            ));
                        }
                    }
                    Err(e) => violations.push(format!("memoised cartesian refused: {e:?}")),
                }
                let _ = run("MATCH (a:BMC {i: 'x'}), (b:BMS {k: 'K3'}) CREATE (a)-[:BML]->(b)");
                // Anonymous-hop expansion reads key bytes only; first with the
                // table budget at zero (the decline path), then with a table.
                g.set_adj_table_max_entries(0);
                for pass in 0..2 {
                    match run("MATCH (a:BMC {i: 'x'})-[:BML]->(b) RETURN b.k") {
                        Ok(res) => {
                            if res.rows != vec![vec![Value::Str("K3".into())]] {
                                violations.push(format!(
                                    "slim expansion (pass {pass}) answered {:?}",
                                    res.rows
                                ));
                            }
                        }
                        Err(e) => violations.push(format!("slim expansion refused: {e:?}")),
                    }
                    g.set_adj_table_max_entries(1 << 20);
                }
                // The relationship columnar scan: declined by the entry budget
                // first, then run — each vs the general path, with a type(r)
                // key so the token binding is exercised per seed.
                // On a fresh node: the degree line below counts BMC 'x'.
                let _ = run(
                    "CREATE (z:BRZ)-[:BRS {w: 1, s: 'p'}]->(z), (z)-[:BRS {w: 2}]->(z), (z)-[:BRT {w: 3, s: 'q'}]->(z)",
                );
                g.set_adj_table_max_entries(0);
                for pass in 0..2 {
                    let fast = run(
                        "MATCH ()-[r:BRS|BRT]->() WHERE coalesce(r.s, 'n') <> 'q' RETURN type(r) AS t, count(r) AS c, sum(r.w) AS w ORDER BY t",
                    );
                    let slow = run(
                        "MATCH ()-[r:BRS|BRT]->() WITH r WHERE coalesce(r.s, 'n') <> 'q' RETURN type(r) AS t, count(r) AS c, sum(r.w) AS w ORDER BY t",
                    );
                    match (fast, slow) {
                        (Ok(a), Ok(b)) => {
                            if a.rows != b.rows {
                                violations.push(format!(
                                    "rel scan (pass {pass}) {:?} vs general {:?}",
                                    a.rows, b.rows
                                ));
                            }
                        }
                        (a, b) => violations
                            .push(format!("rel scan refused (pass {pass}): {a:?} / {b:?}")),
                    }
                    g.set_adj_table_max_entries(1 << 20);
                }
                // Constant-count stages: a hop count and a predicated label
                // count with carried variables, at a WITH and at the RETURN,
                // each vs the general path (a carried-variable predicate).
                for (fast_q, slow_q) in [
                    (
                        "MATCH (t:BMC) WITH count(t) AS a MATCH (:BMC)-[r:BML]->(:BMS) RETURN a, count(r) AS e",
                        "MATCH (t:BMC) WITH count(t) AS a MATCH (:BMC)-[r:BML]->(:BMS) WHERE a IS NOT NULL RETURN a, count(r) AS e",
                    ),
                    (
                        "MATCH (t:BMC) WITH count(t) AS a OPTIONAL MATCH (z:BMS {k: 'K3'}) WITH a, count(z) AS n MATCH (y:BMS) WHERE y.k <> 'K3' RETURN a, n, count(y) AS m",
                        "MATCH (t:BMC) WITH count(t) AS a OPTIONAL MATCH (z:BMS {k: 'K3'}) WHERE a IS NOT NULL WITH a, count(z) AS n MATCH (y:BMS) WHERE y.k <> 'K3' AND n IS NOT NULL RETURN a, n, count(y) AS m",
                    ),
                ] {
                    match (run(fast_q), run(slow_q)) {
                        (Ok(x), Ok(y)) => {
                            if x.rows != y.rows {
                                violations.push(format!(
                                    "constant-count stage {:?} vs general {:?}: {fast_q}",
                                    x.rows, y.rows
                                ));
                            }
                        }
                        (x, y) => violations.push(format!(
                            "constant-count stage refused: {x:?} / {y:?}: {fast_q}"
                        )),
                    }
                }
                // The projection scan with late materialisation, over nodes
                // (a bare `n` on the page) and over relationships, each vs
                // the general path, per seed.
                for (fast_q, slow_q) in [
                    (
                        "MATCH (n:BX) WHERE n.i >= 2 RETURN n.i AS i, n ORDER BY i DESC LIMIT 2",
                        "MATCH (n:BX) WITH n WHERE n.i >= 2 RETURN n.i AS i, n ORDER BY i DESC LIMIT 2",
                    ),
                    (
                        "MATCH ()-[r:BRS|BRT]->() RETURN r.w AS w, type(r) AS t ORDER BY w",
                        "MATCH ()-[r:BRS|BRT]->() WITH r RETURN r.w AS w, type(r) AS t ORDER BY w",
                    ),
                ] {
                    match (run(fast_q), run(slow_q)) {
                        (Ok(x), Ok(y)) => {
                            if x.rows != y.rows {
                                violations.push(format!(
                                    "projection scan {:?} vs general {:?}: {fast_q}",
                                    x.rows, y.rows
                                ));
                            }
                        }
                        (x, y) => violations
                            .push(format!("projection scan refused: {x:?} / {y:?}: {fast_q}")),
                    }
                }
                // A column-filtered seed for a two-clause stage, vs the general
                // seed (a conjunct the rewrite declines), per seed.
                match (
                    run(
                        "MATCH (n:BX) WHERE n.i >= 2 OPTIONAL MATCH (m:BX {i: n.i}) RETURN n.i AS a, m.i AS b ORDER BY a",
                    ),
                    run(
                        "MATCH (n:BX) WHERE n.i >= 2 OR id(n) < 0 OPTIONAL MATCH (m:BX {i: n.i}) RETURN n.i AS a, m.i AS b ORDER BY a",
                    ),
                ) {
                    (Ok(x), Ok(y)) => {
                        if x.rows != y.rows {
                            violations.push(format!(
                                "column-filtered seed {:?} vs general {:?}",
                                x.rows, y.rows
                            ));
                        }
                    }
                    (x, y) => {
                        violations.push(format!("column-filtered seed refused: {x:?} / {y:?}"))
                    }
                }
                // The columnar stage producer: a degree chain at a WITH and at a
                // RETURN, vs the general path under the kill switch, per seed.
                for q in [
                    "MATCH (n:BX) WITH n, count { (n)--() } AS d WITH d ORDER BY d WITH collect(d) AS ds RETURN size(ds) AS n, ds[size(ds) - 1] AS max",
                    "MATCH (n:BX) WITH n.i AS i, count { (n)-[:BXR]->() } AS d RETURN i, d ORDER BY d DESC, i LIMIT 3",
                ] {
                    let fast = run(q);
                    g.set_columnar_scans(false);
                    let slow = run(q);
                    g.set_columnar_scans(true);
                    match (fast, slow) {
                        (Ok(x), Ok(y)) => {
                            if x.rows != y.rows {
                                violations.push(format!(
                                    "columnar stage {:?} vs general {:?}: {q}",
                                    x.rows, y.rows
                                ));
                            }
                        }
                        (x, y) => {
                            violations.push(format!("columnar stage refused: {x:?} / {y:?}: {q}"))
                        }
                    }
                }
                // Hop counts from the tables (one end free: degree sums; both
                // ends: the adjacency walk; over budget: the per-node walk),
                // and a DISTINCT projection — each vs the general path under
                // the switch, per seed.
                for (q, budget) in [
                    (
                        "MATCH (a:BMC)-[r:BML]->() RETURN count(r) AS c",
                        1usize << 20,
                    ),
                    ("MATCH (:BMC)-[r:BML]->(:BMS) RETURN count(r) AS c", 1 << 20),
                    ("MATCH (:BMC)-[r:BML]->(:BMS) RETURN count(r) AS c", 0),
                    (
                        "MATCH (n:BX) RETURN DISTINCT n.i % 2 AS p ORDER BY p",
                        1 << 20,
                    ),
                    (
                        "MATCH (n:BX) WHERE n.i >= 2 RETURN DISTINCT n LIMIT 2",
                        1 << 20,
                    ),
                ] {
                    let _ = run("CREATE (:BHC)"); // a fresh epoch: no cached tables
                    g.set_adj_table_max_entries(budget);
                    let fast = run(q);
                    g.set_columnar_scans(false);
                    let slow = run(q);
                    g.set_columnar_scans(true);
                    g.set_adj_table_max_entries(1 << 20);
                    match (fast, slow) {
                        (Ok(x), Ok(y)) => {
                            if x.rows != y.rows {
                                violations.push(format!(
                                    "table hop count / distinct {:?} vs general {:?}: {q}",
                                    x.rows, y.rows
                                ));
                            }
                        }
                        (x, y) => violations.push(format!(
                            "table hop count / distinct refused: {x:?} / {y:?}: {q}"
                        )),
                    }
                }
                // EXISTS { MATCH … } / COUNT { MATCH … } need no RETURN, and an
                // outer property read inside the body sees the full node.
                match run(
                    "MATCH (a:BMC {i: 'x'}) RETURN EXISTS { MATCH (a)-[:BML]->() WHERE a.i IS NOT NULL } AS e, COUNT { MATCH (a)-[:BML]->(:BMS) } AS c",
                ) {
                    Ok(r) => {
                        if r.rows != vec![vec![Value::Bool(true), Value::Int(1)]] {
                            violations.push(format!(
                                "subquery body without RETURN answered {:?}",
                                r.rows
                            ));
                        }
                    }
                    Err(e) => {
                        violations.push(format!("subquery body without RETURN refused: {e:?}"))
                    }
                }
                // A body that is MORE than one plain MATCH (a trailing WITH) is
                // not pattern-shaped: it still concludes with a synthesised
                // RETURN through the interpreter — the single-MATCH bodies
                // above lift to the pattern probe since v92 and no longer
                // reach that path, so this keeps the state on the floor.
                match run(
                    "MATCH (a:BMC {i: 'x'}) RETURN EXISTS { MATCH (a)-[:BML]->(m) WITH m WHERE m IS NOT NULL } AS e, COUNT { MATCH (a)-[:BML]->(m:BMS) WITH m } AS c",
                ) {
                    Ok(r) => {
                        if r.rows != vec![vec![Value::Bool(true), Value::Int(1)]] {
                            violations.push(format!(
                                "multi-clause subquery body without RETURN answered {:?}",
                                r.rows
                            ));
                        }
                    }
                    Err(e) => violations.push(format!(
                        "multi-clause subquery body without RETURN refused: {e:?}"
                    )),
                }
                // The hop-bearing aggregate scan vs the general path under the
                // switch, per seed: end labels filter by membership, end and
                // relationship properties from columns.
                // Two ends 70 ids apart with the wide `i` column between them:
                // an unlabelled end's budget is its distinct ids, so the hop
                // scan declines its end column here.
                let wide_hop = (2..=70)
                    .map(|i| format!("(:BHW {{i: {i}}})"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = run(&format!(
                    "CREATE (x:BHX {{i: 1, k: 1}}), {wide_hop}, (y:BHX {{i: 71, k: 2}}) WITH x, y CREATE (x)-[:BNX]->(y), (y)-[:BNX]->(x)"
                ));
                for q in [
                    "MATCH (a:BMC)-[r:BML]->(b:BMS) WHERE a.i IS NOT NULL RETURN a.i AS i, b.k AS k, count(r) AS c ORDER BY i, k",
                    "MATCH (a)-[r:BRS|BRT]->(b:BRZ) RETURN type(r) AS t, sum(r.w) AS w ORDER BY t",
                    // Unlabelled ends 70 ids apart across the wide `i` column:
                    // the hop scan declines its end column and the general
                    // path answers.
                    "MATCH (a)-[r:BNX]->(b) WHERE a.i IS NOT NULL RETURN b.i AS k, count(r) AS c ORDER BY k",
                ] {
                    let fast = run(q);
                    g.set_columnar_scans(false);
                    let slow = run(q);
                    g.set_columnar_scans(true);
                    match (fast, slow) {
                        (Ok(x), Ok(y)) => {
                            if x.rows != y.rows {
                                violations.push(format!(
                                    "hop scan {:?} vs general {:?}: {q}",
                                    x.rows, y.rows
                                ));
                            }
                        }
                        (x, y) => violations.push(format!("hop scan refused: {x:?} / {y:?}: {q}")),
                    }
                }
                // UNWIND steps and an aggregating breaker in the columnar stage,
                // vs the general path under the switch, per seed.
                for q in [
                    "MATCH (n:BX) UNWIND [n.i, n.i * 10, null] AS v WITH v WHERE v IS NOT NULL RETURN v ORDER BY v",
                    "MATCH (n:BX) UNWIND [1, 2] AS k WITH n.i % 2 AS p, k WITH p, sum(k) AS s, count(*) AS c ORDER BY p RETURN p, s, c",
                ] {
                    let fast = run(q);
                    g.set_columnar_scans(false);
                    let slow = run(q);
                    g.set_columnar_scans(true);
                    match (fast, slow) {
                        (Ok(x), Ok(y)) => {
                            if x.rows != y.rows {
                                violations.push(format!(
                                    "unwind/fold stage {:?} vs general {:?}: {q}",
                                    x.rows, y.rows
                                ));
                            }
                        }
                        (x, y) => violations
                            .push(format!("unwind/fold stage refused: {x:?} / {y:?}: {q}")),
                    }
                }
                // A date-only string is midnight for datetime(), per seed.
                match run(
                    "RETURN datetime('2015-07-21') = datetime('2015-07-21T00:00:00Z') AS same",
                ) {
                    Ok(r) => {
                        if r.rows != vec![vec![Value::Bool(true)]] {
                            violations.push(format!("date-only datetime answered {:?}", r.rows));
                        }
                    }
                    Err(e) => violations.push(format!("date-only datetime refused: {e:?}")),
                }
                // Selective projection: the predicate reads the narrow `k`
                // column; the two BHX survivors sit 70 ids apart across the
                // wide `i` column, so the items come from projected gets; vs
                // the general path, per seed.
                match (
                    run("MATCH (n:BHX) WHERE n.k > 0 RETURN n.i AS i ORDER BY i"),
                    {
                        g.set_columnar_scans(false);
                        let r = run("MATCH (n:BHX) WHERE n.k > 0 RETURN n.i AS i ORDER BY i");
                        g.set_columnar_scans(true);
                        r
                    },
                ) {
                    (Ok(x), Ok(y)) => {
                        if x.rows != y.rows {
                            violations.push(format!(
                                "selective projection {:?} vs general {:?}",
                                x.rows, y.rows
                            ));
                        }
                    }
                    (x, y) => {
                        violations.push(format!("selective projection refused: {x:?} / {y:?}"))
                    }
                }
                // Selective projection over a CONTIGUOUS survivor span: the
                // predicate reads `p`, the items read `q` (a column the
                // predicate never touches), and the two survivors of three sit
                // side by side, so the items' walk runs over the survivors.
                let _ =
                    run("CREATE (:BSV {p: 1, q: 10}), (:BSV {p: 2, q: 20}), (:BSV {p: 3, q: 30})");
                match (
                    run("MATCH (n:BSV) WHERE n.p > 1 RETURN n.q AS q ORDER BY q"),
                    {
                        g.set_columnar_scans(false);
                        let r = run("MATCH (n:BSV) WHERE n.p > 1 RETURN n.q AS q ORDER BY q");
                        g.set_columnar_scans(true);
                        r
                    },
                ) {
                    (Ok(x), Ok(y)) => {
                        if x.rows != y.rows {
                            violations.push(format!(
                                "selective projection (span) {:?} vs general {:?}",
                                x.rows, y.rows
                            ));
                        }
                    }
                    (x, y) => violations.push(format!(
                        "selective projection (span) refused: {x:?} / {y:?}"
                    )),
                }
                // Property-index SEEK coverage: a label past the seek's
                // min-size floor with a selective value, so the seek fires on
                // all three paths (stage, columnar projection, columnar
                // aggregate) and is checked against the forced scan. Gated to
                // one seed - 520 creates are not worth repeating, and the
                // floor only needs each event once.
                if seed == 1 {
                    for i in 0..520u32 {
                        let kind = if i % 52 == 0 { "rare" } else { "common" };
                        let _ = run(&format!(
                            "CREATE (:SEEK {{i: {i}, kind: '{kind}', x: {}}})",
                            i % 7
                        ));
                    }
                    // 10 rare of 520: 10*16 < 520, so the seek is taken.
                    for q in [
                        "MATCH (n:SEEK) WHERE n.kind = 'rare' WITH n ORDER BY n.i RETURN n.i AS i",
                        "MATCH (n:SEEK) WHERE n.kind = 'rare' RETURN n.x AS x ORDER BY x",
                        "MATCH (n:SEEK) WHERE n.kind = 'rare' RETURN count(n) AS c",
                    ] {
                        let fast = run(q);
                        g.set_property_seek(false);
                        let slow = run(q);
                        g.set_property_seek(true);
                        match (fast, slow) {
                            (Ok(x), Ok(y)) => {
                                if x.rows != y.rows {
                                    violations.push(format!(
                                        "property seek {:?} vs scan {:?}: {q}",
                                        x.rows, y.rows
                                    ));
                                }
                            }
                            (x, y) => violations
                                .push(format!("property seek refused: {x:?} / {y:?}: {q}")),
                        }
                    }
                }
                // The general path's per-id seed over a minority label answers
                // identically to the columnar scan (the columnar paths are
                // switched off for it).
                g.set_columnar_scans(false);
                match run("MATCH (c:BMC) RETURN c.i ORDER BY c.i") {
                    Ok(res) => {
                        let want = vec![
                            vec![Value::Str("x".into())],
                            vec![Value::Str("y".into())],
                            vec![Value::Str("z".into())],
                        ];
                        if res.rows != want {
                            violations.push(format!("share-gated scan answered {:?}", res.rows));
                        }
                    }
                    Err(e) => violations.push(format!("share-gated scan refused: {e:?}")),
                }
                g.set_columnar_scans(true);
                // A dead projection: c is carried by the WITH and never read.
                // A multi-label count through the intersection vs the general path.
                let _ = run("CREATE (:BML1:BML2 {i: 'w'}), (:BML1 {i: 'v'}), (:BML2 {i: 'u'})");
                let fast = run("MATCH (n:BML1:BML2) RETURN count(n)");
                let slow = run("MATCH (n:BML1:BML2) WHERE true RETURN count(n)");
                match (fast, slow) {
                    (Ok(a), Ok(b)) => {
                        if a.rows != b.rows {
                            violations.push(format!(
                                "multi-label count {:?} vs walk {:?}",
                                a.rows, b.rows
                            ));
                        }
                    }
                    (a, b) => violations.push(format!("multi-label count refused: {a:?} / {b:?}")),
                }
                // The columnar aggregate scan vs the general path, per seed.
                let fast = run("MATCH (n:BX) WHERE n.i >= 2 RETURN count(*), sum(n.i), min(n.i)");
                let slow =
                    run("MATCH (n:BX) WITH n WHERE n.i >= 2 RETURN count(*), sum(n.i), min(n.i)");
                match (fast, slow) {
                    (Ok(a), Ok(b)) => {
                        if a.rows != b.rows {
                            violations.push(format!(
                                "columnar scan {:?} vs general {:?}",
                                a.rows, b.rows
                            ));
                        }
                    }
                    (a, b) => violations.push(format!("columnar scan refused: {a:?} / {b:?}")),
                }
                // The columnar scan with a lifted exists probe, and a bare-count
                // stage chain, each vs the general path, per seed.
                let _ = run(
                    "CREATE (:BEX {i: 1})-[:BER]->(:BEY {i: 1}), (:BEX {i: 2})-[:BER]->(:BEZ {i: 2}), (:BEX {i: 3})",
                );
                let fast = run(
                    "MATCH (n:BEX) WITH count(n) AS t, count(CASE WHEN exists((n)-[:BER]->(:BEY)) THEN 1 END) AS w RETURN t, w",
                );
                let slow = run(
                    "MATCH (n:BEX) WITH n WITH count(n) AS t, count(CASE WHEN exists((n)-[:BER]->(:BEY)) THEN 1 END) AS w RETURN t, w",
                );
                match (fast, slow) {
                    (Ok(a), Ok(b)) => {
                        if a.rows != b.rows {
                            violations.push(format!(
                                "lifted-probe scan {:?} vs general {:?}",
                                a.rows, b.rows
                            ));
                        }
                    }
                    (a, b) => violations.push(format!("lifted-probe scan refused: {a:?} / {b:?}")),
                }
                let fast = run(
                    "MATCH (s:BEX) WITH count(s) AS a OPTIONAL MATCH (d:BEY) WITH a, count(d) AS b OPTIONAL MATCH (z:BEZ) WITH a, b, count(*) AS c RETURN a, b, c",
                );
                let slow = run(
                    "MATCH (s:BEX) WHERE true WITH count(s) AS a OPTIONAL MATCH (d:BEY) WHERE true WITH a, count(d) AS b OPTIONAL MATCH (z:BEZ) WHERE true WITH a, b, count(*) AS c RETURN a, b, c",
                );
                match (fast, slow) {
                    (Ok(a), Ok(b)) => {
                        if a.rows != b.rows {
                            violations.push(format!(
                                "bare-count chain {:?} vs general {:?}",
                                a.rows, b.rows
                            ));
                        }
                    }
                    (a, b) => violations.push(format!("bare-count chain refused: {a:?} / {b:?}")),
                }
                // A narrow label beside a wide column: the columnar scan must
                // decline on its budget and the general path must answer the
                // same thing, per seed.
                // Two members 70 ids apart: a 71-entry span against a budget
                // of 4 x 2, so the column read aborts and the scan declines.
                // 69 wide rows clear COLUMNAR_MIN_ROWS, so the compacted
                // phase serves them from a block and aborts THERE.
                let wide = (2..=70)
                    .map(|i| format!("(:BWD {{i: {i}}})"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = run(&format!("CREATE (:BNR {{i: 1}}), {wide}, (:BNR {{i: 71}})"));
                // Once in row form, once over compacted column blocks: the
                // budget aborts in both walks.
                for phase in 0..2 {
                    if phase == 1 {
                        g.shared_store().seal();
                        g.shared_store().compact();
                    }
                    for (fast_q, slow_q) in [
                        (
                            "MATCH (n:BNR) WHERE n.i > 0 RETURN count(n), sum(n.i)",
                            "MATCH (n:BNR) WITH n WHERE n.i > 0 RETURN count(n), sum(n.i)",
                        ),
                        // Presence reads: within budget over the wide label
                        // (served from rows, then from blocks), declined on
                        // the budget over the narrow one.
                        (
                            "MATCH (n:BWD) WHERE n.i IS NOT NULL RETURN count(n)",
                            "MATCH (n:BWD) WITH n WHERE n.i IS NOT NULL RETURN count(n)",
                        ),
                        (
                            "MATCH (n:BNR) WHERE n.i IS NULL RETURN count(n)",
                            "MATCH (n:BNR) WITH n WHERE n.i IS NULL RETURN count(n)",
                        ),
                        // The label disjunction: BNR ∪ BWD, labels from
                        // membership.
                        (
                            "MATCH (m) WHERE (m:BNR OR (m:BWD AND m.i > 60)) AND m.i IS NOT NULL RETURN count(m)",
                            "MATCH (m) WITH m WHERE (m:BNR OR (m:BWD AND m.i > 60)) AND m.i IS NOT NULL RETURN count(m)",
                        ),
                    ] {
                        match (run(fast_q), run(slow_q)) {
                            (Ok(a), Ok(b)) => {
                                if a.rows != b.rows {
                                    violations.push(format!(
                                        "budget/presence scan {:?} vs general {:?} (phase {phase}): {fast_q}",
                                        a.rows, b.rows
                                    ));
                                }
                            }
                            (a, b) => violations.push(format!(
                                "budget/presence scan refused: {a:?} / {b:?} (phase {phase}): {fast_q}"
                            )),
                        }
                    }
                    // A bound-end hop: `(p)-[:WADES_IN]->(c)` with c bound and p
                    // unbound drives from c's incoming adjacency, not a scan of
                    // p; forced-scan and reversed agree, per seed.
                    let _ = run(
                        "CREATE (a:OWN {i: 1}), (b:OWN {i: 2}) WITH a, b CREATE (a)-[:WADES_IN]->(b)",
                    );
                    match (
                        run("MATCH (c:OWN {i: 2}) MATCH (p)-[:WADES_IN]->(c) RETURN p.i AS pi"),
                        {
                            g.set_hop_reversal(false);
                            let r =
                                run("MATCH (c:OWN {i: 2}) MATCH (p)-[:WADES_IN]->(c) RETURN p.i AS pi");
                            g.set_hop_reversal(true);
                            r
                        },
                    ) {
                        (Ok(a), Ok(b)) => {
                            if a.rows != b.rows {
                                violations.push(format!(
                                    "bound-end hop {:?} vs scan {:?} (phase {phase})",
                                    a.rows, b.rows
                                ));
                            }
                        }
                        (a, b) => violations.push(format!(
                            "bound-end hop refused: {a:?} / {b:?} (phase {phase})"
                        )),
                    }
                    // The identity seek: `elementId(m) = e` with `e` carried in
                    // the row is ONE get, never a scan — vs the row's own value.
                    match (
                        run(
                            "MATCH (n:BWD) WHERE n.i = 30 WITH elementId(n) AS e MATCH (m) WHERE elementId(m) = e RETURN m.i AS i",
                        ),
                        run("MATCH (n:BWD) WHERE n.i = 30 RETURN n.i AS i"),
                    ) {
                        (Ok(a), Ok(b)) => {
                            if a.rows != b.rows {
                                violations.push(format!(
                                    "identity seek {:?} vs direct {:?} (phase {phase})",
                                    a.rows, b.rows
                                ));
                            }
                        }
                        (a, b) => violations.push(format!(
                            "identity seek refused: {a:?} / {b:?} (phase {phase})"
                        )),
                    }
                    // The list seek (ledger L-2348): `elementId(m) IN es` looks
                    // each id up, never a scan — vs the row's own value.
                    match (
                        run(
                            "MATCH (n:BWD) WHERE n.i = 30 WITH collect(elementId(n)) AS es MATCH (m) WHERE elementId(m) IN es RETURN m.i AS i",
                        ),
                        run("MATCH (n:BWD) WHERE n.i = 30 RETURN n.i AS i"),
                    ) {
                        (Ok(a), Ok(b)) => {
                            if a.rows != b.rows {
                                violations.push(format!(
                                    "list seek {:?} vs direct {:?} (phase {phase})",
                                    a.rows, b.rows
                                ));
                            }
                        }
                        (a, b) => violations.push(format!(
                            "list seek refused: {a:?} / {b:?} (phase {phase})"
                        )),
                    }
                    // A per-id projection of one BWD row — in the compacted
                    // phase a block row, read as its columns, never as the
                    // assembled record — against the columnar scan.
                    g.set_columnar_scans(false);
                    let per_id = run("MATCH (n:BWD) WHERE n.i = 30 RETURN n.i AS i, n.i + 1 AS j");
                    g.set_columnar_scans(true);
                    match (
                        run("MATCH (n:BWD) WHERE n.i = 30 RETURN n.i AS i, n.i + 1 AS j"),
                        per_id,
                    ) {
                        (Ok(a), Ok(b)) => {
                            if a.rows != b.rows || a.rows.len() != 1 {
                                violations.push(format!(
                                    "projected get {:?} vs scan {:?} (phase {phase})",
                                    b.rows, a.rows
                                ));
                            }
                        }
                        (a, b) => violations.push(format!(
                            "projected get refused: {a:?} / {b:?} (phase {phase})"
                        )),
                    }
                }
                // The count store vs the membership walk, per seed, after every
                // write this scenario made.
                for l in ["BX", "BY", "BMC", "BMS"] {
                    let walked = g.members(Some(l)).map(|m| m.len() as u64).unwrap_or(0);
                    if g.count_label_nodes(l) != walked {
                        violations.push(format!("count store disagrees with the walk on {l}"));
                    }
                }
                match run("MATCH (c:BMC) WITH c, c.i AS i WHERE id(c) >= 0 RETURN i ORDER BY i") {
                    Ok(res) => {
                        if res.rows.len() != 3 {
                            violations
                                .push(format!("dead-projection scan answered {:?}", res.rows));
                        }
                    }
                    Err(e) => violations.push(format!("dead-projection scan refused: {e:?}")),
                }
                match run("MATCH (c:BMC) WITH c RETURN c.i LIMIT 1") {
                    Ok(res) => {
                        if res.rows.len() != 1 {
                            violations
                                .push(format!("plain LIMIT answered {} rows", res.rows.len()));
                        }
                    }
                    Err(e) => violations.push(format!("plain LIMIT refused: {e:?}")),
                }
                match run("MATCH (a:BMC) RETURN a.i, exists((a)-[:BML]->(:BMS)) ORDER BY a.i") {
                    Ok(res) => {
                        let want = vec![
                            vec![Value::Str("x".into()), Value::Bool(true)],
                            vec![Value::Str("y".into()), Value::Bool(false)],
                            vec![Value::Str("z".into()), Value::Bool(false)],
                        ];
                        if res.rows != want {
                            violations.push(format!("labelled exists answered {:?}", res.rows));
                        }
                    }
                    Err(e) => violations.push(format!("labelled exists refused: {e:?}")),
                }
                match run("MATCH (a:BMC {i: 'x'}) WITH a RETURN count { (a)--() }") {
                    Ok(res) => {
                        if res.rows != vec![vec![Value::Int(1)]] {
                            violations.push(format!("degree fast path answered {:?}", res.rows));
                        }
                    }
                    Err(e) => violations.push(format!("degree count refused: {e:?}")),
                }
                match run(
                    "MATCH (a:BMC {i: 'x'}), (b:BMS {k: 'K3'}) RETURN exists((a)-[:BML]->(b)), exists((b)-[:BML]->(a))",
                ) {
                    Ok(res) => {
                        if res.rows != vec![vec![Value::Bool(true), Value::Bool(false)]] {
                            violations
                                .push(format!("bound-bound exists probe answered {:?}", res.rows));
                        }
                    }
                    Err(e) => violations.push(format!("exists probe refused: {e:?}")),
                }
            }

            let mut rng = Rng::new(seed ^ 0x6EA9);
            let v = (rng.below(1000) as i64) - 500;

            // Round trip a seeded value; MERGE fires its created event.
            if run(&format!("MERGE (n:S {{k: 1}}) ON CREATE SET n.v = {v}")).is_err() {
                violations.push("merge refused".into());
            }
            match run("MATCH (n:S {k: 1}) RETURN n.v") {
                Ok(r) if r.rows == vec![vec![Value::Int(v)]] => {}
                other => violations.push(format!("seeded value did not round trip: {other:?}")),
            }
            // A second MERGE must not duplicate.
            let _ = run("MERGE (n:S {k: 1})");
            match run("MATCH (n:S) RETURN count(*)") {
                Ok(r) if r.rows == vec![vec![Value::Int(1)]] => {}
                other => violations.push(format!("MERGE duplicated: {other:?}")),
            }
            // null SET removes (event), and IS NULL agrees.
            let _ = run("MATCH (n:S) SET n.v = null");
            match run("MATCH (n:S) RETURN n.v IS NULL") {
                Ok(r) if r.rows == vec![vec![Value::Bool(true)]] => {}
                other => violations.push(format!("null set did not remove: {other:?}")),
            }
            // A connected delete refuses (event).
            let _ = run("MATCH (n:S) CREATE (n)-[:R]->(:S2)");
            match run("MATCH (n:S) DELETE n") {
                Err(RunError::Graph(GraphError::StillConnected(_))) => {}
                other => violations.push(format!("connected delete did not refuse: {other:?}")),
            }
            // OPTIONAL MATCH produces the null row (event).
            match run("MATCH (n:S) OPTIONAL MATCH (n)-[:NOPE]->(m) RETURN m") {
                Ok(r) if r.rows == vec![vec![Value::Null]] => {}
                other => violations.push(format!("optional match broke: {other:?}")),
            }
            // A procedure refuses BY NAME (event). `db.labels` was the
            // example until R-5 taught the engine the connect-time
            // introspection procedures (`db.labels`, `db.relationshipTypes`,
            // `db.propertyKeys`, `dbms.components`) — R-5's gate ran the graph
            // suites and not this sweep, so the invariant went red on main
            // unnoticed. The known procedure is now asserted to ANSWER (its
            // own labels among the rows) and an unknown one to refuse.
            match run("CALL db.labels() YIELD label RETURN label") {
                Ok(r)
                    if r.rows
                        .iter()
                        .any(|row| row == &vec![Value::Str("S".into())]) => {}
                other => violations.push(format!(
                    "db.labels() did not list the seeded label: {other:?}"
                )),
            }
            match run("CALL db.noSuchProcedure() YIELD x RETURN x") {
                Err(RunError::NoProcedure(_)) => {}
                other => violations.push(format!("procedure did not refuse: {other:?}")),
            }
            // A unique constraint refuses a duplicate (event), and the
            // vector procedure skips a wrong-dimension row (event) while
            // ranking a seeded query correctly.
            let _ = run("CREATE CONSTRAINT FOR (u:Uq) REQUIRE u.k IS UNIQUE");
            let _ = run("CREATE (:Uq {k: 1})");
            match run("CREATE (:Uq {k: 1})") {
                Err(RunError::Graph(GraphError::ConstraintViolation(_))) => {}
                other => violations.push(format!("a duplicate was not refused: {other:?}")),
            }
            let _ = run("CREATE VECTOR INDEX sv FOR (d:Vec) ON (d.v)");
            let (a, b) = (
                1.0 + (rng.below(50) as f64) / 100.0,
                (rng.below(100) as f64) / 100.0,
            );
            let _ = run(&format!("CREATE (:Vec {{n: 'hit', v: [{a}, {b}]}})"));
            let _ = run("CREATE (:Vec {n: 'threedee', v: [1.0, 0.0, 0.0]})");
            match run(&format!(
                "CALL db.index.vector.queryNodes('sv', 5, [{a}, {b}]) YIELD node, score RETURN node.n, score"
            )) {
                Ok(r)
                    if r.rows.len() == 1
                        && r.rows[0][0] == engram_cypher::Value::Str("hit".into()) =>
                {
                    if let engram_cypher::Value::Float(s) = r.rows[0][1] {
                        if (s - 1.0).abs() > 1e-9 {
                            violations.push(format!("self-cosine was {s}, not 1.0"));
                        }
                    }
                }
                other => violations.push(format!("vector query broke: {other:?}")),
            }
            // The ANN arm, crossed cheaply: three more eligible vectors and a
            // lowered crossover; both declared events fire, and the top hit
            // must STILL be the exact-match vector (ANN is not allowed to
            // change the answer here).
            for i in 0..3u64 {
                let x = 0.1 + (rng.below(100) as f64) / 200.0 + i as f64;
                let _ = run(&format!(
                    "CREATE (:Vec {{n: 'filler{i}', v: [{x:.3}, {:.3}]}})",
                    1.0 - x / 10.0
                ));
            }
            g.set_vector_exact_max(2);
            match run(&format!(
                "CALL db.index.vector.queryNodes('sv', 1, [{a}, {b}]) YIELD node RETURN node.n"
            )) {
                Ok(r) if r.rows == vec![vec![engram_cypher::Value::Str("hit".into())]] => {}
                other => violations.push(format!("the ANN arm changed the answer: {other:?}")),
            }
            g.set_vector_exact_max(2048);
            // Temporal: the 30-day-window idiom against the SEEDED clock, and
            // a calendar differential (add months, verify via components).
            let m_off = 1 + rng.below(11) as i64;
            match run(&format!(
                "RETURN (date('2020-01-15') + duration('P{m_off}M')).month"
            )) {
                Ok(r) if r.rows == vec![vec![Value::Int(1 + m_off)]] => {}
                other => violations.push(format!("month arithmetic broke: {other:?}")),
            }
            let _ = run("CREATE (:Tw {at: datetime('2000-01-01T00:00:00Z')})");
            match run("MATCH (t:Tw) WHERE t.at > datetime() - duration('P30D') RETURN count(*)") {
                Ok(r) if r.rows == vec![vec![Value::Int(0)]] => {}
                other => violations.push(format!("the 30-day window broke: {other:?}")),
            }

            // The crash window: node record written, membership not — the
            // torn state must be OBSERVABLE as record-without-membership.
            let cg = Graph::new(Store::new(), Realm(1), Namespace(1));
            let crashed =
                engram_observe::with_crash_at("graph.between_node_and_membership", || {
                    let _ = run_query(
                        &cg,
                        &parse_statement("CREATE (:Torn {x: 1})").expect("parses"),
                        Default::default(),
                    );
                });
            if crashed.is_ok() {
                violations.push("the graph crash point never fired".into());
            }
            match run_query(
                &cg,
                &parse_statement("MATCH (n:Torn) RETURN n").expect("parses"),
                Default::default(),
            ) {
                Ok(r) if r.rows.is_empty() => {}
                other => violations.push(format!("the torn node was label-visible: {other:?}")),
            }
        }

        // ── The declared-state scenario ─────────────────────────────────
        // Eight states the Graph declares (`sometimes!`) that the sections
        // above never reached: the first `cargo test --workspace` gate of the
        // engine programme (2026-09-02) found the coverage floor red on all
        // eight, unnoticed because earlier gates ran a crate subset. Each is
        // reached the way its emitter documents, with the answer asserted as
        // well as the event — a state reached with a wrong answer is worse
        // than one never reached.
        {
            use engram_cypher::{Value, parse_any};
            use engram_graph::{Graph, RunError, run_stmt};
            let mk = || {
                let g = Graph::new(Store::new(), Realm(1), Namespace(1));
                g.set_wall_ms(1_600_000_000_000 + (seed as i64) * 86_400_000);
                g
            };
            let run_on = |g: &Graph, src: &str| -> Result<engram_graph::QueryResult, RunError> {
                run_stmt(
                    g,
                    &parse_any(src).expect("declared-state statements parse"),
                    Default::default(),
                )
            };
            let count_of = |g: &Graph, src: &str| -> Option<i64> {
                match run_on(g, src) {
                    Ok(r) => match r.rows.first().and_then(|row| row.first()) {
                        Some(Value::Int(n)) => Some(*n),
                        _ => None,
                    },
                    Err(_) => None,
                }
            };

            // (1) + (2) A multi-key pattern map SEEKS the declared index on
            // its first property, and DECLINES to the label scan when no
            // declared index covers one. Both answer the same rows.
            {
                let g = mk();
                let _ = run_on(&g, "CREATE INDEX mk_a FOR (n:MK) ON (n.a)");
                let mut rng = Rng::new(seed ^ 0x5EEC);
                let n = 4 + rng.below(6) as i64;
                for i in 0..n {
                    let _ = run_on(
                        &g,
                        &format!(
                            "CREATE (:MK {{a: {}, b: {i}}}), (:MQ {{x: {}, y: {i}}})",
                            i % 3,
                            i % 2
                        ),
                    );
                }
                // MERGE is the statement that matches through `match_path`
                // (a count is claimed by the pipeline first): a MERGE of a row
                // that exists must match it — and not create a second one.
                for (stmt, label, want) in [
                    ("MERGE (n:MK {a: 1, b: 1}) RETURN n.b", "MK", n),
                    ("MERGE (n:MQ {x: 0, y: 2}) RETURN n.y", "MQ", n),
                ] {
                    match run_on(&g, stmt) {
                        Ok(r) if r.rows.len() == 1 => {}
                        other => {
                            violations.push(format!("multi-key merge `{stmt}` answered {other:?}"))
                        }
                    }
                    match count_of(&g, &format!("MATCH (n:{label}) RETURN count(n)")) {
                        Some(c) if c == want => {}
                        other => violations.push(format!(
                            "multi-key merge changed :{label} to {other:?}, want {want}"
                        )),
                    }
                }
            }

            // (3) A labelled hop count with NO table of either kind falls back
            // to per-node probes, and answers what the tables answer.
            {
                let g = mk();
                g.set_degree_table_after(0);
                let mut rng = Rng::new(seed ^ 0x0F0B);
                let m = 3 + rng.below(5) as i64;
                for i in 0..m {
                    let _ = run_on(
                        &g,
                        &format!("CREATE (a:HA {{i: {i}}})-[:HR]->(:HB {{i: {i}}})"),
                    );
                }
                let _ = run_on(&g, "CREATE (:Tick)");
                g.set_degree_table_after(u64::MAX);
                g.set_adj_table_max_entries(0);
                let probed = count_of(&g, "MATCH (a:HA)-[:HR]->(b:HB) RETURN count(*) AS c");
                g.set_degree_table_after(0);
                g.set_adj_table_max_entries(1 << 20);
                let _ = run_on(&g, "CREATE (:Tick)");
                let tabled = count_of(&g, "MATCH (a:HA)-[:HR]->(b:HB) RETURN count(*) AS c");
                if probed != Some(m) || tabled != Some(m) {
                    violations.push(format!(
                        "hop count per-node probes {probed:?} vs tables {tabled:?}, want {m}"
                    ));
                }
            }

            // (4) A reader holding a STALE table it cannot repair, below the
            // probe admission, is kept off the full-span rebuild and served
            // from the span walk — the same truth.
            {
                let g = mk();
                g.set_degree_table_after(0);
                let mut rng = Rng::new(seed ^ 0xA11D);
                let m = 3 + rng.below(5) as i64;
                for i in 0..m {
                    let _ = run_on(
                        &g,
                        &format!("CREATE (a:KA {{i: {i}}})-[:KR]->(:KB {{i: {i}}})"),
                    );
                }
                // Build the table on a first read.
                let first = count_of(&g, "MATCH (a:KA)-[:KR]->(b:KB) RETURN count(*) AS c");
                // Then: no admission, no repair, no priced single-node decline.
                g.set_degree_table_after(u64::MAX);
                g.set_incremental_caches(false);
                g.set_single_node_stale_walk(false);
                let _ = run_on(&g, "MATCH (a:KA {i: 0}) CREATE (a)-[:KR]->(:KB {i: 99})");
                // A row-returning anchored read walks per node on the general
                // path — the reader that asks the stale table with admission
                // off; a count would be folded by the pipeline instead.
                let stale = match run_on(
                    &g,
                    "MATCH (a:KA {i: 0})-[:KR]->(b:KB) RETURN b.i ORDER BY b.i",
                ) {
                    Ok(r) => Some(r.rows.len() as i64),
                    Err(_) => None,
                };
                g.set_degree_table_after(0);
                g.set_incremental_caches(true);
                g.set_single_node_stale_walk(true);
                if first != Some(m) || stale != Some(2) {
                    violations.push(format!(
                        "kept-off reader answered {stale:?} rows after {first:?}, want 2"
                    ));
                }
            }

            // (5) An adjacency row whose relationship RECORD is gone — removed
            // through the raw store, as a torn write would leave it — is
            // skipped by DETACH DELETE rather than failing it.
            {
                let store = Store::new();
                let g = Graph::new(store.clone(), Realm(1), Namespace(1));
                let _ = run_on(
                    &g,
                    "CREATE (a:OA {i: 1})-[:OR]->(b:OB {i: 1}), (a)-[:OR]->(:OB {i: 2})",
                );
                let rid = match run_on(&g, "MATCH (:OA)-[r:OR]->(:OB {i: 2}) RETURN id(r)") {
                    Ok(r) => match r.rows.first().and_then(|row| row.first()) {
                        Some(Value::Int(id)) => Some(*id as u64),
                        _ => None,
                    },
                    Err(_) => None,
                };
                match rid {
                    Some(id) => {
                        let _ = store.delete(&g.rel_prefix_for_test(), &id.to_be_bytes());
                        match run_on(&g, "MATCH (a:OA) DETACH DELETE a") {
                            Ok(_) => {}
                            Err(e) => {
                                violations.push(format!("detach over an orphan row refused: {e:?}"))
                            }
                        }
                        match count_of(&g, "MATCH (a:OA) RETURN count(a)") {
                            Some(0) => {}
                            other => {
                                violations.push(format!("detached node still present: {other:?}"))
                            }
                        }
                    }
                    None => {
                        violations.push("orphan scenario could not read the relationship id".into())
                    }
                }
            }

            // (6) + (7) A derived sidecar written by a compaction is ADOPTED
            // and carried over the rows above its stamp, whether the store
            // holds them in its tail (ledger L-1973) or in a segment sealed
            // since, which the file does not name (ledger L-2208), or in the
            // output of a merge of the segments above its base (ledger
            // L-2143), and REFUSED once a full compaction has replaced the
            // base it names — and the graph answers as its rows do.
            {
                use engram_graph::compact_paged_emitting;
                let dir = std::env::temp_dir().join(format!(
                    "engram-sim-sidecar-{}-{}",
                    std::process::id(),
                    seed
                ));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).expect("scratch dir");
                let build = |store: &Store| -> std::sync::Arc<Graph> {
                    let g = std::sync::Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
                    g.set_degree_table_after(0);
                    for i in 0..12i64 {
                        let _ = run_on(&g, &format!("CREATE (:SP {{id: {i}}})"));
                        if i % 4 == 3 {
                            store.seal();
                        }
                    }
                    for i in 1..12i64 {
                        let _ = run_on(
                            &g,
                            &format!(
                                "MATCH (a:SP {{id: 0}}), (b:SP {{id: {i}}}) CREATE (a)-[:SR]->(b)"
                            ),
                        );
                    }
                    store.seal();
                    // Warm: the tables the sidecar will record.
                    let _ = count_of(&g, "MATCH (a:SP {id: 0})-[:SR]->(b) RETURN count(b)");
                    for i in 12..16i64 {
                        let _ = run_on(&g, &format!("CREATE (:SP {{id: {i}}})"));
                        let _ = run_on(
                            &g,
                            &format!(
                                "MATCH (a:SP {{id: 0}}), (b:SP {{id: {i}}}) CREATE (a)-[:SR]->(b)"
                            ),
                        );
                    }
                    store.seal();
                    g
                };
                let truth =
                    |g: &Graph| count_of(g, "MATCH (a:SP {id: 0})-[:SR]->(b) RETURN count(b)");
                for arm in ["moved", "newer", "folded", "merged"] {
                    let sub = dir.join(arm);
                    std::fs::create_dir_all(&sub).expect("scratch arm dir");
                    let store = Store::new();
                    let g = build(&store);
                    let want = truth(&g);
                    let paged = match store.into_paged(&sub, 8 << 20) {
                        Ok(c) => c,
                        Err(e) => {
                            violations.push(format!("sidecar {arm}: into_paged failed: {e:?}"));
                            continue;
                        }
                    };
                    let list = [std::sync::Arc::clone(&g)];
                    if let Err(e) = compact_paged_emitting(&list, &store, &sub, &paged) {
                        violations.push(format!("sidecar {arm}: compaction failed: {e:?}"));
                        continue;
                    }
                    // A relationship from the node the truth counts from, so
                    // a base not carried over it answers short.
                    let g0 = Graph::new(store.clone(), Realm(1), Namespace(1));
                    let _ = run_on(&g0, "MATCH (a:SP {id: 0}) CREATE (a)-[:SR]->(:SP {id: 900})");
                    if arm != "newer" {
                        store.seal(); // the sealed set's identity changes
                    } // "newer": the write stays in the tail, above the stamp
                    if arm == "folded" {
                        // A full compaction of the set as it stands now: the
                        // base the file names is replaced.
                        let folded = store
                            .spill_sealed_into_reporting(&sub, &paged)
                            .and_then(|_| store.compact_paged_to_dir(&sub, &paged));
                        if let Err(e) = folded {
                            violations.push(format!("sidecar {arm}: the fold failed: {e:?}"));
                            continue;
                        }
                    }
                    let mut added = 1;
                    if arm == "merged" {
                        // A second segment sealed above the base, and the
                        // two merged alone: the base the file names stands
                        // under their output, which the file does not name.
                        let merged = store.spill_sealed_into_reporting(&sub, &paged).and_then(|_| {
                            let _ = run_on(&g0, "MATCH (a:SP {id: 0}) CREATE (a)-[:SR]->(:SP {id: 901})");
                            added += 1;
                            store.seal();
                            store.spill_sealed_into_reporting(&sub, &paged)?;
                            store.compact_paged_young(&sub, &paged)
                        });
                        match merged {
                            Ok(Some(_)) => {}
                            Ok(None) => {
                                violations.push(format!("sidecar {arm}: two segments above the base were not merged"));
                                continue;
                            }
                            Err(e) => {
                                violations.push(format!("sidecar {arm}: the young merge failed: {e:?}"));
                                continue;
                            }
                        }
                    }
                    let want = want.map(|n| n + added);
                    let g1 = Graph::new(store.clone(), Realm(1), Namespace(1));
                    let adopted = g1.adopt_derived_sidecar(&sub);
                    if arm == "folded" && adopted != 0 {
                        violations.push(format!(
                            "sidecar {arm}: adopted {adopted} structure(s), must refuse"
                        ));
                    }
                    if arm != "folded" && adopted == 0 {
                        violations.push(format!(
                            "sidecar {arm}: adopted nothing, must carry the bases over what followed the file"
                        ));
                    }
                    let now = truth(&g1);
                    if now != want || want.is_none() {
                        violations.push(format!(
                            "sidecar {arm}: answered {now:?} after adopting {adopted}, want {want:?}"
                        ));
                    }
                }
                let _ = std::fs::remove_dir_all(&dir);
            }

            // (8) MERGE loses a create race — another writer's commit lands in
            // the window between its empty match and its create — and
            // CONVERGES on that writer's node instead of surfacing the
            // uniqueness violation.
            {
                let g = std::sync::Arc::new(mk());
                let _ = run_on(
                    &g,
                    "CREATE CONSTRAINT rm_u FOR (n:RM) REQUIRE n.u IS UNIQUE",
                );
                let mut rng = Rng::new(seed ^ 0x9ACE);
                let u = rng.below(1000) as i64;
                let hook: engram_graph::MergeRaceHook = std::sync::Arc::new(move |g: &Graph| {
                    let mut p = std::collections::BTreeMap::new();
                    p.insert("u".to_string(), Value::Int(u));
                    let _ = g.create_node(&["RM".to_string()], &p);
                });
                g.set_merge_race_hook_for_test(Some(hook));
                match run_on(&g, &format!("MERGE (n:RM {{u: {u}}}) RETURN n.u")) {
                    Ok(r) if r.rows == vec![vec![Value::Int(u)]] => {}
                    other => violations.push(format!(
                        "merge did not converge on the racer's node: {other:?}"
                    )),
                }
                match count_of(&g, "MATCH (n:RM) RETURN count(n)") {
                    Some(1) => {}
                    other => violations.push(format!("merge race left {other:?} nodes, want 1")),
                }
                g.set_merge_race_hook_for_test(None);
            }
        }

        // ── The replication scenario ────────────────────────────────────
        // A seeded primary shipped to a replica in seeded chunks with an
        // overlap, reads compared key by key; a tamper, a gap, and restore
        // verification — every declared replica event, per seed — plus a
        // PITR differential against get_at.
        {
            use engram_store::{
                Replica, RestoreVerdict, recover_to, replica::ApplyError, verify_restore,
            };
            let mut rng = Rng::new(seed ^ 0x8E9);
            let n = 5 + rng.below(8) as u8;
            let rp = prefix(1, Kind::NODE);
            let rprimary = Store::new();
            for i in 0..n {
                let _ = rprimary.put(&rp, &[i], StoredValue::Plain(vec![i, seed as u8]));
            }
            let entries = rprimary.log_tail(0);

            let mut replica = Replica::new();
            let cut = 2 + (rng.below(u64::from(n) - 2)) as usize;
            let overlap = 1 + (rng.below(cut as u64 - 1)) as usize;
            if replica.apply(&entries[0..cut]).is_err() {
                violations.push("replica refused the first chunk".into());
            }
            match replica.apply(&entries[cut - overlap..]) {
                Ok(r) if r.skipped == overlap => {}
                other => violations.push(format!("the overlap did not skip cleanly: {other:?}")),
            }
            for i in 0..n {
                if replica.store().get(&rp, &[i]) != rprimary.get(&rp, &[i]) {
                    violations.push(format!("replica diverged on key {i}"));
                }
            }
            // A gap refuses.
            let mut gapped = Replica::new();
            let _ = gapped.apply(&entries[0..1]);
            if !matches!(gapped.apply(&entries[2..]), Err(ApplyError::Gap { .. })) {
                violations.push("a gap did not refuse".into());
            }
            // A tamper refuses at its seq.
            let mut tampered = entries.clone();
            let victim = (rng.below(u64::from(n))) as usize;
            tampered[victim].payload[0] ^= 1;
            let mut tr = Replica::new();
            match tr.apply(&tampered) {
                Err(ApplyError::ChainMismatch { seq }) if seq == victim as u64 => {}
                other => violations.push(format!("tamper not refused at {victim}: {other:?}")),
            }
            // Restore: faithful verifies; a tampered source refuses.
            match Store::recover(&entries) {
                Ok(restored) => {
                    if !matches!(
                        verify_restore(&entries, &restored),
                        RestoreVerdict::Faithful { .. }
                    ) {
                        violations.push("a faithful restore did not verify".into());
                    }
                }
                Err(e) => violations.push(format!("restore failed: {e:?}")),
            }
            if !matches!(
                verify_restore(&tampered, replica.store()),
                RestoreVerdict::SourceBroken { .. }
            ) {
                violations.push("a tampered source verified".into());
            }
            // PITR differential: the recovered state at ts equals get_at.
            let mid_ts = 1 + rng.below(u64::from(n));
            match recover_to(&entries, mid_ts) {
                Ok(pitr) => {
                    for i in 0..n {
                        if pitr.get(&rp, &[i]) != rprimary.get_at(&rp, &[i], mid_ts) {
                            violations.push(format!(
                                "PITR diverged from get_at on key {i} at ts {mid_ts}"
                            ));
                        }
                    }
                }
                Err(e) => violations.push(format!("PITR failed: {e:?}")),
            }
        }

        // ── The wire scenario ───────────────────────────────────────────
        // A whole Bolt session per seed — the real driver's handshake bytes,
        // a seeded round trip, and every declared wire event.
        {
            use engram_bolt::{BoltServer, Decoder, Pack, WireError};
            use engram_cypher::Value;
            use engram_graph::Graph;
            let mut rng = Rng::new(seed ^ 0xB017);

            // The non-Bolt preamble refusal.
            let mut bad = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
            if !matches!(
                bad.feed(b"GET / HTTP/1.1\r\n\r\n"),
                Err(WireError::NotBolt { .. })
            ) {
                violations.push("an HTTP preamble was not refused".into());
            }

            // The three handshake shapes a server meets, so every declared
            // negotiation event fires each seed: a manifest VERSION we do not
            // speak (v2) passed over in favour of the legacy range behind it;
            // a manifest exchange whose client picks a version that was never
            // offered (refused); and the real session's exchange below, which
            // picks a seeded member of the offer.
            {
                let mut v2 = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
                let unknown_manifest: [u8; 20] = [
                    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x02, 0xFF, 0x00, 0x08, 0x08, 0x05, 0x00,
                    0x02, 0x04, 0x04, 0x00, 0x00, 0x00, 0x03,
                ];
                match v2.feed(&unknown_manifest) {
                    Ok(r) if r == vec![0, 0, 8, 5] => {}
                    other => {
                        violations.push(format!("unknown manifest not passed over: {other:?}"))
                    }
                }
                let mut bad_pick =
                    BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
                let manifest: [u8; 20] = [
                    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x08, 0x08, 0x05, 0x00,
                    0x02, 0x04, 0x04, 0x00, 0x00, 0x00, 0x03,
                ];
                let _ = bad_pick.feed(&manifest);
                if !matches!(
                    bad_pick.feed(&[0x00, 0x00, 0x04, 0x04, 0x00]),
                    Err(WireError::NoCommonVersion)
                ) {
                    violations.push("a pick outside the offer was not refused".into());
                }
            }

            // A real session through the manifest: the offer is answered,
            // then a seeded pick from inside it — 6.0 or one of 5.0..5.8.
            let mut srv = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
            let handshake: [u8; 20] = [
                0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02,
                0x04, 0x04, 0x00, 0x00, 0x00, 0x03,
            ];
            let pick: (u8, u8) = if rng.below(2) == 0 {
                (6, 0)
            } else {
                (5, rng.below(9) as u8)
            };
            let msg = |tag: u8, fields: Vec<Pack>| -> Vec<u8> {
                let mut payload = Vec::new();
                engram_bolt::packstream::encode_struct(tag, &fields, &mut payload)
                    .expect("encodes");
                let mut out = (payload.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&payload);
                out.extend_from_slice(&[0, 0]);
                out
            };
            let empty_map = || Pack::Value(Value::Map(Default::default()));
            let sval = |s: String| Pack::Value(Value::Str(s));
            let reply_tags = |bytes: &[u8]| -> Vec<u8> {
                let mut tags = Vec::new();
                let mut at = 0usize;
                let mut payload: Vec<u8> = Vec::new();
                while at + 2 <= bytes.len() {
                    let size =
                        u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
                    at += 2;
                    if size == 0 {
                        if !payload.is_empty() {
                            if let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() {
                                tags.push(tag);
                            }
                            payload.clear();
                        }
                        continue;
                    }
                    payload.extend_from_slice(&bytes[at..at + size]);
                    at += size;
                }
                tags
            };

            match srv.feed(&handshake) {
                Ok(r) if r.starts_with(&[0, 0, 1, 0xFF]) => {}
                other => violations.push(format!("manifest not offered: {other:?}")),
            }
            match srv.feed(&[0x00, 0x00, pick.1, pick.0, 0x00]) {
                Ok(r) if r.is_empty() && srv.version() == pick => {}
                other => violations.push(format!("pick {pick:?} not negotiated: {other:?}")),
            }
            let _ = srv.feed(&msg(0x01, vec![empty_map()]));
            if srv.version() >= (5, 1) {
                let _ = srv.feed(&msg(0x6A, vec![empty_map()]));
            }
            // A seeded value through RUN + PULL, decoded identical.
            let v = (rng.below(100_000) as i64) - 50_000;
            let mut bytes = msg(
                0x10,
                vec![sval(format!("RETURN {v} AS x")), empty_map(), empty_map()],
            );
            let mut pull = std::collections::BTreeMap::new();
            pull.insert("n".to_string(), Value::Int(-1));
            bytes.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
            match srv.feed(&bytes) {
                Ok(r) => {
                    let tags = reply_tags(&r);
                    if tags != vec![0x70, 0x71, 0x70] {
                        violations.push(format!("RUN+PULL replied {tags:?}"));
                    }
                }
                Err(e) => violations.push(format!("RUN+PULL refused: {e}")),
            }
            // A failure, an IGNORED message, then RESET; a BEGIN + ROLLBACK now
            // SUCCEEDS (session-owned transactions) rather than being refused.
            let _ = srv.feed(&msg(
                0x10,
                vec![sval("MATCH (".to_string()), empty_map(), empty_map()],
            ));
            match srv.feed(&msg(
                0x10,
                vec![sval("RETURN 1".to_string()), empty_map(), empty_map()],
            )) {
                Ok(r) if reply_tags(&r) == vec![0x7E] => {}
                other => violations.push(format!("failed state did not IGNORE: {other:?}")),
            }
            let _ = srv.feed(&msg(0x0F, vec![]));
            let _ = srv.feed(&msg(0x11, vec![empty_map()]));
            match srv.feed(&msg(0x13, vec![])) {
                Ok(r) if reply_tags(&r) == vec![0x70] => {}
                other => violations.push(format!("rollback did not succeed: {other:?}")),
            }
            // Re-authentication in place (5.1+): LOGOFF inside an open
            // transaction must roll it back, so the next principal on this
            // connection can neither see nor commit the previous one's write
            // (security plan §2.8). Asserted, not only reached.
            if srv.version() >= (5, 1) {
                let _ = srv.feed(&msg(0x11, vec![empty_map()]));
                let _ = srv.feed(&msg(
                    0x10,
                    vec![sval("CREATE (:SimLogoff)".to_string()), empty_map(), empty_map()],
                ));
                let mut pull = std::collections::BTreeMap::new();
                pull.insert("n".to_string(), Value::Int(-1));
                let _ = srv.feed(&msg(0x3F, vec![Pack::Value(Value::Map(pull.clone()))]));
                match srv.feed(&msg(0x6B, vec![])) {
                    Ok(r) if reply_tags(&r) == vec![0x70] => {}
                    other => violations.push(format!("LOGOFF did not succeed: {other:?}")),
                }
                let _ = srv.feed(&msg(0x6A, vec![empty_map()]));
                let _ = srv.feed(&msg(0x12, vec![empty_map()]));
                let mut bytes = msg(
                    0x10,
                    vec![
                        sval("MATCH (s:SimLogoff) RETURN count(s) AS c".to_string()),
                        empty_map(),
                        empty_map(),
                    ],
                );
                bytes.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
                let counted = srv.feed(&bytes).ok().and_then(|r| {
                    let mut at = 0usize;
                    let mut payload: Vec<u8> = Vec::new();
                    while at + 2 <= r.len() {
                        let size = u16::from_be_bytes(r[at..at + 2].try_into().ok()?) as usize;
                        at += 2;
                        if size == 0 {
                            if let Ok(Pack::Struct { tag: 0x71, fields }) =
                                Decoder::new(&payload).decode()
                            {
                                if let Some(Pack::Value(Value::List(row))) = fields.first() {
                                    return row.first().cloned();
                                }
                            }
                            payload.clear();
                            continue;
                        }
                        payload.extend_from_slice(r.get(at..at + size)?);
                        at += size;
                    }
                    None
                });
                if counted != Some(Value::Int(0)) {
                    violations.push(format!(
                        "a write buffered before LOGOFF survived it: count {counted:?}"
                    ));
                }
            }
            // A HELLO naming a coordinate the server does not serve is REFUSED,
            // never answered by building an empty graph for it (§2.6).
            {
                let served = std::sync::Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
                let default = std::sync::Arc::clone(&served);
                let resolver: std::sync::Arc<engram_bolt::GraphResolver> =
                    std::sync::Arc::new(move |r, n| {
                        if (r, n) == (Realm(1), Namespace(1)) {
                            Ok(std::sync::Arc::clone(&served))
                        } else {
                            Err(engram_bolt::ResolveError::NotServed)
                        }
                    });
                let mut routed = BoltServer::routed(resolver, default);
                let _ = routed.feed(&handshake);
                let _ = routed.feed(&[0x00, 0x00, pick.1, pick.0, 0x00]);
                let mut extras = std::collections::BTreeMap::new();
                extras.insert("namespace".to_string(), Value::Int(2 + rng.below(1000) as i64));
                match routed.feed(&msg(0x01, vec![Pack::Value(Value::Map(extras))])) {
                    Ok(r) if reply_tags(&r) == vec![0x7F] => {}
                    other => violations.push(format!(
                        "an unserved coordinate was not refused at HELLO: {other:?}"
                    )),
                }
            }
        }

        // ── The authenticating session ──────────────────────────────────
        // Every security refusal a Bolt session makes, each an assertion.
        authenticating_session(seed, &mut violations);

        // ── The rate limits ─────────────────────────────────────────────
        // The limiter against a model of what it may admit, under a seeded
        // mix of principals, clocks and statements — each refusal checked
        // against the model, not merely counted.
        rate_limits(seed, &mut violations);

        // ── Reading another namespace ───────────────────────────────────
        // A tenant and a shared corpus whose ids collide, read through
        // `USE NAMESPACE` under a seeded mix of statements — every answer
        // checked against each namespace read alone, every refusal named.
        federation(seed, &mut violations);

        // ── Authorization below the statement ───────────────────────────
        // A seeded graph of labels, types and properties, read under seeded
        // scopes: every answer checked against the same graph filtered by
        // hand, every refused shape refused.
        access_below_the_statement(seed, &mut violations);

        // ── Statements stopped from outside their thread ────────────────
        // The connection's reader and the server's watchdog, played by the
        // scenario over a statement registry on a seeded clock: every way a
        // statement is stopped, each answered with why and nothing else.
        statements_stopped_from_outside(seed, &mut violations);

        // ── Statements held to the server's memory ──────────────────────
        // The governor's pool and the reclaim's stops, played by the
        // scenario: a statement past its share refused by name, a write
        // stopped at its commit committing nothing, a held result dropped.
        statements_held_to_memory(seed, &mut violations);

        // ── An audited column's reads ───────────────────────────────────
        // A column whose reads are on the record, read once with its access
        // record taken and once with it refused: its values leave with their
        // record or not at all.
        audited_column(seed, &mut violations);

        // ── Wire answers, and BEGIN's point in time ─────────────────────
        // A message past its cap, a COMMIT that lost its race, a statement
        // told to retry, and a point-in-time transaction opened or refused:
        // the Bolt answers the sessions above do not give.
        wire_answers_and_points(seed, &mut violations);

        // ── Reading at a point ──────────────────────────────────────────
        // `engram.snapshot.run` at a point compaction has reclaimed, and
        // under a scope that hides rows.
        points_in_the_engine(seed, &mut violations);

        // ── Engine paths ────────────────────────────────────────────────
        // Planner turns, folds, a damaged sidecar: paths the statements
        // above do not take, each answer checked against the plain path's.
        engine_paths(seed, &mut violations);

        // ── Precision locking at commit ─────────────────────────────────
        // A predicate guard checked against the recent-commit window: a
        // phantom aborts, in a delta past the bound too, and with no window.
        commit_window(seed, &mut violations);
        // And MERGEs in transactions a window of a few keys does not reach.
        old_transactions(seed, &mut violations);

        // ── The commit latch's budget of time ───────────────────────────
        // A range read's deletes, their point reads held to the latch's
        // budget by a virtual clock the run moves: crossed where the seed
        // says, and the same rows committed by a store given no clock.
        latch_budget_held(seed, &mut violations);

        // ── The overlay refusals ────────────────────────────────────────
        // Every declared overlay event, exercised each seed: the floor caught
        // these as never-fired the moment they were declared, because the
        // workload never touched the overlay layer. Each refusal is also an
        // ASSERTION — a refusal that stops refusing is a violation here, not
        // just a coverage gap.
        {
            use engram_store::{
                NamespaceRegistry, NamespaceRole, OverlayError, TenantSession, system_put,
            };
            let ostore = Store::new();
            let mut reg = NamespaceRegistry::new();
            let sys = Namespace(1);
            let ns_a = Namespace(100);
            let ns_b = Namespace(200);
            let _ = reg.declare(sys, NamespaceRole::System);
            let _ = reg.declare(ns_a, NamespaceRole::TenantOverlay(Realm(10)));
            let _ = reg.declare(ns_b, NamespaceRole::TenantOverlay(Realm(20)));
            let cap = reg.mint_system_write();
            if cap.is_none() {
                violations.push("first system-cap mint failed".into());
            }
            if reg.mint_system_write().is_some() {
                violations.push("second system-cap mint succeeded".into());
            }
            // A redeclaration is refused, by name, and an extension of the
            // registry cannot mint the capability its parent already has.
            if !matches!(
                reg.declare(sys, NamespaceRole::TenantOverlay(Realm(10))),
                Err(OverlayError::AlreadyDeclared(_))
            ) {
                violations.push("a system namespace was redeclared as an overlay".into());
            }
            match reg.extended(Namespace(300), NamespaceRole::TenantOverlay(Realm(10))) {
                Ok(mut grown) => {
                    if grown.mint_system_write().is_some() {
                        violations.push("an extended registry minted a second capability".into());
                    }
                    if !grown.serves(Realm(10), Namespace(300)) || reg.serves(Realm(10), Namespace(300)) {
                        violations.push("an extension changed its parent or lost its declaration".into());
                    }
                }
                Err(e) => violations.push(format!("a fresh declaration was refused: {e}")),
            }
            if let Some(cap) = &cap {
                let _ = system_put(
                    &ostore,
                    &reg,
                    cap,
                    engram_store::overlay::SystemTarget {
                        ns: sys,
                        kind: Kind::NODE,
                        partition: Partition(1),
                    },
                    b"shared",
                    StoredValue::Plain(vec![1]),
                );
            }
            let a = TenantSession::new(&ostore, &reg, Realm(10));
            if !matches!(
                a.get(ns_b, Kind::NODE, Partition(1), b"x"),
                Err(OverlayError::ForeignOverlay { .. })
            ) {
                violations.push("a foreign overlay read was not refused".into());
            }
            if !matches!(
                a.put(
                    sys,
                    Kind::NODE,
                    Partition(1),
                    b"shared",
                    StoredValue::Plain(vec![0])
                ),
                Err(OverlayError::SystemWriteRequiresCap(_))
            ) {
                violations.push("a tenant write to the system corpus was not refused".into());
            }
            if !matches!(
                a.get(Namespace(9999), Kind::NODE, Partition(1), b"x"),
                Err(OverlayError::UndeclaredNamespace(_))
            ) {
                violations.push("an undeclared namespace was not refused".into());
            }
            if a.get(sys, Kind::NODE, Partition(1), b"shared") != Ok(Some(vec![1])) {
                violations.push("the shared system read did not resolve".into());
            }
        }

        // ── Invariants every seed must satisfy ──────────────────────────
        let entries = store.log_tail(0);

        // 1. The chain verifies.
        if !matches!(
            engram_log::CommitLog::verify_entries(&entries),
            engram_log::ChainVerify::Intact { .. }
        ) {
            violations.push("commit log chain did not verify".into());
        }

        // 2. Recovery reproduces the store: same head, same current reads.
        match Store::recover(&entries) {
            Err(e) => violations.push(format!("recovery refused its own log: {e}")),
            Ok(recovered) => {
                if recovered.log_head() != store.log_head() {
                    violations.push("recovered log head diverged".into());
                }
                for key in 0..cfg.key_space {
                    let p = prefix(1, Kind::NODE);
                    let k = [key as u8];
                    if recovered.get(&p, &k) != store.get(&p, &k) {
                        violations.push(format!("recovery answered differently for key {key}"));
                    }
                }
            }
        }

        // 3. Compaction after the fact changes no current read.
        {
            let before: Vec<_> = (0..cfg.key_space)
                .map(|k| store.get(&prefix(1, Kind::NODE), &[k as u8]))
                .collect();
            store.seal();
            store.compact();
            let after: Vec<_> = (0..cfg.key_space)
                .map(|k| store.get(&prefix(1, Kind::NODE), &[k as u8]))
                .collect();
            if before != after {
                violations.push("compaction changed a current read".into());
            }
        }

        // 4. Optional crash scenario: kill at the WAL boundary, recover, compare.
        if cfg.inject_crash {
            let fresh = Store::new();
            fresh
                .put(&prefix(2, Kind::NODE), b"pre", StoredValue::Plain(vec![1]))
                .expect("pre");
            let crashed = with_crash_at("store.between_log_and_publish", || {
                let _ = fresh.put(&prefix(2, Kind::NODE), b"mid", StoredValue::Plain(vec![2]));
            });
            if crashed.is_ok() {
                violations.push("armed crash point never fired".into());
            }
            match Store::recover(&fresh.log_tail(0)) {
                Err(e) => violations.push(format!("post-crash recovery failed: {e}")),
                Ok(r) => {
                    if r.get(&prefix(2, Kind::NODE), b"mid") != Some(vec![2]) {
                        violations.push("the logged write was not redone after the crash".into());
                    }
                }
            }

            // A commit killed between two of its records: the log holds a
            // prefix of it, and recovery must drop that prefix WHOLE.
            let cut = Store::new();
            cut.put(&prefix(2, Kind::NODE), b"pre", StoredValue::Plain(vec![1]))
                .expect("pre");
            let crashed = with_crash_at("store.between_a_commits_records", || {
                let mut t = cut.begin();
                for k in [b"x", b"y", b"z"] {
                    let _ = t.put(&prefix(2, Kind::NODE), k, StoredValue::Plain(vec![3]));
                }
                let _ = t.commit();
            });
            if crashed.is_ok() {
                violations.push("armed crash point never fired".into());
            }
            match Store::recover(&cut.log_tail(0)) {
                Err(e) => violations.push(format!("recovery of a cut commit failed: {e}")),
                Ok(r) => {
                    if r.get(&prefix(2, Kind::NODE), b"pre") != Some(vec![1]) {
                        violations.push("recovery of a cut commit lost the write before it".into());
                    }
                    for k in [b"x", b"y", b"z"] {
                        if r.get(&prefix(2, Kind::NODE), k).is_some() {
                            violations.push("half a commit survived the crash".into());
                        }
                    }
                }
            }
        }

        // 5. Optional tamper scenarios: a flipped byte and a dropped entry in
        //    COPIES must both be detected — the two ChainVerify failure arms.
        if cfg.tamper_check && entries.len() >= 2 {
            let mut flipped = entries.clone();
            let idx = (seed as usize) % flipped.len();
            if let Some(b) = flipped[idx].payload.first_mut() {
                *b ^= 0x40;
            }
            if matches!(
                engram_log::CommitLog::verify_entries(&flipped),
                engram_log::ChainVerify::Intact { .. }
            ) {
                violations.push("a tampered log verified as intact".into());
            }

            let mut gapped = entries.clone();
            gapped.remove((seed as usize) % gapped.len());
            if matches!(
                engram_log::CommitLog::verify_entries(&gapped),
                engram_log::ChainVerify::Intact { .. }
            ) {
                violations.push("a gapped log verified as intact".into());
            }
        }

        violations
    });

    RunReport {
        seed,
        config: outer_config,
        trace,
        violations,
    }
}

/// An authenticating Bolt session (security milestone §4.2), sans-io and
/// seeded: a local account, a token authenticator, a policy the scenario
/// changes, a clock it advances and an audit sink it fills. Every refusal is
/// also an ASSERTION — one that stops refusing is a violation, not just a
/// coverage gap.
fn authenticating_session(seed: u64, violations: &mut Vec<String>) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, RwLock};

    use engram_audit::AuditEvent;
    use engram_authz::{
        Action, AuthError, AuthMethod, Authenticator, ChainAuthenticator, Credentials, Effect,
        Grant, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle, PolicySnapshot,
        Principal, PrincipalParts, Resource, ThrottleConfig, hash_password,
    };
    use engram_bolt::{
        AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder, GraphResolver,
        Pack, ResolveError, SessionSecurity,
    };
    use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
    use engram_cypher::Value;
    use engram_graph::Graph;

    /// `subject:expires_at_ms` bearer tokens.
    struct Tokens;
    impl Authenticator for Tokens {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Bearer { .. })
        }
        fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
            let Credentials::Bearer { token } = *c else {
                return Err(AuthError::Malformed);
            };
            let (sub, exp) = token.split_once(':').ok_or(AuthError::Malformed)?;
            // `sub:exp:wide` carries an attribute past its bound, and
            // `sub:exp:org` names the organisation the policy binds.
            let (exp, wide, org) = match exp.split_once(':') {
                Some((e, "wide")) => (e, true, false),
                Some((e, "org")) => (e, false, true),
                _ => (exp, false, false),
            };
            let attrs = if wide {
                let groups = (0..=engram_authz::identity::MAX_ATTR_VALUES).map(|i| format!("g{i}")).collect();
                [("groups".to_string(), groups)].into_iter().collect()
            } else {
                Default::default()
            };
            Ok(Principal::new(PrincipalParts {
                subject: sub.into(),
                issuer: "https://idp.sim".into(),
                realms: [Realm(1)].into_iter().collect(),
                org: org.then(|| "sim-org".to_string()),
                roles: ["reader".to_string()].into_iter().collect(),
                attrs,
                authenticated_at_ms: now_ms,
                expires_at_ms: Some(exp.parse().map_err(|_| AuthError::Malformed)?),
                method: Some(AuthMethod::Oidc),
                ..PrincipalParts::default()
            }))
        }
    }

    /// An identity provider backing off until `until_ms`: a `down:<subject>`
    /// bearer token needs it, and is refused as its provider being
    /// unavailable, told what is left of the backoff.
    struct Unreachable {
        until_ms: u64,
    }
    impl Authenticator for Unreachable {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Bearer { token } if token.starts_with("down:"))
        }
        fn authenticate(&self, _: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
            Err(AuthError::ProviderUnavailable {
                retry_after_ms: self.until_ms.saturating_sub(now_ms).max(1),
            })
        }
    }

    /// Takes every record, or refuses every one while `full`; and admits
    /// every identity, or while `subjects` holds a roll, what it admits.
    struct Sink {
        full: AtomicBool,
        subjects: Mutex<Option<Arc<engram_audit::SubjectRoll>>>,
    }
    impl AuditSink for Sink {
        fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
            if self.full.load(Ordering::Relaxed) {
                return Err(AuditRefused);
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = tx.send(Ok(1));
            Ok(Some(rx))
        }
        fn available(&self) -> bool {
            !self.full.load(Ordering::Relaxed)
        }
        fn admits(&self, realm: Realm, issuer: &str, subject: &str) -> Result<(), engram_audit::SubjectsAtLimit> {
            match &*self.subjects.lock().unwrap_or_else(|e| e.into_inner()) {
                Some(roll) => roll.admit(realm, issuer, subject),
                None => Ok(()),
            }
        }
    }

    let rng = DeterministicKeyRng::from_seed(seed ^ 0xA07);
    let cheap = (64, 1, 1);
    let account = |subject: &str, roles: &[&str], realms: &[u32]| LocalAccount {
        subject: subject.into(),
        verifier: hash_password("pw", &rng, cheap).expect("hash"),
        realms: realms.iter().map(|r| Realm(*r)).collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        disabled: false,
    };
    let local = LocalAuthenticator::with_kdf(
        vec![
            account("alice", &["reader"], &[1]),
            account("wendy", &["writer"], &[1]),
            account("wyatt", &["writer"], &[1]),
            // Ledger L-2349: a follower, which replays another engine's writes into realm 1.
            account("fern", &["writer", "follower:1"], &[1]),
            account("multi", &["reader"], &[1, 2]),
            account("kate", &["key_admin"], &[]),
            account("nobody", &[], &[]),
        ],
        Lockout::default(),
        &rng,
        cheap,
    );
    let mut snap = PolicySnapshot::new();
    for role in ["reader", "writer"] {
        let _ = snap.declare_role(role, None);
    }
    // A writer may not call the procedure a deny names, however it is nested.
    let _ = snap.grant(
        Grant::new("writer", Effect::Deny, Action::Execute, Resource::Procedure("db.labels".into())).expect("grant"),
    );
    let allow = |role: &str, action: Action, realm: u32| {
        Grant::new(role, Effect::Allow, action, Resource::Realm(Realm(realm))).expect("grant")
    };
    for (role, action, realm) in [
        ("reader", Action::Read, 1),
        ("reader", Action::Read, 2),
        ("writer", Action::Read, 1),
        ("writer", Action::Write, 1),
    ] {
        let _ = snap.grant(allow(role, action, realm));
    }
    // A single sign-on organisation's members belong to the realm it is
    // bound to, for as long as it is bound there.
    let _ = snap.bind_org("https://idp.sim", "sim-org", Realm(1));
    let clock = Arc::new(AtomicU64::new(1_000_000 + (seed % 1000)));
    // When the unreachable provider's backoff ends: a second to a minute on.
    let provider_until = clock.load(Ordering::Relaxed) + 1_000 + seed % 59_000;
    let policy = Arc::new(RwLock::new(Arc::new(snap)));
    let sink = Arc::new(Sink {
        full: AtomicBool::new(false),
        subjects: Mutex::new(None),
    });
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    // The client certificate the server's revocation lists name once
    // `revoked` is set: what a reloaded list does (remediation plan L1).
    let revoked = Arc::new(AtomicBool::new(false));
    let named = engram_authz::CertSerial {
        issuer: b"sim workload ca".to_vec(),
        serial: vec![1 + (seed % 120) as u8],
    };
    // How many times the lists were asked, and which TLS configuration the
    // server serves them under, which a reload moves on: what a session told
    // which serves keeps one answer by (ledger L-1746).
    let asked = Arc::new(AtomicU64::new(0));
    let served = Arc::new(AtomicU64::new(1));
    let lists = (Arc::clone(&revoked), named.clone(), Arc::clone(&asked));
    let (c, pol) = (Arc::clone(&clock), Arc::clone(&policy));
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(
            ChainAuthenticator::new()
                .with(Arc::new(local))
                .with(Arc::new(Unreachable { until_ms: provider_until }))
                .with(Arc::new(Tokens)),
        ),
        policy: Arc::new(move || Arc::clone(&pol.read().unwrap_or_else(|e| e.into_inner()))),
        clock: Arc::new(move || c.load(Ordering::Relaxed)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(&sink) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: Some(3_600_000),
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: true,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: Some(Arc::new(move |p: &engram_authz::PeerCert| {
            lists.2.fetch_add(1, Ordering::Relaxed);
            lists.0.load(Ordering::Relaxed) && p.chain_serials.contains(&lists.1)
        })),
    });
    let store = Store::new();
    let mut graphs = std::collections::BTreeMap::new();
    for r in [1u32, 2] {
        graphs.insert(r, Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1))));
    }
    let default = Arc::clone(&graphs[&1]);
    let realm_two = Arc::clone(&graphs[&2]);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if n != Namespace(1) {
            return Err(ResolveError::NotServed);
        }
        graphs.get(&r.0).cloned().ok_or(ResolveError::NotServed)
    });

    let msg = |tag: u8, fields: Vec<Pack>| -> Vec<u8> {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        out
    };
    let map = |pairs: &[(&str, Value)]| {
        Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
    };
    let st = |v: &str| Value::Str(v.into());
    // `(tag, code or "")` per reply.
    let replies = |bytes: &[u8]| -> Vec<(u8, String, Option<String>)> {
        let mut out = Vec::new();
        let (mut at, mut payload) = (0usize, Vec::new());
        while at + 2 <= bytes.len() {
            let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
            at += 2;
            if size == 0 {
                if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                    let m = match fields.into_iter().next().map(|f| f.into_value()) {
                        Some(Ok(Value::Map(m))) => m,
                        _ => Default::default(),
                    };
                    let text = |k: &str| match m.get(k) {
                        Some(Value::Str(s)) => Some(s.clone()),
                        _ => None,
                    };
                    out.push((tag, text("code").unwrap_or_default(), text("bookmark")));
                }
                payload.clear();
                continue;
            }
            payload.extend_from_slice(&bytes[at..at + size]);
            at += size;
        }
        out
    };
    let v54 = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let v50 = [0x60, 0x60, 0xB0, 0x17, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let session = || {
        let mut s = BoltServer::routed(Arc::clone(&resolver), Arc::clone(&default));
        s.set_security(Arc::clone(&security));
        s.set_peer_addr(format!("10.0.{}.{}", seed % 250, 1 + seed % 200));
        s
    };
    let feed = |s: &mut BoltServer, b: &[u8]| replies(&s.feed(b).unwrap_or_default());
    let hello = |s: &mut BoltServer, extras: &[(&str, Value)]| {
        let _ = s.feed(&v54);
        feed(s, &msg(0x01, vec![map(extras)]))
    };
    let logon = |s: &mut BoltServer, who: &str, pw: &str| {
        feed(s, &msg(0x6A, vec![map(&[("scheme", st("basic")), ("principal", st(who)), ("credentials", st(pw))])]))
    };
    let bearer = |s: &mut BoltServer, token: String| {
        feed(s, &msg(0x6A, vec![map(&[("scheme", st("bearer")), ("credentials", Value::Str(token))])]))
    };
    let run = |s: &mut BoltServer, q: &str| {
        let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        feed(s, &b)
    };
    let reset = |s: &mut BoltServer| {
        let _ = s.feed(&msg(0x0F, vec![]));
    };
    let first_code = |r: &[(u8, String, Option<String>)]| r.first().map(|x| x.1.clone()).unwrap_or_default();
    // The `retry_after_ms` of the first reply, if it carries one.
    let retry_after = |bytes: &[u8]| -> Option<i64> {
        let size = usize::from(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]));
        let Ok(Pack::Struct { fields, .. }) = Decoder::new(bytes.get(2..2 + size)?).decode() else {
            return None;
        };
        match fields.into_iter().next()?.into_value() {
            Ok(Value::Map(m)) => match m.get("retry_after_ms") {
                Some(Value::Int(ms)) => Some(*ms),
                _ => None,
            },
            _ => None,
        }
    };
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("authenticating session: {what}"));
        }
    };

    // A pre-5.1 client authenticates inline, in HELLO.
    let mut old = session();
    let _ = old.feed(&v50);
    let r = feed(&mut old, &msg(0x01, vec![map(&[("scheme", st("basic")), ("principal", st("alice")), ("credentials", st("pw"))])]));
    expect("a pre-5.1 HELLO with credentials did not authenticate", r.first().map(|x| x.0) == Some(0x70));

    // A LOGON verified off the session's thread, as the server verifies
    // every one: nothing — not the LOGON, not a statement pipelined behind
    // it — is answered before its verdict; one nothing could verify is
    // refused as transient.
    let mut deferred = session();
    deferred.set_deferred_logon(true);
    hello(&mut deferred, &[]);
    let mut b = msg(0x6A, vec![map(&[("scheme", st("basic")), ("principal", st("alice")), ("credentials", st("pw"))])]);
    b.extend(msg(0x10, vec![Pack::Value(st("RETURN 1")), map(&[]), map(&[])]));
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    expect("a deferred LOGON was answered before its verdict", feed(&mut deferred, &b).is_empty());
    match deferred.take_pending_logon() {
        Some(p) => {
            deferred.deliver_logon(p.authenticate());
            let tags: Vec<u8> = feed(&mut deferred, &[]).iter().map(|x| x.0).collect();
            expect("a deferred LOGON and the statement behind it were not answered in order", tags == [0x70, 0x70, 0x71, 0x70]);
        }
        None => expect("a deferred LOGON handed nothing over", false),
    }
    let mut unverified = session();
    unverified.set_deferred_logon(true);
    hello(&mut unverified, &[]);
    let _ = logon(&mut unverified, "wendy", "pw");
    match unverified.take_pending_logon() {
        Some(p) => {
            unverified.deliver_logon(p.unattempted());
            let r = feed(&mut unverified, &[]);
            expect("a LOGON nothing verified was not refused as transient", first_code(&r) == engram_bolt::AUTHENTICATION_AT_CAPACITY);
        }
        None => expect("a deferred LOGON handed nothing over", false),
    }
    // A LOGON whose session ended while it waited to be verified — its
    // client closed the connection — is verified by nothing: nobody is left
    // to answer, so no key stretching or provider round trip is spent on it.
    // The same LOGON on a session still there is verified, and answered.
    struct Counted(AtomicU64);
    impl Authenticator for Counted {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Basic { principal: "carl", .. })
        }
        fn authenticate(&self, _: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Principal::new(PrincipalParts {
                subject: "carl".into(),
                issuer: "local".into(),
                realms: [Realm(1)].into_iter().collect(),
                roles: ["reader".to_string()].into_iter().collect(),
                authenticated_at_ms: now_ms,
                method: Some(AuthMethod::Local),
                ..PrincipalParts::default()
            }))
        }
    }
    let counted = Arc::new(Counted(AtomicU64::new(0)));
    let mut counting = SessionSecurity::clone(&security);
    counting.authenticator = Arc::new(ChainAuthenticator::new().with(Arc::clone(&counted) as Arc<dyn Authenticator>));
    let counting = Arc::new(counting);
    let handing_over = || {
        let mut s = session();
        s.set_security(Arc::clone(&counting));
        s.set_deferred_logon(true);
        s
    };
    let mut gone = handing_over();
    hello(&mut gone, &[]);
    let _ = logon(&mut gone, "carl", "pw");
    match gone.take_pending_logon() {
        Some(p) => {
            drop(gone);
            let _ = p.authenticate();
            expect("a LOGON whose session had ended was verified", counted.0.load(Ordering::Relaxed) == 0);
        }
        None => expect("a deferred LOGON handed nothing over", false),
    }
    let mut kept = handing_over();
    hello(&mut kept, &[]);
    let _ = logon(&mut kept, "carl", "pw");
    match kept.take_pending_logon() {
        Some(p) => {
            kept.deliver_logon(p.authenticate());
            let r = feed(&mut kept, &[]);
            expect(
                "a LOGON whose session was still there was not verified and answered",
                counted.0.load(Ordering::Relaxed) == 1 && r.first().map(|x| x.0) == Some(0x70),
            );
        }
        None => expect("a deferred LOGON handed nothing over", false),
    }

    // A token its identity provider cannot vouch for now, the provider
    // backing off after a failure, is refused as transient and told what is
    // left of the backoff. Nothing about it was decided, so however many are
    // refused, the source is not throttled for them: an account that has not
    // logged on from it yet still does.
    let down = msg(0x6A, vec![map(&[("scheme", st("bearer")), ("credentials", st("down:bea"))])]);
    for _ in 0..4 {
        let mut s = session();
        hello(&mut s, &[]);
        let bytes = s.feed(&down).unwrap_or_default();
        let left = provider_until.saturating_sub(clock.load(Ordering::Relaxed)).max(1);
        expect(
            "a LOGON its identity provider could not vouch for was not refused as transient",
            first_code(&replies(&bytes)) == "Neo.TransientError.Security.AuthProviderFailed",
        );
        expect(
            "a LOGON refused while its identity provider backs off was not told what is left of the backoff",
            retry_after(&bytes) == i64::try_from(left).ok(),
        );
    }
    let mut s = session();
    hello(&mut s, &[]);
    expect(
        "a LOGON refused for an unavailable identity provider was charged to the throttle",
        logon(&mut s, "wendy", "pw").first().map(|x| x.0) == Some(0x70),
    );

    // A client certificate a reloaded revocation list names (remediation
    // plan L1): its connection's session runs until the lists the server
    // serves name it, and is refused at its next statement once they do;
    // a connection presenting it then opens no session, whatever it logs on
    // with. A session that presented no certificate runs on.
    let presented = engram_authz::PeerCert {
        subject_dn: "CN=worker".into(),
        san_uris: Vec::new(),
        spki_sha256: [0xC5; 32],
        root_spki_sha256: None,
        administrative: false,
        not_after_ms: None,
        chain_serials: vec![named],
    };
    let ran = |s: &mut BoltServer| run(s, "RETURN 1").first().map(|x| x.0) == Some(0x70);
    let mut held = session();
    held.set_peer_identity(Some(presented.clone()));
    hello(&mut held, &[]);
    let _ = logon(&mut held, "wendy", "pw");
    let mut bare = session();
    hello(&mut bare, &[]);
    let _ = logon(&mut bare, "wendy", "pw");
    expect("a session whose certificate no list names was refused", ran(&mut held));
    revoked.store(true, Ordering::Relaxed);
    let r = run(&mut held, "RETURN 1");
    expect(
        "a session whose certificate a reloaded list names ran its next statement",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized",
    );
    let mut again = session();
    again.set_peer_identity(Some(presented.clone()));
    hello(&mut again, &[]);
    let r = logon(&mut again, "wendy", "pw");
    expect(
        "a connection presenting a certificate a reloaded list names logged on",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized" && again.closed(),
    );
    expect("a session that presented no certificate was ended by another's revocation", ran(&mut bare));
    revoked.store(false, Ordering::Relaxed);

    // The same, for a session told which lists the server serves, as the
    // server tells every session: it asks the lists once for each TLS
    // configuration served, not at every statement, PULL and DISCARD, and
    // asks again once a reload has given them a configuration of its own; a
    // reload whose lists name its certificate still refuses its next
    // statement (ledger L-1746). Only bolt_over_tls's reload test held the
    // one answer it keeps until now.
    let mut memo = session();
    memo.set_peer_identity(Some(presented));
    let serving = Arc::clone(&served);
    memo.set_revocation_lists_served(Arc::new(move || serving.load(Ordering::Relaxed)));
    hello(&mut memo, &[]);
    let _ = logon(&mut memo, "wendy", "pw");
    let before = asked.load(Ordering::Relaxed);
    let all_ran = (0..3).all(|_| ran(&mut memo));
    expect("a session told which lists serve was refused while no list names its certificate", all_ran);
    expect(
        "a session told which lists serve asked them again under the configuration it had asked them under",
        asked.load(Ordering::Relaxed) - before <= 1,
    );
    revoked.store(true, Ordering::Relaxed);
    served.fetch_add(1, Ordering::Relaxed);
    let r = run(&mut memo, "RETURN 1");
    expect(
        "a session told which lists serve ran its next statement after a reload's lists named its certificate",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized",
    );
    revoked.store(false, Ordering::Relaxed);

    // A wrong password is refused.
    let mut s = session();
    hello(&mut s, &[]);
    let r = logon(&mut s, "alice", "wrong");
    expect("a wrong password was not refused", first_code(&r) == "Neo.ClientError.Security.Unauthorized");

    // An oversized credential is refused before any authenticator reads it.
    let mut s = session();
    hello(&mut s, &[]);
    let huge = "x".repeat(engram_bolt::MAX_CREDENTIAL_BYTES + 1 + (seed % 64) as usize);
    let mut payload = Vec::new();
    let _ = engram_bolt::packstream::encode_struct(
        0x6A,
        &[map(&[("scheme", st("bearer")), ("credentials", Value::Str(huge))])],
        &mut payload,
    );
    let mut big = Vec::new();
    for c in payload.chunks(0xFFFF) {
        big.extend_from_slice(&(c.len() as u16).to_be_bytes());
        big.extend_from_slice(c);
    }
    big.extend_from_slice(&[0, 0]);
    let r = feed(&mut s, &big);
    expect("an oversized credential was accepted", first_code(&r) == "Neo.ClientError.Security.Unauthorized");

    // Before LOGON succeeds, a message is held to a few thousand values
    // (remediation plan M6): a HELLO of one-byte integers past them is
    // refused by name, before it is built, and the connection ends.
    let mut s = session();
    let _ = s.feed(&v54);
    let ints: Vec<Value> = (0..4_100 + (seed % 900) as i64).map(|i| Value::Int(i % 100)).collect();
    let r = feed(&mut s, &msg(0x01, vec![map(&[("padding", Value::List(ints.into()))])]));
    expect(
        "a HELLO past the pre-authentication value cap was answered",
        first_code(&r) == "Neo.ClientError.Request.Invalid" && s.closed(),
    );

    // The connections one principal, or one realm's sessions, may hold
    // (remediation plan M41) — one, on alternate seeds of each: a second
    // LOGON is refused by name, and once the first session ends a LOGON
    // succeeds again.
    let caps = if seed.is_multiple_of(2) {
        engram_authz::ConnectionCaps::new(1, 0)
    } else {
        engram_authz::ConnectionCaps::new(0, 1)
    };
    let capped = || {
        let mut s = session();
        s.set_connection_caps(Arc::clone(&caps));
        let _ = hello(&mut s, &[]);
        s
    };
    let mut first = capped();
    let r = logon(&mut first, "alice", "pw");
    expect("a LOGON under its connection caps was refused", r.first().map(|x| x.0) == Some(0x70));
    let mut second = capped();
    let r = logon(&mut second, "alice", "pw");
    expect(
        "a LOGON past its connection cap was not refused by name",
        first_code(&r) == engram_bolt::CONNECTIONS_AT_CAPACITY && second.closed(),
    );
    drop(first);
    let mut third = capped();
    let r = logon(&mut third, "alice", "pw");
    expect("a session that ended kept its place under the connection caps", r.first().map(|x| x.0) == Some(0x70));

    // A tenant's realm whose audit subject table holds as many identities
    // as it may (L-962) — one, here — refuses a new identity's LOGON by name
    // and logs on one it holds.
    *sink.subjects.lock().unwrap_or_else(|e| e.into_inner()) = Some(engram_audit::SubjectRoll::new(1));
    let mut held = session();
    hello(&mut held, &[]);
    let r = logon(&mut held, "alice", "pw");
    expect("the first identity under a subject limit of one was refused", r.first().map(|x| x.0) == Some(0x70));
    let mut fresh = session();
    hello(&mut fresh, &[]);
    let r = logon(&mut fresh, "wendy", "pw");
    expect(
        "a new identity past its tenant's subject limit was not refused",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized" && fresh.closed(),
    );
    let mut again = session();
    hello(&mut again, &[]);
    let r = logon(&mut again, "alice", "pw");
    expect("an identity its tenant holds was refused at the subject limit", r.first().map(|x| x.0) == Some(0x70));
    *sink.subjects.lock().unwrap_or_else(|e| e.into_inner()) = None;
    drop((held, fresh, again));
    // An identity of no tenant, which no tenant's subject limit holds, is
    // refused the graph it asked for, and its refusal names it only as its
    // credential's claim (L-962).
    let mut tenantless = session();
    hello(&mut tenantless, &[]);
    let r = logon(&mut tenantless, "nobody", "pw");
    expect(
        "an identity of no tenant opened a graph",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized" && tenantless.closed(),
    );
    drop(tenantless);

    // The results one principal may leave unpulled (remediation plan M40):
    // room for one and not two, so a second — on another of its connections
    // — is refused by name, and fits once the first has been pulled.
    let unpulled = format!("UNWIND range(1, {}) AS i RETURN i, 'a row' AS s", 40 + seed % 40);
    let run_only = |s: &mut BoltServer, q: &str| feed(s, &msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]));
    let pull = |s: &mut BoltServer| feed(s, &msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let holding = |ledger: &Arc<engram_bolt::ResultLedger>| {
        let mut s = session();
        s.set_result_ledger(Arc::clone(ledger));
        let _ = hello(&mut s, &[]);
        let _ = logon(&mut s, "alice", "pw");
        s
    };
    // What one such result is held at, measured where nothing is refused.
    let measure = engram_bolt::ResultLedger::new(0);
    let mut sized = holding(&measure);
    let _ = run_only(&mut sized, &unpulled);
    let one = measure.held_by("local", "alice");
    expect("an unpulled result was held at nothing", one > 0);
    drop(sized);
    expect("a session that went left its unpulled result held", measure.held_by("local", "alice") == 0);
    let ledger = engram_bolt::ResultLedger::new(one + one / 2);
    let (mut first, mut second) = (holding(&ledger), holding(&ledger));
    let r = run_only(&mut first, &unpulled);
    expect("a result within its principal's allowance was refused", r.first().map(|x| x.0) == Some(0x70));
    let r = run_only(&mut second, &unpulled);
    expect(
        "a result past its principal's allowance was not refused by name",
        first_code(&r) == "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
    );
    reset(&mut second);
    let r = pull(&mut first);
    expect("an unpulled result was not there to pull", r.last().map(|x| x.0) == Some(0x70));
    let r = run_only(&mut second, &unpulled);
    expect("a pulled result still held its principal's allowance", r.first().map(|x| x.0) == Some(0x70));
    drop((first, second));
    expect("sessions that went left their results held", ledger.open() == 0);

    // A token longer-lived than the maximum is refused.
    let now = clock.load(Ordering::Relaxed);
    let mut s = session();
    hello(&mut s, &[]);
    let r = bearer(&mut s, format!("bob:{}", now + 3_600_001 + seed % 1000));
    expect("an over-long token was accepted", r.first().map(|x| x.0) == Some(0x7F));

    // A HELLO naming a realm the principal cannot prove is refused at LOGON.
    let mut s = session();
    hello(&mut s, &[("realm", Value::Int(2))]);
    let r = logon(&mut s, "alice", "pw");
    expect("realm 1's account bound realm 2", first_code(&r) == "Neo.ClientError.Security.Unauthorized");

    // A reader's write is denied.
    let mut reader = session();
    hello(&mut reader, &[]);
    let _ = logon(&mut reader, "alice", "pw");
    let r = run(&mut reader, "CREATE (:Denied)");
    expect("a reader wrote", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut reader);
    // A session handed no other namespace reads none.
    let r = run(&mut reader, &format!("USE NAMESPACE {} MATCH (n) RETURN n", 2 + seed % 50));
    expect("a session read a namespace it was not handed", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut reader);

    // A bookmark opens in its own realm and no other.
    let mut writer = session();
    hello(&mut writer, &[]);
    let _ = logon(&mut writer, "wendy", "pw");
    let bm = run(&mut writer, "CREATE (:Marked)").last().and_then(|x| x.2.clone()).unwrap_or_default();
    expect("a commit carried no opaque bookmark", bm.starts_with("eg3:"));
    // An imported identity is set by the realm's tenant_admin alone (ledger
    // L-2348): a writer naming one is refused, by name.
    let r = run(&mut writer, "MATCH (n:Marked) CALL engram.identity.adopt(n, '4:sim:1') YIELD node RETURN count(node)");
    expect(
        "a writer without the realm's tenant_admin set an imported identity",
        first_code(&r) == "Neo.ClientError.Security.Forbidden",
    );
    reset(&mut writer);
    // A follower replay (ledger L-2349) is named only with the follower role,
    // applies once, and names no other namespace.
    let replay = |seq: i64| {
        let named: std::collections::BTreeMap<String, Value> =
            [("stream".to_string(), st("sim")), ("seq".to_string(), Value::Int(seq))].into_iter().collect();
        msg(0x11, vec![map(&[("engram.follower", Value::Map(named))])])
    };
    let r = feed(&mut writer, &replay(1));
    expect(
        "a writer without the follower role began a follower replay",
        first_code(&r) == "Neo.ClientError.Security.Forbidden",
    );
    reset(&mut writer);
    let r = run(&mut writer, "CALL engram.follower.streams() YIELD stream RETURN stream");
    expect(
        "a writer without the follower role read a follower's applied record",
        first_code(&r) == "Neo.ClientError.Security.Forbidden",
    );
    reset(&mut writer);
    let mut fern = session();
    hello(&mut fern, &[]);
    let _ = logon(&mut fern, "fern", "pw");
    let seq = 1 + i64::try_from(seed % 1_000).unwrap_or(0);
    let mut r = feed(&mut fern, &replay(seq));
    r.extend(run(&mut fern, "CREATE (:Replayed)"));
    r.extend(feed(&mut fern, &msg(0x12, vec![])));
    expect("a follower's first replay of a seq did not commit", r.iter().all(|x| x.1.is_empty()));
    let r = feed(&mut fern, &replay(seq));
    expect(
        "a second delivery of a follower's seq was not refused as applied",
        first_code(&r) == "Engram.ClientError.Follower.AlreadyApplied",
    );
    reset(&mut fern);
    let r = run(&mut fern, &format!("CALL engram.follower.advance('sim', {seq}) YIELD below RETURN below"));
    expect(
        "a follower's advance did not move its mark past the seq it applied",
        r.iter().all(|x| x.1.is_empty()),
    );
    let mut r = feed(&mut fern, &replay(seq + 1));
    r.extend(run(&mut fern, "USE NAMESPACE 2 MATCH (n) RETURN n"));
    expect(
        "a follower replay's statement read another namespace",
        r.iter().any(|x| x.1 == "Neo.ClientError.Request.Invalid"),
    );
    reset(&mut fern);
    // A replay's statements come from the follower's log, which any writer of it fills: none of them acts on the
    // follower's own record, or a forged unit could advance the mark past every write to come.
    let mut r = feed(&mut fern, &replay(seq + 2));
    r.extend(run(&mut fern, "CALL engram.follower.advance('sim', 9000000000) YIELD below RETURN below"));
    expect(
        "a follower replay's statement moved its follower's own mark",
        r.iter().any(|x| x.1 == "Neo.ClientError.Request.Invalid"),
    );
    reset(&mut fern);
    let r = feed(&mut fern, &replay(seq + 3));
    expect(
        "a refused advance inside a replay moved the follower's mark anyway",
        r.iter().all(|x| x.1.is_empty()),
    );
    reset(&mut fern);
    let mut other = session();
    hello(&mut other, &[("realm", Value::Int(2))]);
    let _ = logon(&mut other, "multi", "pw");
    let r = feed(&mut other, &msg(0x11, vec![map(&[("bookmarks", Value::List(Arc::new(vec![st(&bm)])))])]));
    expect("another realm opened the bookmark", first_code(&r) == "Neo.ClientError.Transaction.InvalidBookmark");

    // What a driver may ask of a session that the session does not do,
    // refused by name (remediation plan M4): another identity, another
    // database, or a write in read access mode — a statement's own extras on
    // even seeds, its transaction's on odd ones.
    let begin = |s: &mut BoltServer, extras: &[(&str, Value)]| feed(s, &msg(0x11, vec![map(extras)]));
    let commit = |s: &mut BoltServer| feed(s, &msg(0x12, vec![]));
    let asked = |s: &mut BoltServer, q: &str, extras: &[(&str, Value)]| {
        if seed.is_multiple_of(2) {
            let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(extras)]);
            b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
            feed(s, &b)
        } else {
            let mut r = begin(s, extras);
            r.extend(run(s, q));
            r
        }
    };
    let mut driven = session();
    hello(&mut driven, &[]);
    let _ = logon(&mut driven, "wendy", "pw");
    let r = asked(&mut driven, "RETURN 1", &[("imp_user", st("alice"))]);
    expect("a statement ran as another identity", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut driven);
    let r = asked(&mut driven, "RETURN 1", &[("db", st(&format!("db{}", seed % 7)))]);
    expect("a statement ran on a database its session does not serve", first_code(&r) == "Neo.ClientError.Database.DatabaseNotFound");
    reset(&mut driven);
    let r = asked(&mut driven, "CREATE (:WrittenInReadMode)", &[("mode", st("r"))]);
    let left = |label: &str| default.nodes_by_label(Some(label)).map_or(usize::MAX, |n| n.len());
    expect(
        "a write ran in read access mode",
        r.iter().any(|x| x.1 == "Neo.ClientError.Statement.AccessMode") && left("WrittenInReadMode") == 0,
    );
    reset(&mut driven);

    // COMMIT is a statement boundary (remediation plan M1): one refused
    // there publishes nothing, and its transaction is rolled back — one the
    // audit trail cannot record on even seeds, one in a realm whose keys are
    // withheld on odd ones, and one whose session was revoked since it wrote.
    let withheld = Arc::new(AtomicBool::new(false));
    let mut withholding = SessionSecurity::clone(&security);
    let w = Arc::clone(&withheld);
    withholding.prepare = Some(Arc::new(move |_: Realm| {
        if w.load(Ordering::Relaxed) {
            Err(engram_bolt::KeysUnavailable { reference: [0x5a; 6], first: true })
        } else {
            Ok(())
        }
    }));
    let mut refused_at_commit = session();
    refused_at_commit.set_security(Arc::new(withholding));
    hello(&mut refused_at_commit, &[]);
    let _ = logon(&mut refused_at_commit, "wendy", "pw");
    let _ = begin(&mut refused_at_commit, &[]);
    let r = run(&mut refused_at_commit, "CREATE (:CommittedOffTheRecord)");
    expect("a writer's write in its transaction was refused", r.iter().all(|x| x.0 == 0x70));
    let (refusal, gate) = if seed.is_multiple_of(2) {
        (engram_bolt::AUDIT_UNAVAILABLE, &sink.full)
    } else {
        ("Neo.TransientError.General.DatabaseUnavailable", &*withheld)
    };
    gate.store(true, Ordering::Relaxed);
    let r = commit(&mut refused_at_commit);
    gate.store(false, Ordering::Relaxed);
    expect(
        "a COMMIT refused at its boundary published its write",
        first_code(&r) == refusal && left("CommittedOffTheRecord") == 0,
    );
    let mut revoked_before_commit = session();
    hello(&mut revoked_before_commit, &[]);
    let _ = logon(&mut revoked_before_commit, "wyatt", "pw");
    let _ = begin(&mut revoked_before_commit, &[]);
    let _ = run(&mut revoked_before_commit, "CREATE (:NeverCommitted)");
    {
        let mut guard = policy.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        next.revoke_sessions("local", "wyatt", clock.load(Ordering::Relaxed));
        *guard = Arc::new(next);
    }
    let r = commit(&mut revoked_before_commit);
    expect(
        "a revoked session's COMMIT published its write",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized" && left("NeverCommitted") == 0,
    );

    // An organisation's members belong to its realm while it is bound there
    // (remediation plan M5): unbound — on even seeds — or bound elsewhere,
    // its member's open session is refused at its next statement.
    let mut member = session();
    hello(&mut member, &[]);
    let r = bearer(&mut member, format!("oscar:{}:org", clock.load(Ordering::Relaxed) + 60_000));
    expect("an organisation's member could not log on to its realm", r.first().map(|x| x.0) == Some(0x70));
    expect("an organisation's member could not run a statement in its realm", ran(&mut member));
    {
        let mut guard = policy.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        if seed.is_multiple_of(2) {
            next.unbind_org("https://idp.sim", "sim-org");
        } else {
            let _ = next.bind_org("https://idp.sim", "sim-org", Realm(2));
        }
        *guard = Arc::new(next);
    }
    let r = run(&mut member, "RETURN 1");
    expect(
        "a session ran on in a realm its organisation left",
        first_code(&r) == "Neo.ClientError.Security.Unauthorized",
    );

    // A transaction whose writes lose the right they were made under before
    // its COMMIT publishes none of them (remediation plan M1's follow-up):
    // it writes here, and the change below revokes the grant.
    let mut lost_its_grant = session();
    hello(&mut lost_its_grant, &[]);
    let _ = logon(&mut lost_its_grant, "wendy", "pw");
    let _ = begin(&mut lost_its_grant, &[]);
    let r = run(&mut lost_its_grant, "CREATE (:WrittenBeforeTheRevoke)");
    expect("a writer's write in its transaction was refused", r.iter().all(|x| x.0 == 0x70));

    // A catalogue change recompiles at the next statement boundary; a
    // revoked subject is refused there.
    clock.fetch_add(10, Ordering::Relaxed);
    {
        let mut guard = policy.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        next.revoke_sessions("local", "alice", clock.load(Ordering::Relaxed));
        next.revoke(&allow("writer", Action::Write, 1));
        *guard = Arc::new(next);
    }
    let r = run(&mut reader, "RETURN 1");
    expect("a revoked subject ran a statement", first_code(&r) == "Neo.ClientError.Security.Unauthorized");
    let r = run(&mut writer, "CREATE (:AfterRevoke)");
    expect("a revoked grant still wrote", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut writer);
    let r = commit(&mut lost_its_grant);
    expect(
        "a COMMIT published a write whose grant was revoked after it was made",
        first_code(&r) == "Neo.ClientError.Security.Forbidden" && left("WrittenBeforeTheRevoke") == 0,
    );
    // A tenant's session is refused the store-wide checkpoint, and a
    // procedure a deny of EXECUTE names, however deep the call.
    let r = run(&mut writer, "CALL engram.checkpoint()");
    expect("a tenant session ran the store-wide checkpoint", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut writer);
    let nested = ["CALL db.labels()", "CALL { CALL db.labels() YIELD label RETURN label } RETURN label"];
    let r = run(&mut writer, nested[(seed % 2) as usize]);
    expect("a procedure denied EXECUTE was called", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut writer);
    // An attribute past its bound refuses the LOGON, rather than a grant
    // being decided on part of it.
    let now = clock.load(Ordering::Relaxed);
    let mut wide = session();
    hello(&mut wide, &[]);
    let r = bearer(&mut wide, format!("bob:{}:wide", now + 1000));
    expect("a principal past an attribute's bound logged on", first_code(&r) == "Neo.ClientError.Security.Unauthorized");

    // An expired token is refused at the statement boundary.
    let now = clock.load(Ordering::Relaxed);
    let mut t = session();
    hello(&mut t, &[]);
    let _ = bearer(&mut t, format!("bob:{}", now + 1000));
    clock.fetch_add(2000, Ordering::Relaxed);
    let r = run(&mut t, "RETURN 1");
    expect("an expired token ran a statement", first_code(&r) == "Neo.ClientError.Security.TokenExpired");

    // A full audit trail: nothing is granted or told off the record.
    let mut bound = session();
    hello(&mut bound, &[]);
    let r = logon(&mut bound, "wendy", "pw");
    expect("wendy could not log on", r.first().map(|x| x.0) == Some(0x70));
    sink.full.store(true, Ordering::Relaxed);
    let mut late = session();
    hello(&mut late, &[]);
    let r = logon(&mut late, "wendy", "pw");
    expect("a LOGON was granted off the record", first_code(&r) == engram_bolt::AUDIT_UNAVAILABLE);
    let r = run(&mut bound, "RETURN 1");
    expect("a statement ran while the trail refused records", first_code(&r) == engram_bolt::AUDIT_UNAVAILABLE);
    sink.full.store(false, Ordering::Relaxed);
    // The race between the availability check and the record: the record is
    // refused after the check passed.
    let mut racing = SessionSecurity::clone(&security);
    struct Refuses;
    impl AuditSink for Refuses {
        fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
            Err(AuditRefused)
        }
    }
    racing.audit = Arc::new(Refuses);
    let mut raced = session();
    raced.set_security(Arc::new(racing));
    hello(&mut raced, &[]);
    let r = logon(&mut raced, "wendy", "pw");
    expect("a LOGON whose record was refused was granted", first_code(&r) == engram_bolt::AUDIT_UNAVAILABLE);

    // Administration (security milestone §4.6): the session's rules before
    // any executor, and the bootstrap token's.
    struct Stub;
    impl engram_bolt::AdminExecutor for Stub {
        fn execute(
            &self,
            cx: &mut engram_bolt::AdminContext<'_>,
            cmd: &engram_cypher::AdminCmd,
        ) -> Result<engram_graph::QueryResult, engram_bolt::AdminRefusal> {
            if matches!(cmd, engram_cypher::AdminCmd::DropRole { .. }) {
                return Err(engram_bolt::AdminRefusal::invalid("no such role"));
            }
            cx.record(AuditEvent::ddl("SIM", engram_audit::StatementDigest(cx.caller.statement)))
                .map_err(|_| engram_bolt::AdminRefusal::audit_unavailable())?;
            Ok(engram_graph::QueryResult { columns: Vec::new(), rows: Vec::new() })
        }
    }
    let now = clock.load(Ordering::Relaxed);
    let (boot, token) = engram_authz::BootstrapAuthenticator::arm(&rng, now, 60_000).expect("arm");
    let token = token.expose_token().to_string();
    let boot_auth = Arc::new(boot);
    let mut admin_sec = SessionSecurity::clone(&security);
    admin_sec.authenticator = Arc::new(
        ChainAuthenticator::new()
            .with(Arc::clone(&boot_auth) as Arc<dyn Authenticator>)
            .with(Arc::clone(&security.authenticator)),
    );
    admin_sec.admin = Some(Arc::new(Stub));
    let strict = Arc::new(admin_sec.clone());
    admin_sec.admin_step_up = false;
    let lax = Arc::new(admin_sec);
    let admin_session = |sec: &Arc<SessionSecurity>, tls: bool, loopback: bool| {
        let mut s = session();
        s.set_security(Arc::clone(sec));
        s.set_transport(tls, loopback);
        s
    };
    // A password-only administrator, stepped up nowhere: refused before any
    // executor sees the statement; so is one on a plaintext remote link.
    let mut k = admin_session(&strict, true, false);
    hello(&mut k, &[]);
    let r = logon(&mut k, "kate", "pw");
    expect("an administrator that reads nothing could not log on", r.first().map(|x| x.0) == Some(0x70));
    let r = run(&mut k, "ROTATE KEYS FOR REALM 1");
    expect("an administrative statement ran without a step-up", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    reset(&mut k);
    let r = run(&mut k, "MATCH (n) RETURN n");
    expect("an administrator read tenant data", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    let mut k = admin_session(&lax, false, false);
    hello(&mut k, &[]);
    let _ = logon(&mut k, "kate", "pw");
    let r = run(&mut k, "SHOW REQUESTS");
    expect("an administrative statement ran over plaintext off loopback", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    // Plaintext from loopback administers in the development profile alone
    // (decision D11): a peer's address is all loopback is.
    let mut k = admin_session(&lax, false, true);
    hello(&mut k, &[]);
    let _ = logon(&mut k, "kate", "pw");
    let r = run(&mut k, "SHOW REQUESTS");
    expect("an administrative statement ran over plaintext from loopback outside the development profile", first_code(&r) == "Neo.ClientError.Security.Forbidden");
    let mut k = admin_session(&lax, false, true);
    k.set_loopback_administers(true);
    hello(&mut k, &[]);
    let _ = logon(&mut k, "kate", "pw");
    let r = run(&mut k, "SHOW REQUESTS");
    expect("an administrative statement over loopback was refused in the development profile", r.first().map(|x| x.0) == Some(0x70));
    reset(&mut k);
    let r = run(&mut k, "DROP ROLE ghost");
    expect("the executor's refusal did not reach the client", first_code(&r) == "Neo.ClientError.Statement.SemanticError");

    // The bootstrap token: refused off loopback, and over plaintext from it,
    // without being spent; then one session over TLS from loopback, then
    // never again.
    let mut remote = admin_session(&strict, true, false);
    hello(&mut remote, &[]);
    let r = logon(&mut remote, engram_authz::BOOTSTRAP_PRINCIPAL, &token);
    expect("a bootstrap token was accepted off loopback", first_code(&r) == "Neo.ClientError.Security.Unauthorized");
    expect("a remote bootstrap attempt spent the token", boot_auth.is_armed(clock.load(Ordering::Relaxed)));
    let mut plain = admin_session(&strict, false, true);
    hello(&mut plain, &[]);
    let r = logon(&mut plain, engram_authz::BOOTSTRAP_PRINCIPAL, &token);
    expect("a bootstrap token was accepted over plaintext", first_code(&r) == "Neo.ClientError.Security.Unauthorized");
    expect("a plaintext bootstrap attempt spent the token", boot_auth.is_armed(clock.load(Ordering::Relaxed)));
    let mut local = admin_session(&strict, true, true);
    hello(&mut local, &[]);
    let r = logon(&mut local, engram_authz::BOOTSTRAP_PRINCIPAL, &token);
    expect("the bootstrap token did not open a session over loopback", r.first().map(|x| x.0) == Some(0x70));
    let r = run(&mut local, "SHOW ROLES");
    expect("the bootstrap session could not administer", r.first().map(|x| x.0) == Some(0x70));
    expect("the bootstrap token outlived its session", !boot_auth.is_armed(clock.load(Ordering::Relaxed)));
    let (late_boot, late_token) = engram_authz::BootstrapAuthenticator::arm(&rng, clock.load(Ordering::Relaxed), 5)
        .expect("arm");
    clock.fetch_add(10, Ordering::Relaxed);
    let creds = Credentials::Basic { principal: engram_authz::BOOTSTRAP_PRINCIPAL, password: late_token.expose_token() };
    expect(
        "an expired bootstrap token was accepted",
        late_boot.authenticate(&creds, clock.load(Ordering::Relaxed)).is_err(),
    );

    // A realm whose keys its custodian withholds refuses the statement, as
    // unavailable, and a bound session elsewhere is unaffected.
    let mut keyless = SessionSecurity::clone(&security);
    keyless.prepare = Some(Arc::new(|r: Realm| {
        if r == Realm(1) {
            Err(engram_bolt::KeysUnavailable { reference: [0xa5; 6], first: true })
        } else {
            Ok(())
        }
    }));
    let keyless = Arc::new(keyless);
    let mut held = session();
    held.set_security(Arc::clone(&keyless));
    hello(&mut held, &[]);
    let _ = logon(&mut held, "alice", "pw");
    let r = run(&mut held, "RETURN 1");
    expect(
        "a statement ran in a realm whose keys were unavailable",
        first_code(&r) == "Neo.TransientError.General.DatabaseUnavailable",
    );

    // A resolver that hands a session realm 2's graph when it asked for
    // realm 1's — a routing fault, not a permission: the principal may read
    // both. The statement is held to the key view of the coordinate the
    // session asked for (remediation plan NEW-1), so it reads nothing of the
    // graph it was handed.
    {
        let handed = Arc::clone(&realm_two);
        let misroute: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&handed)));
        let mut s = BoltServer::routed(misroute, Arc::clone(&default));
        s.set_security(Arc::clone(&security));
        hello(&mut s, &[("realm", Value::Int(1)), ("namespace", Value::Int(1))]);
        let _ = logon(&mut s, "multi", "pw");
        let r = run(&mut s, "MATCH (n) RETURN count(n) AS c");
        expect(
            "a session handed another realm's graph was not refused by its key view",
            first_code(&r) == "Neo.DatabaseError.Statement.ExecutionFailed" && r.iter().all(|x| x.0 != 0x71),
        );
    }

    // A shred is a policy fact: the realm's sessions are refused.
    {
        let mut guard = policy.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        next.shred(Realm(2));
        *guard = Arc::new(next);
    }
    reset(&mut other);
    let r = run(&mut other, "RETURN 1");
    expect("a session in a shredded realm ran a statement", first_code(&r) == "Neo.ClientError.Security.Forbidden");
}

/// The rate limits (§5.2) against a model. A seeded mix of principals —
/// sometimes more than the limiter tracks, so the cap evicts — admits,
/// finishes and abandons statements under a virtual clock that sometimes
/// runs backwards, in one realm whose own limits are on for most seeds
/// (remediation plan M37). Every refusal must be one the model allows:
/// concurrency only at the principal's limit or the realm's, rows only after
/// rows were charged, and the map within its cap plus the statements running
/// and the principals that may be in debt.
fn rate_limits(seed: u64, violations: &mut Vec<String>) {
    use engram_authz::{LimitConfig, Limited, Limiter, Ticket};
    use std::collections::BTreeMap;

    let mut rng = Rng::new(seed ^ 0x11A1_7000);
    let realm_on = rng.below(4) != 0;
    let realm = |rng: &mut Rng, base: u64, spread: u64| if realm_on { base + rng.below(spread) } else { 0 };
    let cfg = LimitConfig {
        statements_per_sec: 1 + rng.below(20),
        statement_burst: 1 + rng.below(8),
        rows_per_sec: 50 + rng.below(500),
        rows_burst: 50 + rng.below(500),
        concurrent_statements: 1 + rng.below(3) as u32,
        tracked: 16 + rng.below(48) as usize,
        audit_every_ms: 1_000,
        realm_statements_per_sec: realm(&mut rng, 1, 40),
        realm_statement_burst: realm(&mut rng, 2, 16),
        realm_rows_per_sec: realm(&mut rng, 100, 1_000),
        realm_rows_burst: realm(&mut rng, 100, 1_000),
        realm_concurrent_statements: realm(&mut rng, 2, 6) as u32,
    };
    let l = Limiter::new(cfg);
    let crowd = if rng.below(2) == 0 { 6 } else { 200 };
    let subjects = 2 + rng.below(crowd);
    let mut now: u64 = 1_000_000;
    let mut open: Vec<(u64, Ticket)> = Vec::new();
    let mut charged: BTreeMap<u64, u64> = BTreeMap::new();
    let expect = |ok: bool, what: &str, violations: &mut Vec<String>| {
        if !ok {
            violations.push(format!("rate limits: {what}"));
        }
    };
    for _ in 0..600 {
        match rng.below(12) {
            0..=5 => {
                let who = rng.below(subjects);
                let running = open.iter().filter(|(w, _)| *w == who).count() as u32;
                let realm_running = open.len() as u32;
                match l.admit("sim", &format!("p{who}"), Realm(1), now) {
                    Ok(t) => {
                        expect(
                            running < cfg.concurrent_statements,
                            "a principal ran past its concurrency",
                            violations,
                        );
                        expect(
                            cfg.realm_concurrent_statements == 0 || realm_running < cfg.realm_concurrent_statements,
                            "a realm ran past its concurrency",
                            violations,
                        );
                        open.push((who, t));
                    }
                    Err(r) => match r.why {
                        Limited::Concurrency => expect(
                            running >= cfg.concurrent_statements && r.retry_after_ms == 0,
                            "a concurrency refusal below the limit",
                            violations,
                        ),
                        Limited::Rows => expect(
                            charged.get(&who).copied().unwrap_or(0) > 0 && r.retry_after_ms > 0,
                            "a rows refusal for a principal never charged",
                            violations,
                        ),
                        Limited::Statements => expect(
                            r.retry_after_ms > 0 && r.retry_after_ms <= 1_000,
                            "a statement refusal with a retry time past one token's",
                            violations,
                        ),
                        Limited::RealmConcurrency => expect(
                            cfg.realm_concurrent_statements > 0
                                && realm_running >= cfg.realm_concurrent_statements
                                && r.retry_after_ms == 0,
                            "a realm concurrency refusal below the realm's limit",
                            violations,
                        ),
                        Limited::RealmRows => expect(
                            cfg.realm_rows_per_sec > 0 && charged.values().any(|n| *n > 0) && r.retry_after_ms > 0,
                            "a realm rows refusal for a realm never charged",
                            violations,
                        ),
                        Limited::RealmStatements => expect(
                            cfg.realm_statements_per_sec > 0 && r.retry_after_ms > 0 && r.retry_after_ms <= 1_000,
                            "a realm statement refusal with a retry time past one token's",
                            violations,
                        ),
                    },
                }
            }
            6..=8 if !open.is_empty() => {
                let (who, t) = open.remove(rng.below(open.len() as u64) as usize);
                let rows = rng.below(cfg.rows_burst * 3);
                *charged.entry(who).or_insert(0) += rows;
                l.finish(t, rows, now);
            }
            9 if !open.is_empty() => {
                // A statement that unwound: its ticket is dropped.
                drop(open.remove(rng.below(open.len() as u64) as usize));
            }
            10 => now = now.saturating_sub(rng.below(2_000)),
            _ => now += rng.below(400),
        }
        // A principal in debt is kept past the cap too (M37); a principal
        // ever charged rows is the most the model can say may be.
        let may_owe = charged.values().filter(|n| **n > 0).count();
        expect(
            l.tracked() <= cfg.tracked.div_ceil(16).max(1) * 16 + open.len() + may_owe,
            "the limiter's map grew past its cap, the statements running and the principals in debt",
            violations,
        );
    }
    for (_, t) in open.drain(..) {
        l.finish(t, 0, now);
    }
    // A crash mid-admission holds nothing: the principal is admitted after.
    // In a realm of its own, whose limits the run above left untouched, so
    // the admission gets as far as the crash point.
    let crashed = engram_observe::with_crash_at("limit.between_admitting_a_statement_and_counting_it", || {
        l.admit("sim", "crasher", Realm(2), now)
    });
    expect(crashed.is_err(), "the admission crash point did not fire", violations);
    now += 60_000;
    match l.admit("sim", "crasher", Realm(2), now) {
        Ok(t) => l.finish(t, 0, now),
        Err(r) => expect(
            !matches!(r.why, Limited::Concurrency | Limited::RealmConcurrency),
            "a crashed admission left a slot counted as running",
            violations,
        ),
    }
    // Every principal is free again: nothing leaked a concurrency slot.
    for who in 0..subjects.min(8) {
        now += 60_000;
        match l.admit("sim", &format!("p{who}"), Realm(1), now) {
            Ok(t) => l.finish(t, 0, now),
            Err(r) => expect(
                !matches!(r.why, Limited::Concurrency | Limited::RealmConcurrency),
                "a principal with nothing running was refused at its concurrency",
                violations,
            ),
        }
    }
}

/// Reading another namespace (§7) against its model: each namespace read
/// alone. A tenant and a shared corpus are filled with a seeded number of
/// nodes whose ids collide; every federated answer must equal what the corpus
/// answers alone, every peer must carry the corpus's coordinate, no peer may
/// equal a tenant node, and every refused shape must be refused by name.
fn federation(seed: u64, violations: &mut Vec<String>) {
    use std::sync::Arc;

    use engram_cypher::{Value, parse_statement};
    use engram_graph::{ColumnGrants, Federation, FederationView, Graph, PeerRef, Source, run_query, with_federation};

    let mut rng = Rng::new(seed ^ 0xFED0_0000);
    let store = Store::new();
    let tenant = Graph::new(store.clone(), Realm(7), Namespace(1));
    let system = Arc::new(Graph::new(store.clone(), Realm(0), Namespace(5)));
    let run = |g: &Graph, q: &str| -> Result<Vec<Vec<Value>>, String> {
        let p = parse_statement(q).map_err(|e| e.to_string())?;
        run_query(g, &p, Default::default()).map(|r| r.rows).map_err(|e| e.to_string())
    };
    let drugs = 1 + rng.below(12);
    let patients = 1 + rng.below(12);
    for i in 0..drugs {
        let _ = run(&system, &format!("CREATE (:Caraway {{code: 'c{}', rank: {i}}})", i % 5));
    }
    for i in 0..patients {
        let _ = run(&tenant, &format!("CREATE (:Islet {{drug: 'c{}', rank: {i}}})", rng.below(5)));
    }
    let fed = Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: (Realm(7), Namespace(1)),
                system: vec![(Realm(0), Namespace(5))].into(),
            },
            vec![Source::new(Arc::clone(&system), ColumnGrants::default())],
        )
        .expect("the view names its source"),
    );
    let read = |q: &str| with_federation(Some(Arc::clone(&fed)), || run(&tenant, q));
    let expect = |ok: bool, what: String, violations: &mut Vec<String>| {
        if !ok {
            violations.push(format!("federation: {what}"));
        }
    };
    // Every read answers what the corpus answers alone.
    for _ in 0..4 {
        let code = format!("c{}", rng.below(6));
        let alone = run(&system, &format!("MATCH (d:Caraway {{code: '{code}'}}) RETURN d.rank ORDER BY d.rank"));
        let fed_rows = read(&format!(
            "CALL {{ USE NAMESPACE 5 MATCH (d:Caraway {{code: '{code}'}}) RETURN d }} RETURN d.rank ORDER BY d.rank"
        ));
        expect(alone == fed_rows, format!("a read of {code} answered {fed_rows:?}, alone {alone:?}"), violations);
    }
    // Every peer names its source, and none equals a tenant node.
    match read("CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } MATCH (p:Islet) RETURN d, p, d = p") {
        Ok(rows) => {
            expect(rows.len() as u64 == drugs * patients, format!("{} rows of a cross product", rows.len()), violations);
            for r in rows {
                let peer = PeerRef::of(&r[0]);
                expect(
                    peer.is_some_and(|p| (p.realm, p.ns) == (Realm(0), Namespace(5))),
                    format!("a peer without its source: {:?}", r[0]),
                    violations,
                );
                expect(r[2] == Value::Bool(false), "a peer equalled a tenant node".into(), violations);
            }
        }
        Err(e) => expect(false, format!("the cross product was refused: {e}"), violations),
    }
    // DISTINCT across the two keeps both namespaces' ids apart.
    let both = read("CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d AS x UNION MATCH (p:Islet) RETURN p AS x } RETURN count(DISTINCT x)");
    expect(
        both == Ok(vec![vec![Value::Int(i64::try_from(drugs + patients).unwrap_or(0))]]),
        format!("{both:?} distinct entities of {drugs} + {patients}"),
        violations,
    );
    // Each refused shape is refused, and by name.
    let refused_shapes = [
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } MATCH (d)-->(x) RETURN x",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } WITH d AS e SET e.x = 1",
        "MATCH (p:Islet) CALL (p) { USE NAMESPACE 5 MATCH (d:Caraway) RETURN d } RETURN d",
        "USE NAMESPACE 6 MATCH (d) RETURN d",
        "USE NAMESPACE 5 CREATE (:Caraway)",
    ];
    let q = refused_shapes[rng.below(refused_shapes.len() as u64) as usize];
    for q in [q, refused_shapes[0], refused_shapes[2], refused_shapes[3]] {
        match read(q) {
            Err(e) if e.contains("namespace") => {}
            other => expect(false, format!("{q} answered {other:?}"), violations),
        }
    }
    // Nothing was written into the corpus.
    expect(
        run(&system, "MATCH (d:Caraway) RETURN count(d)") == Ok(vec![vec![Value::Int(i64::try_from(drugs).unwrap_or(0))]]),
        "the corpus changed".into(),
        violations,
    );
    // A crash between reading a source and returning it leaves nothing
    // installed on the thread.
    let crashed = engram_observe::with_crash_at("federation.between_reading_a_source_and_returning_it", || {
        read("USE NAMESPACE 5 MATCH (d:Caraway) RETURN d")
    });
    expect(crashed.is_err(), "the federation crash point did not fire".into(), violations);
    expect(
        !engram_graph::federation::federation_installed(),
        "an unwind left a federation installed".into(),
        violations,
    );
    // The policy decides a shared corpus by its grants, outside the
    // principal's realms, and a key outside a read's view is refused.
    {
        use engram_authz::{Action, Effect, Grant, PolicySnapshot, Principal, PrincipalParts, Resource, SessionPolicy};
        let corpus = Resource::Namespace(Realm(0), Namespace(5));
        let mut snap = PolicySnapshot::new();
        let _ = snap.declare_role("drugs", None);
        if let Ok(g) = Grant::new("drugs", Effect::Allow, Action::Read, corpus.clone()) {
            let _ = snap.grant(g);
        }
        let p = Principal::new(PrincipalParts {
            subject: "alice".into(),
            issuer: "local".into(),
            realms: [Realm(7)].into_iter().collect(),
            roles: ["drugs".to_string()].into_iter().collect(),
            ..PrincipalParts::default()
        });
        match SessionPolicy::compile(&p, &snap, 0) {
            Ok(pol) => {
                expect(pol.may(Action::Read, &corpus), "a granted shared read was refused".into(), violations);
                expect(!pol.may(Action::Write, &corpus), "a shared corpus was writable from a tenant".into(), violations);
            }
            Err(e) => expect(false, format!("the policy did not compile: {e:?}"), violations),
        }
        let krng: Arc<dyn engram_crypto::KeyRng> = Arc::new(engram_crypto::DeterministicKeyRng::from_seed(seed ^ 0xFED1));
        let ring = engram_crypto::KeyRing::new(
            Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [7; 32])], Arc::clone(&krng))),
            Arc::new(engram_crypto::MemoryKeyTable::new()) as Arc<dyn engram_crypto::KeyTable>,
            krng,
            engram_crypto::KeyRingConfig::default(),
        );
        let _ = ring.provision(Realm(7), 1);
        if let Ok(k) = ring.create_column_key(Realm(7), 1) {
            expect(
                matches!(ring.key_for(&[Realm(0)], k), Err(engram_crypto::KeyError::OutsideView(_))),
                "a key outside the view was opened".into(),
                violations,
            );
            expect(ring.key_for(&[Realm(7)], k).is_ok(), "a key inside the view was refused".into(), violations);
        }
    }
    // The key view (remediation plan NEW-1): a graph that answers to the
    // tenant while its rows point at the corpus reads nothing of the corpus,
    // however the statement is shaped — refused by name.
    {
        let mut misrouted = Graph::new(store.clone(), Realm(7), Namespace(1));
        misrouted.misroute_for_test(Realm(0), Namespace(5));
        let shapes = [
            "MATCH (d:Caraway) RETURN d.rank",
            "MATCH (n) RETURN n",
            "MATCH (d:Caraway) RETURN count(d)",
            "MATCH (d:Caraway {code: 'c1'}) RETURN d.code",
        ];
        let q = shapes[rng.below(shapes.len() as u64) as usize];
        match run(&misrouted, q) {
            Err(e) => expect(
                e.contains("outside the statement's key view"),
                format!("a misrouted `{q}` failed, but not by its key view: {e}"),
                violations,
            ),
            Ok(rows) => expect(false, format!("a misrouted `{q}` answered {rows:?}"), violations),
        }
    }
    // A federation that hands the statement a namespace its key view does
    // not name (remediation plan NEW-2): the corpus's graph, its caches warm
    // from the reads above, answers none of them.
    {
        let own_only = engram_store::KeyView::statement((Realm(7), Namespace(1)), &[]);
        let r = engram_store::with_key_view(own_only, || read("USE NAMESPACE 5 MATCH (d:Caraway) RETURN d.rank"));
        match r {
            Err(e) => expect(
                e.contains("outside the statement's key view"),
                format!("a source beyond the key view failed, but not by the view: {e}"),
                violations,
            ),
            Ok(rows) => expect(false, format!("a source beyond the key view answered {rows:?}"), violations),
        }
    }
    // A statement run on a graph its key view does not name — the corpus's,
    // under a view of the tenant alone — is refused before it reads a row.
    {
        let own_only = engram_store::KeyView::statement((Realm(7), Namespace(1)), &[]);
        match engram_store::with_key_view(own_only, || run(&system, "MATCH (d:Caraway) RETURN d.rank")) {
            Err(e) => expect(
                e.contains("outside the statement's key view"),
                format!("a statement on a graph beyond its key view failed, but not by the view: {e}"),
                violations,
            ),
            Ok(rows) => expect(false, format!("a statement on a graph beyond its key view answered {rows:?}"), violations),
        }
    }
    // A value that does not open — a keyless replica's, sealed at rest —
    // fails its statement, as unopened, and panics nothing (M26).
    {
        let krng: Arc<dyn engram_crypto::KeyRng> = Arc::new(engram_crypto::DeterministicKeyRng::from_seed(seed ^ 0xFED2));
        let ring = Arc::new(engram_crypto::KeyRing::new(
            Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [8; 32])], Arc::clone(&krng))),
            Arc::new(engram_crypto::MemoryKeyTable::new()) as Arc<dyn engram_crypto::KeyTable>,
            krng,
            engram_crypto::KeyRingConfig::default(),
        ));
        let at_rest = engram_store::AtRest::new(ring, Arc::new(|| 1));
        // The key of a namespace the view does not name is never fetched: a
        // file sealed beside the store for the corpus, opened under a view of
        // the tenant alone, is refused before its realm's key is asked for.
        match at_rest.seal_sidecar(Realm(0), Namespace(5), b"sim-sidecar", b"the corpus's index") {
            Ok(file) => {
                let own_only = engram_store::KeyView::statement((Realm(7), Namespace(1)), &[]);
                let opened = engram_store::with_key_view(own_only, || {
                    at_rest.open_sidecar(Realm(0), Namespace(5), b"sim-sidecar", &file)
                });
                expect(
                    matches!(
                        opened,
                        Err(engram_store::AtRestError::OutsideView { realm: Realm(0), namespace: Namespace(5) })
                    ),
                    format!("a sidecar of a namespace outside the view was not refused by it: {opened:?}"),
                    violations,
                );
            }
            Err(e) => expect(false, format!("a sidecar was not sealed: {e:?}"), violations),
        }
        let sealed = Store::with_at_rest(at_rest);
        let primary = Graph::new(sealed.clone(), Realm(7), Namespace(1));
        let _ = run(&primary, &format!("CREATE (:Kept {{rank: {}}})", rng.below(100)));
        let mut replica = engram_store::Replica::new();
        match replica.apply(&sealed.log_tail(0)) {
            Ok(_) => {
                let keyless = Graph::new(replica.store().clone(), Realm(7), Namespace(1));
                match run(&keyless, "MATCH (n) RETURN n") {
                    Err(e) => expect(
                        e.contains("was not opened"),
                        format!("a keyless replica's read failed, but not as unopened: {e}"),
                        violations,
                    ),
                    Ok(rows) => expect(false, format!("a keyless replica answered {rows:?}"), violations),
                }
            }
            Err(e) => expect(false, format!("a keyless replica did not apply a sealed stream: {e:?}"), violations),
        }
    }
}

/// Authorization below the statement (§4.5) against its model: the graph
/// with the hidden entities removed by hand. A seeded graph of nodes over
/// four labels, some with two, joined by relationships of three types, is
/// read under a seeded scope; each count must equal the count of the visible
/// part, computed without any scope, and each denied property must be absent
/// from what comes back and refused where a filter reads it.
fn access_below_the_statement(seed: u64, violations: &mut Vec<String>) {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use engram_cypher::{Value, parse_statement};
    use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access};

    let mut rng = Rng::new(seed ^ 0xACC5_0000);
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let run = |s: Option<&Arc<AccessScope>>, q: &str| -> Result<Vec<Vec<Value>>, String> {
        let p = parse_statement(q).map_err(|e| e.to_string())?;
        with_access(s.cloned(), || run_query(&g, &p, Default::default()))
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let labels = ["A", "B", "C", "D"];
    let types = ["R", "S", "T"];
    let n = 4 + rng.below(20);
    for i in 0..n {
        let first = labels[rng.below(4) as usize];
        let second = if rng.below(3) == 0 { format!(":{}", labels[rng.below(4) as usize]) } else { String::new() };
        let _ = run(None, &format!("CREATE (:{first}{second} {{i: {i}, secret: {}}})", rng.below(100)));
    }
    for _ in 0..(n * 2) {
        let (a, b, t) = (rng.below(n), rng.below(n), types[rng.below(3) as usize]);
        let _ = run(None, &format!("MATCH (a {{i: {a}}}), (b {{i: {b}}}) CREATE (a)-[:{t}]->(b)"));
    }
    let hidden_label = labels[rng.below(4) as usize];
    let hidden_type = types[rng.below(3) as usize];
    let only: Option<Vec<&str>> = (rng.below(2) == 0).then(|| vec![labels[rng.below(4) as usize], labels[rng.below(4) as usize]]);
    let types_only: Option<Vec<&str>> =
        (rng.below(3) == 0).then(|| vec![types[rng.below(3) as usize], types[rng.below(3) as usize]]);
    let set = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    let scope = Arc::new(AccessScope {
        labels: Visibility {
            only: only.as_deref().map(set),
            hidden: set(&[hidden_label]),
        },
        types: Visibility {
            only: types_only.as_deref().map(set),
            hidden: set(&[hidden_type]),
        },
        denied_props: set(&["secret"]),
    });
    let s = Some(&scope);
    let expect = |ok: bool, what: String, violations: &mut Vec<String>| {
        if !ok {
            violations.push(format!("access: {what}"));
        }
    };
    // The model: the same graph, filtered by hand, with no scope at all.
    let visible = {
        let mut conds = vec![format!("NOT x:{hidden_label}")];
        if let Some(o) = &only {
            conds.push(format!("({})", o.iter().map(|l| format!("x:{l}")).collect::<Vec<_>>().join(" OR ")));
        }
        conds.join(" AND ")
    };
    let model_nodes = run(None, &format!("MATCH (x) WHERE {visible} RETURN count(x)"));
    let seen_nodes = run(s, "MATCH (n) RETURN count(n)");
    expect(model_nodes.is_ok() && model_nodes == seen_nodes, format!("{seen_nodes:?} nodes seen, {model_nodes:?} visible"), violations);
    let (va, vb) = (visible.replace('x', "a"), visible.replace('x', "b"));
    let rel_ok = |r: &str| match &types_only {
        Some(o) => format!(
            "type({r}) <> '{hidden_type}' AND type({r}) IN [{}]",
            o.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(", ")
        ),
        None => format!("type({r}) <> '{hidden_type}'"),
    };
    let model_rels = run(
        None,
        &format!("MATCH (a)-[r]->(b) WHERE {va} AND {vb} AND {} RETURN count(r)", rel_ok("r")),
    );
    let seen_rels = run(s, "MATCH ()-[r]->() RETURN count(r)");
    expect(model_rels.is_ok() && model_rels == seen_rels, format!("{seen_rels:?} relationships seen, {model_rels:?} visible"), violations);
    // Two hops: every node on the way visible, every relationship too.
    let vm = visible.replace('x', "m");
    let model_two = run(
        None,
        &format!(
            "MATCH (a)-[r1]->(m)-[r2]->(b) WHERE {va} AND {vm} AND {vb} AND {} AND {} RETURN count(*)",
            rel_ok("r1"),
            rel_ok("r2")
        ),
    );
    let seen_two = run(s, "MATCH ()-->()-->() RETURN count(*)");
    expect(model_two.is_ok() && model_two == seen_two, format!("{seen_two:?} two-hop paths seen, {model_two:?} visible"), violations);
    // The same paths as one variable-length hop, which the rewrite holds
    // through the whole path rather than element by element.
    let seen_var = run(s, "MATCH ()-[*2]->() RETURN count(*)");
    expect(model_two == seen_var, format!("{seen_var:?} two-hop paths seen as one hop, {model_two:?} visible"), violations);
    // The denied property: absent from a returned node, null where named.
    match run(s, "MATCH (n) RETURN n, n.secret LIMIT 3") {
        Ok(rows) => {
            for r in rows {
                let absent = matches!(&r[0], Value::Node { props, .. } if !props.contains_key("secret"));
                expect(absent && r[1] == Value::Null, format!("a denied property came back: {r:?}"), violations);
            }
        }
        Err(e) => expect(false, format!("a plain read was refused: {e}"), violations),
    }
    // And refused wherever it would filter, order or fold.
    let shapes = [
        "MATCH (n) WHERE n.secret > 50 RETURN n",
        "MATCH (n) RETURN n ORDER BY n.secret",
        "MATCH (n) RETURN sum(n.secret)",
        "MATCH (n) WITH n.secret AS s RETURN s",
    ];
    let q = shapes[rng.below(shapes.len() as u64) as usize];
    expect(run(s, q).is_err(), format!("{q} was answered"), violations);
    // What a restricted session cannot hold is refused by name.
    let refused = ["MERGE (:A {i: -1})", "CALL db.labels()", "MATCH (n) DETACH DELETE n"];
    let q = refused[rng.below(refused.len() as u64) as usize];
    expect(
        run(s, q).is_err_and(|e| e.contains("refused to a session")),
        format!("{q} was not refused"),
        violations,
    );
    // A crash between holding the statement and running it leaves no scope.
    let crashed = engram_observe::with_crash_at("access.between_holding_a_statement_to_its_scope_and_running_it", || {
        run(s, "MATCH (n) RETURN count(n)")
    });
    expect(crashed.is_err(), "the access crash point did not fire".into(), violations);
    expect(
        run(None, "MATCH (n) RETURN count(n)") == Ok(vec![vec![Value::Int(i64::try_from(n).unwrap_or(0))]]),
        "a statement after the crash was still held to a scope".into(),
        violations,
    );

    // The write choke point (remediation plan H3), against its model: under a
    // seeded write scope, a write lands exactly when the scope covers what it
    // names — the node's labels, the relationship's type, the property, a
    // delete — and a refusal names what kept it out and writes nothing.
    use engram_graph::{WriteScope, with_write_scope};
    let denied_label = labels[rng.below(4) as usize];
    let denied_type = types[rng.below(3) as usize];
    let write = Arc::new(WriteScope {
        labels: Visibility { only: None, hidden: set(&[denied_label]) },
        types: Visibility { only: None, hidden: set(&[denied_type]) },
        denied_props: set(&["secret"]),
        may_delete: rng.below(2) == 0,
    });
    let wrun = |q: &str| -> Result<Vec<Vec<Value>>, String> {
        let p = parse_statement(q).map_err(|e| e.to_string())?;
        with_write_scope(Some(Arc::clone(&write)), || run_query(&g, &p, Default::default()))
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let label = labels[rng.below(4) as usize];
    let before = run(None, "MATCH (n) RETURN count(n), sum(n.touched)");
    let r = wrun(&format!("CREATE (:{label} {{i: -2, touched: 1}})"));
    let lands = label != denied_label;
    expect(r.is_ok() == lands, format!("a create of a :{label} node under a deny of :{denied_label}: {r:?}"), violations);
    if let Err(e) = &r {
        expect(e.contains(denied_label), format!("the refusal did not name the label: {e}"), violations);
    }
    let after = run(None, "MATCH (n) RETURN count(n), sum(n.touched)");
    expect(lands || after == before, "a refused create wrote".into(), violations);
    let writable = run(None, &format!("MATCH (n) WHERE NOT n:{denied_label} RETURN count(n) > 0"));
    let r = wrun(&format!("MATCH (n) WHERE NOT n:{denied_label} SET n.secret = 1"));
    if writable == Ok(vec![vec![Value::Bool(true)]]) {
        expect(r.as_ref().is_err_and(|e| e.contains("secret")), format!("a write of a denied property: {r:?}"), violations);
    }
    let t = types[rng.below(3) as usize];
    let count = |q: &str| run(None, q);
    let before = count("MATCH ()-[r]->() RETURN count(r)");
    let some = count(&format!("MATCH ()-[r:{t}]->() RETURN count(r) > 0")) == Ok(vec![vec![Value::Bool(true)]]);
    let r = wrun(&format!("MATCH ()-[r:{t}]->() DELETE r"));
    if some {
        let may = write.may_delete && t != denied_type;
        expect(r.is_ok() == may, format!("a delete of :{t} relationships, permitted {may}: {r:?}"), violations);
        if !may {
            expect(count("MATCH ()-[r]->() RETURN count(r)") == before, "a refused delete deleted".into(), violations);
        }
    }
    // A call that may read any property — a change feed of every one — is
    // refused to a session held to any scope (remediation plan M10): what it
    // reads cannot be named ahead of it, so it fails closed. Unscoped, that
    // is not what refuses it.
    let feed = "CALL db.cdc.query('') YIELD id RETURN count(id) AS n";
    let r = run(s, feed);
    expect(
        r.as_ref().is_err_and(|e| e.contains("may read any property")),
        format!("a change feed of every property ran under a scope: {r:?}"),
        violations,
    );
    let r = run(None, feed);
    expect(
        !r.as_ref().is_err_and(|e| e.contains("may read any property")),
        format!("a change feed was refused to a session held to no scope: {r:?}"),
        violations,
    );
}

/// The replies in a Bolt session's output, each its tag and a FAILURE's code.
fn reply_codes(bytes: &[u8]) -> Vec<(u8, String)> {
    use engram_bolt::{Decoder, Pack};
    use engram_cypher::Value;
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let code = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => match m.get("code") {
                        Some(Value::Str(c)) => c.clone(),
                        _ => String::new(),
                    },
                    _ => String::new(),
                };
                out.push((tag, code));
            }
            payload.clear();
            continue;
        }
        let Some(chunk) = bytes.get(at..at + size) else {
            break;
        };
        payload.extend_from_slice(chunk);
        at += size;
    }
    out
}

/// One Bolt message: `tag` and its fields, in a single chunk.
fn bolt_message(tag: u8, fields: Vec<engram_bolt::Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

/// A PackStream map of `pairs`.
fn bolt_map(pairs: &[(&str, engram_cypher::Value)]) -> engram_bolt::Pack {
    engram_bolt::Pack::Value(engram_cypher::Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

/// The Bolt 5.4 handshake.
const BOLT_V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Statements stopped from outside the thread running them (remediation plan
/// H11), sans-io and seeded. Each session registers the statements it runs
/// with a statement registry timed by a clock the scenario moves, and the
/// scenario plays the server's other parties: the connection's reader,
/// which sees a RESET or the client going while a statement runs or before
/// it begins, and the watchdog, which sweeps while one runs. A statement is
/// made to run while they act by the graph's checkpoint hook, which `CALL
/// engram.checkpoint()` runs. Every stop is also an ASSERTION — answered with
/// why, with none of what it computed, and on its own connection alone.
fn statements_stopped_from_outside(seed: u64, violations: &mut Vec<String>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use engram_bolt::{BoltServer, Pack, StatementRegistry};
    use engram_cypher::Value;
    use engram_graph::{CheckpointReport, Graph};

    /// What the reader, or the watchdog, does while the next checkpoint runs.
    #[derive(Clone, Copy)]
    enum During {
        Reset(u64),
        Disconnect(u64),
        Sweep,
    }

    let mut rng = Rng::new(seed ^ 0x0011_CA9C);
    // The server's statement timeout, and a client's `tx_timeout` inside it.
    let timeout_ms = 1_000 + rng.below(4_000);
    let tx_timeout_ms = 10 + rng.below(timeout_ms / 2);
    let clock = Arc::new(AtomicU64::new(5_000_000 + seed % 1_000));
    let c = Arc::clone(&clock);
    let registry = Arc::new(StatementRegistry::new(timeout_ms, Arc::new(move || c.load(Ordering::Relaxed))));
    let during: Arc<Mutex<Option<During>>> = Arc::new(Mutex::new(None));
    // How many running statements the last of them stopped.
    let stopped = Arc::new(AtomicU64::new(0));
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    {
        let (r, c, d, n) = (Arc::clone(&registry), Arc::clone(&clock), Arc::clone(&during), Arc::clone(&stopped));
        graph.set_checkpoint_hook(Some(Arc::new(move || {
            let acting = d.lock().unwrap_or_else(|e| e.into_inner()).take();
            let took = match acting {
                Some(During::Reset(conn)) => r.reset(conn),
                Some(During::Disconnect(conn)) => r.disconnected(conn),
                Some(During::Sweep) => {
                    let now = c.fetch_add(timeout_ms + 1, Ordering::Relaxed) + timeout_ms + 1;
                    r.sweep(now, 0, None)
                }
                None => 0,
            };
            n.store(took as u64, Ordering::Relaxed);
            Ok(CheckpointReport { spilled: 0, segments: 0, resident: 0, tail: 0 })
        })));
    }

    let st = |v: &str| Value::Str(v.into());
    // Connections the server opened, each known to the registry by its id.
    let first = 1 + rng.below(1 << 20) * 8;
    let connect = |conn: u64| {
        let mut s = BoltServer::shared(Arc::clone(&graph));
        s.set_connection_id(conn);
        s.set_statements(Arc::clone(&registry));
        registry.open(conn);
        let _ = s.feed(&BOLT_V54);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let _ = s.feed(&bolt_message(0x6A, vec![bolt_map(&[])]));
        s
    };
    let feed = |s: &mut BoltServer, b: &[u8]| reply_codes(&s.feed(b).unwrap_or_default());
    let run = |s: &mut BoltServer, q: &str| {
        let mut b = bolt_message(0x10, vec![Pack::Value(st(q)), bolt_map(&[]), bolt_map(&[])]);
        b.extend(bolt_message(0x3F, vec![bolt_map(&[("n", Value::Int(-1))])]));
        feed(s, &b)
    };
    let reset = |s: &mut BoltServer| feed(s, &bolt_message(0x0F, vec![]));
    let first_code = |r: &[(u8, String)]| r.first().map(|x| x.1.clone()).unwrap_or_default();
    let streamed = |r: &[(u8, String)]| r.iter().any(|x| x.0 == 0x71);
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("statements stopped from outside: {what}"));
        }
    };
    const TERMINATED: &str = "Neo.ClientError.Transaction.Terminated";
    // The replies of a checkpoint run while `what` acts, and how many
    // running statements `what` stopped.
    let while_it_runs = |what: During, s: &mut BoltServer| {
        *during.lock().unwrap_or_else(|e| e.into_inner()) = Some(what);
        let r = run(s, "CALL engram.checkpoint()");
        (r, stopped.swap(0, Ordering::Relaxed))
    };

    // A RESET the reader sees stops its own connection's running statement
    // and no other: a statement on another runs on, and the idle session
    // the RESET was for answers it.
    let (a, b) = (first, first + 1);
    let mut sa = connect(a);
    let mut sb = connect(b);
    let (r, took) = while_it_runs(During::Reset(a), &mut sb);
    expect(
        "a RESET on one connection stopped another's statement",
        took == 0 && r.first().map(|x| x.0) == Some(0x70),
    );
    expect("an idle session did not answer its RESET", reset(&mut sa).first().map(|x| x.0) == Some(0x70));
    let (r, took) = while_it_runs(During::Reset(a), &mut sa);
    expect(
        "a RESET seen while its statement ran did not stop it as the client's",
        took == 1 && first_code(&r) == TERMINATED && !streamed(&r),
    );
    expect("the RESET that stopped a statement was not answered", reset(&mut sa).first().map(|x| x.0) == Some(0x70));
    expect("a statement after a handled RESET was stopped", run(&mut sa, "RETURN 1").first().map(|x| x.0) == Some(0x70));

    // A RESET the reader saw before the statement sent ahead of it began:
    // the statement starts stopped, and runs nothing.
    registry.reset(a);
    let mut pipelined = bolt_message(0x10, vec![Pack::Value(st("CREATE (:ResetBeforeItRan)")), bolt_map(&[]), bolt_map(&[])]);
    pipelined.extend(bolt_message(0x3F, vec![bolt_map(&[("n", Value::Int(-1))])]));
    pipelined.extend(bolt_message(0x0F, vec![]));
    let r = feed(&mut sa, &pipelined);
    let tags: Vec<u8> = r.iter().map(|x| x.0).collect();
    let left = |label: &str| graph.nodes_by_label(Some(label)).map_or(usize::MAX, |n| n.len());
    expect(
        "a statement its client reset before it began was run",
        first_code(&r) == TERMINATED && tags == [0x7F, 0x7E, 0x70] && left("ResetBeforeItRan") == 0,
    );

    // A transaction past its client's `tx_timeout` publishes nothing: the
    // next statement, or its COMMIT on odd seeds, rolls it back and says so.
    let mut opened = bolt_message(0x11, vec![bolt_map(&[("tx_timeout", Value::Int(tx_timeout_ms as i64))])]);
    opened.extend(bolt_message(0x10, vec![Pack::Value(st("CREATE (:WrittenPastItsTimeout)")), bolt_map(&[]), bolt_map(&[])]));
    opened.extend(bolt_message(0x3F, vec![bolt_map(&[("n", Value::Int(-1))])]));
    let r = feed(&mut sb, &opened);
    expect("a transaction's write inside its tx_timeout was refused", r.iter().all(|x| x.0 == 0x70));
    clock.fetch_add(tx_timeout_ms + rng.below(1_000), Ordering::Relaxed);
    let r = if seed.is_multiple_of(2) {
        run(&mut sb, "RETURN 1")
    } else {
        feed(&mut sb, &bolt_message(0x12, vec![]))
    };
    expect(
        "a transaction past its tx_timeout was not refused as its client's timeout",
        first_code(&r) == "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration"
            && left("WrittenPastItsTimeout") == 0,
    );
    let _ = reset(&mut sb);

    // The watchdog's sweep, the statement past the server's timeout.
    let (r, took) = while_it_runs(During::Sweep, &mut sb);
    expect(
        "a statement past its timeout was not stopped by the watchdog",
        took == 1 && first_code(&r) == "Neo.ClientError.Transaction.TransactionTimedOut" && !streamed(&r),
    );
    let _ = reset(&mut sb);

    // The client goes while its statement runs: stopped, and every statement
    // it sent before it went starts stopped, with nobody to answer.
    let d = first + 2;
    let mut sd = connect(d);
    let (r, took) = while_it_runs(During::Disconnect(d), &mut sd);
    expect(
        "a statement whose client went was not stopped",
        took == 1 && first_code(&r) == TERMINATED && !streamed(&r),
    );
    let _ = reset(&mut sd);
    let r = run(&mut sd, "CREATE (:SentBeforeItsClientWent)");
    expect(
        "a statement its client left before it began was run",
        first_code(&r) == TERMINATED && left("SentBeforeItsClientWent") == 0,
    );
    drop((sa, sb, sd));
    for conn in [a, b, d] {
        registry.forget(conn);
    }
    expect("a stopped statement stayed registered", registry.running() == 0);
}

/// Statements held to the server's memory (ledger L-2056), sans-io: the
/// scenario plays the server's governor, which publishes the ceiling and
/// the pool statements may hold, and its memory reclaim, which stops a
/// holder. A statement past its share is refused by name before anything
/// it wrote took effect; a serialisable autocommit write stopped while it
/// runs commits nothing and is answered as one to run again; a result held
/// for its client and dropped answers its next `PULL` with what it held.
/// Every figure is the process's, which is why the run holds
/// `ONE_RUN_AT_A_TIME`.
fn statements_held_to_memory(seed: u64, violations: &mut Vec<String>) {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::Ordering::Relaxed;

    use engram_bolt::{BoltServer, Pack};
    use engram_cypher::{Value, parse_any};
    use engram_graph::interp::MEMORY_MAX_MB;
    use engram_graph::stmt_memory::{
        HolderKind, STATEMENT_POOL, STATEMENT_SHARE_FLOOR, current_holder_id, holders, stop,
    };
    use engram_graph::{Graph, RunError, run_stmt, set_statement_read_race_hook_for_test};

    /// Puts the process's ceiling, pool and share floor back however the
    /// arm ends.
    struct Governed(u64, u64, u64);
    impl Drop for Governed {
        fn drop(&mut self) {
            MEMORY_MAX_MB.store(self.0, Relaxed);
            STATEMENT_POOL.store(self.1, Relaxed);
            STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
            set_statement_read_race_hook_for_test(None);
        }
    }
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("statements held to memory: {what}"));
        }
    };
    const RETRY: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";
    let mut rng = Rng::new(seed ^ 0x2056_57A7);
    // A ceiling governed gives each statement its meter.
    let governed = Governed(
        MEMORY_MAX_MB.swap(1000, Relaxed),
        STATEMENT_POOL.swap(0, Relaxed),
        STATEMENT_SHARE_FLOOR.load(Relaxed),
    );
    let realm = 2056 + (seed % 64) as u32;
    let graph = Arc::new(Graph::new(Store::new(), Realm(realm), Namespace(1)));
    graph.set_serialisable_autocommit(true);
    let run = |g: &Graph, q: &str| match parse_any(q) {
        Ok(stmt) => run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows),
        Err(e) => Err(RunError::Semantic(format!("`{q}` did not parse: {e}"))),
    };
    let paid = |g: &Graph| match run(g, "MATCH (n:P) RETURN n.paid AS paid").as_deref() {
        Ok([row]) => row.first().cloned(),
        _ => None,
    };
    let session = || {
        let mut s = BoltServer::shared(Arc::clone(&graph));
        let _ = s.feed(&BOLT_V54);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let _ = s.feed(&bolt_message(0x6A, vec![bolt_map(&[])]));
        s
    };
    let run_msg = |q: &str| bolt_message(0x10, vec![Pack::Value(Value::Str(q.into())), bolt_map(&[]), bolt_map(&[])]);
    let pull = || bolt_message(0x3F, vec![bolt_map(&[("n", Value::Int(-1))])]);
    let reset = || bolt_message(0x0F, vec![]);

    // Past its share: a collect of tens of thousands of integers against a
    // pool and a share of 64 KiB, refused by name, in the engine and over
    // Bolt as one to run again; the pool lifted, the same statement runs.
    let n = 20_000 + rng.below(20_000);
    let collect = format!("UNWIND range(1, {n}) AS i RETURN size(collect(i)) AS n");
    STATEMENT_POOL.store(64 << 10, Relaxed);
    STATEMENT_SHARE_FLOOR.store(64 << 10, Relaxed);
    let refused = run(&graph, &collect);
    let mut s = session();
    let mut b = run_msg(&collect);
    b.extend(pull());
    let over_bolt = reply_codes(&s.feed(&b).unwrap_or_default());
    let _ = s.feed(&reset());
    STATEMENT_POOL.store(0, Relaxed);
    let ran = run(&graph, &collect);
    expect(
        &format!("a statement past its share was not refused by name: {refused:?}"),
        matches!(refused, Err(RunError::StatementMemory { .. })),
    );
    expect(
        &format!("a statement past its share was not answered over Bolt as one to run again: {over_bolt:?}"),
        over_bolt.iter().any(|(tag, code)| *tag == 0x7F && code == RETRY),
    );
    expect(
        &format!("with no pool the same statement was not answered: {ran:?}"),
        ran.is_ok_and(|rows| rows == vec![vec![Value::Int(n as i64)]]),
    );

    // A serialisable autocommit write, stopped at its first read as the
    // reclaim stops the largest holder: nothing of it commits, it is
    // answered as one to run again, and run again it writes once.
    let _ = run(&graph, "CREATE (:P {salary: 100})");
    let pay = "MATCH (n:P) SET n.paid = coalesce(n.paid, 0) + 1 RETURN n.salary";
    let took = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&took);
    set_statement_read_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        if let Some(id) = current_holder_id() {
            seen.store(stop(id).is_some(), Relaxed);
        }
    })));
    let mut s = session();
    let mut b = run_msg(pay);
    b.extend(pull());
    let stopped = reply_codes(&s.feed(&b).unwrap_or_default());
    set_statement_read_race_hook_for_test(None);
    let after_stop = paid(&graph);
    let _ = s.feed(&reset());
    let mut b = run_msg(pay);
    b.extend(pull());
    let again = reply_codes(&s.feed(&b).unwrap_or_default());
    expect(
        &format!(
            "a write stopped while it ran was not answered as one to run again, or committed: {stopped:?} {after_stop:?}"
        ),
        took.load(Relaxed)
            && stopped.iter().any(|(tag, code)| *tag == 0x7F && code == RETRY)
            && after_stop == Some(Value::Null),
    );
    expect(
        &format!("a stopped write run again did not write once: {again:?} {:?}", paid(&graph)),
        !again.is_empty() && again.iter().all(|(tag, _)| *tag != 0x7F) && paid(&graph) == Some(Value::Int(1)),
    );

    // A result held for its client, dropped: its next PULL is answered with
    // what it held, as one to run again, and the session goes on.
    let mut s = session();
    let opened = reply_codes(&s.feed(&run_msg("UNWIND range(1, 2000) AS i RETURN i")).unwrap_or_default());
    let held = holders().into_iter().find(|h| h.kind == HolderKind::Result && h.realm == realm);
    let dropped = held.as_ref().is_some_and(|h| h.stoppable && stop(h.id).is_some());
    let pulled = reply_codes(&s.feed(&pull()).unwrap_or_default());
    let reset_after = reply_codes(&s.feed(&reset()).unwrap_or_default());
    expect(
        &format!("an unpulled result was not held as a droppable holder: {opened:?} {held:?}"),
        opened.first().map(|r| r.0) == Some(0x70) && dropped,
    );
    expect(
        &format!("the PULL of a dropped result was not answered as one to run again: {pulled:?}"),
        pulled.first().is_some_and(|(tag, code)| *tag == 0x7F && code == RETRY),
    );
    expect(
        &format!("the session was not usable after a dropped result: {reset_after:?}"),
        reset_after.first().map(|r| r.0) == Some(0x70),
    );
    drop(s);

    // A write in an explicit transaction, its result not read (ledger
    // L-2056's review). Dropped before the COMMIT, the COMMIT commits
    // nothing and is answered as one to run again; kept, the COMMIT that
    // publishes the write takes the result out of the reclaim's reach, and
    // its PULL after the COMMIT is answered with its rows.
    let begin_and_run = |q: &str| {
        let mut b = bolt_message(0x11, vec![bolt_map(&[])]);
        b.extend(run_msg(q));
        b
    };
    let commit = || bolt_message(0x12, vec![]);
    let written = |g: &Graph| match run(g, "MATCH (n:Q) RETURN count(n) AS n").as_deref() {
        Ok([row]) => row.first().cloned(),
        _ => None,
    };
    let result_of_realm = || holders().into_iter().find(|h| h.kind == HolderKind::Result && h.realm == realm);
    let mut s = session();
    let opened = reply_codes(&s.feed(&begin_and_run("CREATE (n:Q {k: 1}) RETURN n.k")).unwrap_or_default());
    let dropped = result_of_realm().is_some_and(|h| h.stoppable && stop(h.id).is_some());
    let refused = reply_codes(&s.feed(&commit()).unwrap_or_default());
    let _ = s.feed(&reset());
    expect(
        &format!(
            "a transaction whose unread result was dropped committed, or was not answered as one to run again: \
             {opened:?} {refused:?} {:?}",
            written(&graph)
        ),
        dropped
            && refused.first().is_some_and(|(tag, code)| *tag == 0x7F && code == RETRY)
            && written(&graph) == Some(Value::Int(0)),
    );
    let _ = s.feed(&begin_and_run("CREATE (n:Q {k: 2}) RETURN n.k"));
    let committed = reply_codes(&s.feed(&commit()).unwrap_or_default());
    let kept = result_of_realm().is_some_and(|h| !h.stoppable && stop(h.id).is_none());
    let pulled = reply_codes(&s.feed(&pull()).unwrap_or_default());
    expect(
        &format!(
            "a result whose transaction committed its write was droppable, or its PULL refused: {committed:?} \
             {pulled:?} {:?}",
            written(&graph)
        ),
        committed.first().map(|r| r.0) == Some(0x70)
            && kept
            && !pulled.is_empty()
            && pulled.iter().all(|(tag, _)| *tag != 0x7F)
            && written(&graph) == Some(Value::Int(1)),
    );
    drop(s);
    drop(governed);
    expect("a holder outlived its statement or its result", holders().iter().all(|h| h.realm != realm));
}

/// `AUDIT READS` (remediation plan M30) over a session: an audited column's
/// values leave only with their access record. A trail that takes the record
/// has the rows answered; one that refuses it — after the statement boundary
/// found it taking records — has every value withheld, and the statement
/// fails as the trail's unavailability, which a driver retries.
fn audited_column(seed: u64, violations: &mut Vec<String>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use engram_audit::AuditEvent;
    use engram_authz::{
        Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot,
        Principal, PrincipalParts, Resource, ThrottleConfig,
    };
    use engram_bolt::{AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, GraphResolver, Pack, ResolveError, SessionSecurity};
    use engram_crypto::column::Mode;
    use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, KeyRng, LocalCustodian, MemoryKeyTable};
    use engram_cypher::Value;
    use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph};
    use engram_store::AtRest;

    /// `u`, password `pw`, of realm 1, holding role `r`.
    struct One;
    impl Authenticator for One {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Basic { .. })
        }
        fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
            match *c {
                Credentials::Basic { principal: "u", password: "pw" } => Ok(Principal::new(PrincipalParts {
                    subject: "u".into(),
                    issuer: "local".into(),
                    realms: [Realm(1)].into_iter().collect(),
                    roles: ["r".to_string()].into_iter().collect(),
                    authenticated_at_ms: now_ms,
                    method: Some(AuthMethod::Local),
                    ..PrincipalParts::default()
                })),
                _ => Err(AuthError::Unauthenticated),
            }
        }
    }

    /// Takes every record, and refuses every data-access record while
    /// `refusing` — available throughout, so the refusal is the one that
    /// comes after the statement boundary.
    #[derive(Default)]
    struct Trail {
        refusing: AtomicBool,
        accesses: Mutex<u64>,
    }
    impl AuditSink for Trail {
        fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
            if matches!(e, AuditEvent::DataAccess { .. }) {
                if self.refusing.load(Ordering::Relaxed) {
                    return Err(AuditRefused);
                }
                *self.accesses.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = tx.send(Ok(1));
            Ok(Some(rx))
        }
    }

    let mut rng = Rng::new(seed ^ 0x00AD_17ED);
    let (realm, ns) = (Realm(1), Namespace(1));
    let rows = 1 + rng.below(4);
    let krng: Arc<dyn KeyRng> = Arc::new(DeterministicKeyRng::from_seed(seed ^ 0xAD17));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], Arc::clone(&krng))),
        Arc::new(MemoryKeyTable::new()),
        Arc::clone(&krng),
        KeyRingConfig::default(),
    ));
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("audited column: {what}"));
        }
    };
    if ring.provision(realm, 1).is_err() {
        expect("the tenant's key could not be made", false);
        return;
    }
    let Ok(key) = ring.create_column_key(realm, 1) else {
        expect("the column key could not be made", false);
        return;
    };
    let graph = Arc::new(Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), realm, ns));
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: true, state: ColumnPhase::Active },
    );
    let all = ColumnGrants {
        decrypt: ["salary".to_string()].into_iter().collect(),
        search: Default::default(),
    };
    let written = format!("UNWIND range(1, {rows}) AS i CREATE (:Emp {{salary: i * {}}})", 1 + rng.below(1_000));
    let seeded = graph.set_columns(cat).is_ok()
        && engram_cypher::parse_statement(&written).is_ok_and(|q| {
            graph
                .with_columns(&all, || engram_graph::run_query(&graph, &q, Default::default()))
                .is_ok_and(|(r, _)| r.is_ok())
        });
    if !seeded {
        expect("the audited column could not be written", false);
        return;
    }

    let mut snap = PolicySnapshot::new();
    let _ = snap.declare_role("r", None);
    for (action, resource) in [
        (Action::Read, Resource::Namespace(realm, ns)),
        (Action::Decrypt, Resource::Property { realm, ns, property: "salary".into() }),
    ] {
        if let Ok(g) = Grant::new("r", Effect::Allow, action, resource) {
            let _ = snap.grant(g);
        }
    }
    let policy = Arc::new(snap);
    let Ok(dek) = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &*krng) else {
        expect("the bookmark key could not be made", false);
        return;
    };
    let bookmarks = Arc::new(BookmarkKey::new(&dek));
    let st = |v: &str| Value::Str(v.into());
    let read = |refusing: bool| {
        let trail = Arc::new(Trail::default());
        let p = Arc::clone(&policy);
        let security = Arc::new(SessionSecurity {
            authenticator: Arc::new(One),
            policy: Arc::new(move || Arc::clone(&p)),
            clock: Arc::new(|| 1_000_000),
            throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
            audit: Arc::clone(&trail) as Arc<dyn AuditSink>,
            bookmarks: Arc::clone(&bookmarks),
            max_token_lifetime_ms: None,
            default_namespace: ns,
            admin: None,
            admin_step_up: true,
            prepare: None,
            keys_unavailable: None,
            limits: None,
            certificate_revoked: None,
        });
        let g = Arc::clone(&graph);
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            if (r, n) == (realm, ns) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
        s.set_security(security);
        s.set_peer_addr(format!("10.1.{}.{}", seed % 250, 1 + seed % 200));
        let _ = s.feed(&BOLT_V54);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let logon = bolt_map(&[("scheme", st("basic")), ("principal", st("u")), ("credentials", st("pw"))]);
        let logged_on = reply_codes(&s.feed(&bolt_message(0x6A, vec![logon])).unwrap_or_default());
        let _ = s.take_audit_tickets();
        trail.refusing.store(refusing, Ordering::Relaxed);
        let mut b = bolt_message(0x10, vec![Pack::Value(st("MATCH (n:Emp) RETURN n.salary")), bolt_map(&[]), bolt_map(&[])]);
        b.extend(bolt_message(0x3F, vec![bolt_map(&[("n", Value::Int(-1))])]));
        let r = reply_codes(&s.feed(&b).unwrap_or_default());
        let accesses = *trail.accesses.lock().unwrap_or_else(|e| e.into_inner());
        (logged_on.first().map(|x| x.0) == Some(0x70), r, accesses)
    };
    // Taken, then refused on even seeds; the other way round on odd ones.
    for refusing in if seed.is_multiple_of(2) { [false, true] } else { [true, false] } {
        let (logged_on, r, accesses) = read(refusing);
        expect("the session reading the audited column could not log on", logged_on);
        let records = r.iter().filter(|x| x.0 == 0x71).count() as u64;
        if refusing {
            expect(
                "an audited column was streamed though its access record was refused",
                records == 0 && r.first().map(|x| x.1.as_str()) == Some(engram_bolt::AUDIT_UNAVAILABLE),
            );
        } else {
            expect(
                "an audited column whose access record was taken was not answered, or not on the record",
                records == rows && accesses == 1,
            );
        }
    }
}

/// The Bolt answers the other sessions do not give (remediation plan V10,
/// ledger L-700 and L-1171), each an assertion: a message past the cap an
/// unauthenticated session is held to; a COMMIT that lost its race to another
/// session's write, refused with nothing published; a statement whose
/// conflict outlasted its re-runs, and one whose embedding provider could not
/// answer, each told it may retry; and `BEGIN {engram.asOf}` — opened at a
/// bookmark this server issued, refused for a store timestamp and for another
/// server's bookmark, and its statement refused, with its place under the
/// limits given back, when its view cannot be taken again — with a statement
/// text `engram.snapshot.run` would run that cannot be checked before it
/// runs, refused.
fn wire_answers_and_points(seed: u64, violations: &mut Vec<String>) {
    use std::sync::{Arc, Mutex};

    use engram_audit::AuditEvent;
    use engram_authz::{
        Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot,
        Principal, PrincipalParts, Resource, ThrottleConfig,
    };
    use engram_bolt::{
        AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder, GraphResolver, Pack, ResolveError,
        SessionSecurity, WireError,
    };
    use engram_crypto::column::Mode;
    use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
    use engram_cypher::Value;
    use engram_graph::{CheckpointReport, ColumnCatalog, ColumnDef, ColumnPhase, Graph};

    /// `w`, password `pw`, of realm 1, holding role `w`.
    struct Writer;
    impl Authenticator for Writer {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Basic { .. })
        }
        fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
            match *c {
                Credentials::Basic { principal: "w", password: "pw" } => Ok(Principal::new(PrincipalParts {
                    subject: "w".into(),
                    issuer: "local".into(),
                    realms: [Realm(1)].into_iter().collect(),
                    roles: ["w".to_string()].into_iter().collect(),
                    authenticated_at_ms: now_ms,
                    method: Some(AuthMethod::Local),
                    ..PrincipalParts::default()
                })),
                _ => Err(AuthError::Unauthenticated),
            }
        }
    }
    /// Takes every record.
    struct Takes;
    impl AuditSink for Takes {
        fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = tx.send(Ok(1));
            Ok(Some(rx))
        }
    }
    /// An embedding provider whose circuit is open.
    struct Down;
    impl engram_graph::embed::Embedder for Down {
        fn embed(
            &self,
            _: &[String],
            _: Option<&str>,
        ) -> Result<engram_graph::embed::Embedded, engram_graph::embed::EmbedError> {
            Err(engram_graph::embed::EmbedError::Unavailable("its circuit is open".into()))
        }
    }

    let mut rng = Rng::new(seed ^ 0x0B01_7A5F);
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("wire answers: {what}"));
        }
    };
    let realm = Realm(1);
    let mut snap = PolicySnapshot::new();
    let _ = snap.declare_role("w", None);
    for action in [Action::Read, Action::Write] {
        if let Ok(g) = Grant::new("w", Effect::Allow, action, Resource::Realm(realm)) {
            let _ = snap.grant(g);
        }
    }
    let policy = Arc::new(snap);
    let krng = DeterministicKeyRng::from_seed(seed ^ 0x0B07);
    let (Ok(here), Ok(there)) = (
        Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &krng),
        Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &krng),
    ) else {
        expect("the bookmark keys could not be made", false);
        return;
    };
    let p = Arc::clone(&policy);
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(Writer),
        policy: Arc::new(move || Arc::clone(&p)),
        clock: Arc::new(|| 1_000_000),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(Takes),
        bookmarks: Arc::new(BookmarkKey::new(&here)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: true,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    // Another server over the same graph, sealing its bookmarks under a key
    // of its own.
    let mut other = SessionSecurity::clone(&security);
    other.bookmarks = Arc::new(BookmarkKey::new(&there));
    let elsewhere = Arc::new(other);

    let graph = Arc::new(Graph::new(Store::new(), realm, Namespace(1)));
    let session = |sec: Option<&Arc<SessionSecurity>>, g: &Arc<Graph>| {
        let served = Arc::clone(g);
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            if (r, n) == (served.realm(), served.namespace()) { Ok(Arc::clone(&served)) } else { Err(ResolveError::NotServed) }
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(g));
        if let Some(sec) = sec {
            s.set_security(Arc::clone(sec));
        }
        s.set_peer_addr(format!("10.2.{}.{}", seed % 250, 1 + seed % 200));
        let _ = s.feed(&BOLT_V54);
        s
    };
    let st = |v: &str| Value::Str(v.into());
    let logged_on = |sec: &Arc<SessionSecurity>, g: &Arc<Graph>| {
        let mut s = session(Some(sec), g);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let logon = bolt_map(&[("scheme", st("basic")), ("principal", st("w")), ("credentials", st("pw"))]);
        let ok = reply_codes(&s.feed(&bolt_message(0x6A, vec![logon])).unwrap_or_default()).first().map(|x| x.0) == Some(0x70);
        (s, ok)
    };
    let run = |s: &mut BoltServer, q: &str, params: &[(&str, Value)]| {
        let mut b = bolt_message(0x10, vec![Pack::Value(st(q)), bolt_map(params), bolt_map(&[])]);
        b.extend(bolt_message(0x3F, vec![bolt_map(&[("n", Value::Int(-1))])]));
        s.feed(&b).unwrap_or_default()
    };
    let first_code = |bytes: &[u8]| reply_codes(bytes).first().map(|x| x.1.clone()).unwrap_or_default();
    // The `bookmark` of the last SUCCESS in `bytes`.
    let bookmark_of = |bytes: &[u8]| -> Option<String> {
        let mut found = None;
        let (mut at, mut payload) = (0usize, Vec::new());
        while at + 2 <= bytes.len() {
            let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
            at += 2;
            if size == 0 {
                if let Ok(Pack::Struct { tag: 0x70, fields }) = Decoder::new(&payload).decode() {
                    if let Some(Ok(Value::Map(m))) = fields.into_iter().next().map(|f| f.into_value()) {
                        if let Some(Value::Str(b)) = m.get("bookmark") {
                            found = Some(b.clone());
                        }
                    }
                }
                payload.clear();
                continue;
            }
            payload.extend_from_slice(bytes.get(at..at + size)?);
            at += size;
        }
        found
    };
    // The first value of the first RECORD in `bytes`.
    let first_value = |bytes: &[u8]| -> Option<Value> {
        let (mut at, mut payload) = (0usize, Vec::new());
        while at + 2 <= bytes.len() {
            let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
            at += 2;
            if size == 0 {
                if let Ok(Pack::Struct { tag: 0x71, fields }) = Decoder::new(&payload).decode() {
                    if let Some(Ok(Value::List(row))) = fields.into_iter().next().map(|f| f.into_value()) {
                        return row.first().cloned();
                    }
                }
                payload.clear();
                continue;
            }
            payload.extend_from_slice(bytes.get(at..at + size)?);
            at += size;
        }
        None
    };
    let count = |g: &Graph, label: &str| g.nodes_by_label(Some(label)).map_or(usize::MAX, |n| n.len());

    // A message past the cap a session is held to before its LOGON (64 KiB),
    // sent whole, in full chunks: refused at its header, never buffered, and
    // the connection ends.
    {
        let mut s = session(Some(&security), &graph);
        let pad = "x".repeat(engram_bolt::PREAUTH_MAX_MESSAGE_BYTES + 1 + (seed % 4096) as usize);
        let mut payload = Vec::new();
        let _ = engram_bolt::packstream::encode_struct(0x01, &[bolt_map(&[("padding", Value::Str(pad))])], &mut payload);
        let mut big = Vec::new();
        for c in payload.chunks(0xFFFF) {
            big.extend_from_slice(&(c.len() as u16).to_be_bytes());
            big.extend_from_slice(c);
        }
        big.extend_from_slice(&[0, 0]);
        expect("a message past the cap before LOGON was not refused", matches!(s.feed(&big), Err(WireError::TooLarge(_))));
    }

    // A COMMIT that lost its race: another session wrote what the
    // transaction read and wrote, after it began. Refused as retryable, with
    // nothing of it published.
    {
        let (mut a, ok_a) = logged_on(&security, &graph);
        let (mut b, ok_b) = logged_on(&security, &graph);
        expect("the racing sessions could not log on", ok_a && ok_b);
        let _ = run(&mut a, "CREATE (:Raced {k: 1, v: 0})", &[]);
        let _ = a.feed(&bolt_message(0x11, vec![bolt_map(&[])]));
        let v = 1 + rng.below(1_000) as i64;
        let _ = run(&mut a, "MATCH (n:Raced {k: 1}) SET n.v = $v", &[("v", Value::Int(v))]);
        let _ = run(&mut b, "MATCH (n:Raced {k: 1}) SET n.v = -1", &[]);
        let r = a.feed(&bolt_message(0x12, vec![])).unwrap_or_default();
        let lost = engram_cypher::parse_statement("MATCH (n:Raced {k: 1}) RETURN n.v AS v")
            .ok()
            .and_then(|q| engram_graph::run_query(&graph, &q, Default::default()).ok())
            .is_some_and(|r| r.rows == vec![vec![Value::Int(-1)]]);
        expect(
            "a COMMIT that lost its race was not refused as retryable, or published its write",
            first_code(&r) == "Neo.TransientError.Transaction.Outdated" && lost,
        );
    }

    // A statement whose conflict outlasted its re-runs (none allowed here):
    // the column rules moved while it ran — the checkpoint it calls moves
    // them — so its write, buffered under the rules before, is refused at its
    // commit, and the client is told it may run it again.
    {
        let raced = Arc::new(Graph::new(Store::new(), realm, Namespace(1)));
        raced.set_autocommit_retry_limit(0);
        let g = Arc::clone(&raced);
        raced.set_checkpoint_hook(Some(Arc::new(move || {
            let mut cat = ColumnCatalog::default();
            cat.columns.insert(
                "gone".into(),
                ColumnDef { mode: Mode::Randomized, keys: Vec::new(), audit_reads: false, state: ColumnPhase::Shredded },
            );
            g.set_columns(cat).map_err(|e| e.to_string())?;
            Ok(CheckpointReport { spilled: 0, segments: 0, resident: 0, tail: 0 })
        })));
        let mut s = session(None, &raced);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let _ = s.feed(&bolt_message(0x6A, vec![bolt_map(&[])]));
        let r = run(&mut s, "CREATE (:Moved) WITH 1 AS one CALL engram.checkpoint() YIELD tail RETURN tail", &[]);
        expect(
            &format!(
                "a statement whose conflict outlasted its re-runs was not told to retry, or published its write: {:?}",
                reply_codes(&r)
            ),
            first_code(&r) == "Neo.TransientError.Transaction.Outdated" && count(&raced, "Moved") == 0,
        );
    }

    // A provider that cannot answer now: retryable, and the application's
    // move is lexical search.
    {
        let served = Arc::new(Graph::new(Store::new(), realm, Namespace(1)));
        served.set_embedder("down", Some(Arc::new(Down)));
        let mut s = session(None, &served);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let _ = s.feed(&bolt_message(0x6A, vec![bolt_map(&[])]));
        let r = run(&mut s, "RETURN ai.text.embed('tea and chess', 'down') AS v", &[]);
        expect(
            &format!("a statement whose provider could not answer was not told to retry: {:?}", reply_codes(&r)),
            first_code(&r) == "Neo.TransientError.General.ProviderUnavailable",
        );
    }

    // A follower replay (ledger L-2349) is kept by the identity that replays
    // it: a session that authenticated no one cannot name one.
    {
        let mut s = session(None, &graph);
        let _ = s.feed(&bolt_message(0x01, vec![bolt_map(&[])]));
        let _ = s.feed(&bolt_message(0x6A, vec![bolt_map(&[])]));
        let named: std::collections::BTreeMap<String, Value> =
            [("stream".to_string(), Value::Str("sim".into())), ("seq".to_string(), Value::Int(1))].into_iter().collect();
        let r = s.feed(&bolt_message(0x11, vec![bolt_map(&[("engram.follower", Value::Map(named))])])).unwrap_or_default();
        expect(
            "a session with no identity began a follower replay",
            first_code(&r) == "Neo.ClientError.Security.Forbidden",
        );
    }

    // BEGIN at a point (A6): at a bookmark this server issued, a transaction
    // that reads the view; at a store timestamp, or a bookmark another
    // server sealed, refused by name.
    {
        let (mut s, ok) = logged_on(&security, &graph);
        let (mut far, ok_far) = logged_on(&elsewhere, &graph);
        expect("the point-in-time sessions could not log on", ok && ok_far);
        let then = 1 + rng.below(5) as i64;
        let bm = bookmark_of(&run(&mut s, &format!("UNWIND range(1, {then}) AS i CREATE (:Then {{i: i}})"), &[]));
        let foreign = bookmark_of(&run(&mut far, "CREATE (:Elsewhere)", &[]));
        let _ = run(&mut s, "CREATE (:Then {i: -1})", &[]);
        match (bm, foreign) {
            (Some(bm), Some(foreign)) => {
                let begin = |s: &mut BoltServer, at: Value| s.feed(&bolt_message(0x11, vec![bolt_map(&[("engram.asOf", at)])])).unwrap_or_default();
                let r = begin(&mut s, Value::Str(bm.clone()));
                expect("a point-in-time transaction at this server's bookmark did not open", reply_codes(&r).first().map(|x| x.0) == Some(0x70));
                // The view's count, not the graph's: the node written after
                // the bookmark is not in it.
                let r = run(&mut s, "MATCH (n:Then) RETURN count(n) AS c", &[]);
                expect(
                    &format!("a point-in-time transaction's statement did not read its point: {:?}", first_value(&r)),
                    first_value(&r) == Some(Value::Int(then)),
                );
                let _ = s.feed(&bolt_message(0x13, vec![]));
                let r = begin(&mut s, Value::Int(graph.commit_point() as i64));
                expect("a store timestamp opened a point-in-time transaction", first_code(&r) == "Neo.ClientError.Transaction.InvalidBookmark");
                let _ = s.feed(&bolt_message(0x0F, vec![]));
                let r = begin(&mut s, Value::Str(foreign));
                expect("another server's bookmark opened a point-in-time transaction", first_code(&r) == "Neo.ClientError.Transaction.InvalidBookmark");
                let _ = s.feed(&bolt_message(0x0F, vec![]));
                // A view that cannot be taken again for a statement — a fault
                // no path makes, the held view pinning its point, made by the
                // graph's fault hook (ledger L-700): the statement is refused
                // as one the client may retry, nothing of it streamed, and its
                // place under the limits given back, so with one statement
                // allowed at once the next one runs.
                {
                    let mut limited = SessionSecurity::clone(&security);
                    limited.limits = Some(Arc::new(engram_authz::Limiter::new(engram_authz::LimitConfig {
                        concurrent_statements: 1,
                        ..engram_authz::LimitConfig::default()
                    })));
                    let (mut one, ok) = logged_on(&Arc::new(limited), &graph);
                    let opened = reply_codes(&begin(&mut one, Value::Str(bm.clone()))).first().map(|x| x.0) == Some(0x70);
                    let r = engram_graph::with_view_refresh_refused_for_test(|| {
                        run(&mut one, "MATCH (n:Then) RETURN count(n) AS c", &[])
                    });
                    expect(
                        &format!(
                            "a statement whose point-in-time view could not be taken again was not refused as \
                             retryable, or streamed rows: {:?}",
                            reply_codes(&r)
                        ),
                        ok && opened
                            && first_code(&r) == "Neo.TransientError.Transaction.Outdated"
                            && reply_codes(&r).iter().all(|x| x.0 != 0x71),
                    );
                    let _ = one.feed(&bolt_message(0x0F, vec![]));
                    let _ = begin(&mut one, Value::Str(bm.clone()));
                    let r = run(&mut one, "MATCH (n:Then) RETURN count(n) AS c", &[]);
                    expect(
                        &format!(
                            "the statement after a point-in-time statement refused its view did not run, the \
                             refused one's place under the limits kept: {:?}",
                            reply_codes(&r)
                        ),
                        first_value(&r) == Some(Value::Int(then)),
                    );
                }
                // The statement text a call runs, named by a variable: it
                // cannot be checked before it runs, so it is not run.
                let r = run(
                    &mut s,
                    "WITH 'MATCH (n) RETURN n' AS q CALL engram.snapshot.run($b, q) YIELD value RETURN value",
                    &[("b", Value::Str(bm))],
                );
                expect(
                    "a statement text a call runs, named by a variable, was run",
                    reply_codes(&r).first().map(|x| x.0) == Some(0x7F) && reply_codes(&r).iter().all(|x| x.0 != 0x71),
                );
            }
            other => expect(&format!("a commit carried no bookmark: {other:?}"), false),
        }
    }
}

/// `engram.snapshot.run` in the engine (remediation plan A6, the rev 275
/// review): at a point compaction has reclaimed, refused without naming the
/// clock; and under a scope that hides rows, a node from the point refused,
/// since it was judged visible there and would be traversed here without
/// being judged again.
fn points_in_the_engine(seed: u64, violations: &mut Vec<String>) {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use engram_cypher::{Value, parse_statement};
    use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access};

    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("points in the engine: {what}"));
        }
    };
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let run = |scope: Option<Arc<AccessScope>>, q: &str| -> Result<Vec<Vec<Value>>, String> {
        let p = parse_statement(q).map_err(|e| e.to_string())?;
        with_access(scope, || run_query(&g, &p, Default::default())).map(|r| r.rows).map_err(|e| e.to_string())
    };
    let n = 1 + seed % 5;
    let _ = run(None, &format!("UNWIND range(1, {n}) AS i CREATE (:Then {{i: i}})"));
    let _ = run(None, "CREATE (:Hidden)");
    let bm = format!("eg:{}", g.commit_point());
    // A scope that hides a label hides rows: a node from the point does not
    // cross back, while its properties do.
    let set = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    let scope = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Hidden"]) },
        types: Visibility::default(),
        denied_props: BTreeSet::new(),
    });
    let entity = run(
        Some(Arc::clone(&scope)),
        &format!("CALL engram.snapshot.run('{bm}', 'MATCH (n:Then) RETURN n') YIELD value RETURN value"),
    );
    expect("a node from a point crossed back to a scope that hides rows", entity.is_err_and(|e| e.contains("returns no node")));
    let props = run(
        Some(scope),
        &format!("CALL engram.snapshot.run('{bm}', 'MATCH (n:Then) RETURN count(n) AS c') YIELD value RETURN value.c"),
    );
    expect("a point's count was refused to a scope that hides rows", props == Ok(vec![vec![Value::Int(n as i64)]]));
    // Written past, then compacted below the present: the point is gone.
    let _ = run(None, "CREATE (:Later)");
    store.seal();
    store.compact();
    let gone = run(None, &format!("CALL engram.snapshot.run('{bm}', 'MATCH (n:Then) RETURN count(n) AS c') YIELD value RETURN value"));
    expect(
        "a point below the horizon was answered, or its refusal named a number",
        gone.is_err_and(|e| e.contains("no longer held") && !e.chars().any(|c| c.is_ascii_digit())),
    );
}

/// Engine paths the interpreter scenario's statements do not take, each with
/// its answer asserted against the plain path's: a walk turned to drive from
/// an end it can seek, or from the cheaper of two bound ends; an OPTIONAL
/// SEARCH that keeps its null row; a covered count answered by intersecting
/// two indexes; a hop count estimated by sampling; a row projection whose
/// edge reaches outside its labels; precision locking falling back for a
/// pattern it cannot restrict, whose reads then hold the commit; the store-wide checkpoint refused on a graph
/// with no paged store; the derived structures' folds, by the maintenance pass
/// and by a reader past the cap; and a retrieval sidecar that was damaged,
/// refused and built instead.
fn engine_paths(seed: u64, violations: &mut Vec<String>) {
    use std::collections::BTreeMap;

    use engram_cypher::{Value, parse_any};
    use engram_graph::{Dir, Graph, QueryResult, run_stmt};

    let mut rng = Rng::new(seed ^ 0xE16E_0000);
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("engine paths: {what}"));
        }
    };
    let run = |g: &Graph, q: &str| -> Result<QueryResult, String> {
        let stmt = parse_any(q).map_err(|e| e.to_string())?;
        run_stmt(g, &stmt, BTreeMap::new()).map_err(|e| e.to_string())
    };
    let rows = |g: &Graph, q: &str| run(g, q).map(|r| r.rows);
    let sorted = |r: Result<Vec<Vec<Value>>, String>| {
        r.map(|mut rows| {
            rows.sort_by_key(|row| format!("{row:?}"));
            rows
        })
    };

    // A walk whose start names nothing to seek, toward an end with an inline
    // equality on a label no larger: driven from that end. The answer is the
    // written direction's.
    {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let accounts = 8 + rng.below(8) as i64;
        let _ = run(&g, &format!("UNWIND range(0, {accounts} - 1) AS i CREATE (:Account {{id: i}})"));
        let _ = run(
            &g,
            &format!(
                "UNWIND range(0, {}) AS i MATCH (a:Account {{id: i % {accounts}}}) CREATE (:Loan {{id: 1000 + i}})-[:deposit]->(a)",
                2 * accounts
            ),
        );
        let target = rng.below(accounts as u64) as i64;
        // OPTIONAL: the interpreter's walk, which the columnar planner (with
        // its own re-rooting) never takes.
        let q = format!("OPTIONAL MATCH (l:Loan)-[:deposit]->(a:Account {{id: {target}}}) RETURN l.id AS id");
        let turned = sorted(rows(&g, &q));
        g.set_selective_anchor(false);
        let written = sorted(rows(&g, &q));
        g.set_selective_anchor(true);
        expect(
            &format!("a walk turned to its seekable end answered otherwise: {turned:?} against {written:?}"),
            turned.is_ok() && turned == written,
        );
    }

    // Both ends bound: the hop is walked from the end with fewer edges.
    {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let friends = 20 + rng.below(20);
        let _ = run(&g, "CREATE (h:P {name: 'hub'})-[:KNOWS]->(:P {name: 'leaf'})");
        let _ = run(
            &g,
            &format!("MATCH (h:P {{name: 'hub'}}) UNWIND range(1, {friends}) AS i CREATE (h)-[:KNOWS]->(:P {{name: 'f' + toString(i)}})"),
        );
        let _ = g.warm();
        let r = rows(&g, "MATCH (h:P {name: 'hub'}), (l:P {name: 'leaf'}) MATCH (h)-[:KNOWS]-(l) RETURN count(*) AS n");
        expect(&format!("a hop between two bound ends lost its edge: {r:?}"), r == Ok(vec![vec![Value::Int(1)]]));
        let r = rows(&g, "MATCH (h:P {name: 'hub'}), (l:P {name: 'leaf'}) MATCH (l)-[:KNOWS]->(h) RETURN count(*) AS n");
        expect(&format!("a reversed hop forgot its direction: {r:?}"), r == Ok(vec![vec![Value::Int(0)]]));
        // A hop count estimated by sampling the label, not walking it all:
        // within the label's real fan-out here, where every edge leaves `hub`.
        g.set_estimate_sample_budget(2);
        let est = g.count_hop_estimate(&["P".to_string()], Dir::Out, &["KNOWS".to_string()], &[]);
        expect(&format!("a sampled hop count was refused: {est:?}"), est.is_ok());
    }

    // A count of a label under string equalities on two declared indexes:
    // the size of their intersection, no record read — the same count the
    // general path gives.
    {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let _ = run(&g, "CREATE INDEX doc_tag FOR (d:Doc) ON (d.tag)");
        let _ = run(&g, "CREATE INDEX doc_kind FOR (d:Doc) ON (d.kind)");
        let n = 30 + rng.below(30);
        let _ = run(
            &g,
            &format!("UNWIND range(1, {n}) AS i CREATE (:Doc {{i: i, tag: 't' + toString(i % 3), kind: 'k' + toString(i % 2)}})"),
        );
        let covered = rows(&g, "MATCH (d:Doc) WHERE d.tag = 't1' AND d.kind = 'k0' RETURN count(*) AS c");
        let want = (1..=n).filter(|i| i % 3 == 1 && i % 2 == 0).count() as i64;
        expect(
            &format!("a covered count disagreed with the data: {covered:?}, want {want}"),
            covered == Ok(vec![vec![Value::Int(want)]]),
        );
    }

    // A row projection whose edges reach outside its node labels: counted
    // out, never kept, so the algorithm sees the labelled nodes alone.
    {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let _ = run(&g, "CREATE (a:P {v: 1})-[:K]->(b:P {v: 2}), (b)-[:K]->(:Q {v: 3})");
        let r = rows(
            &g,
            "MATCH (a:P)-[:K]->(b) WITH collect({source: id(a), target: id(b), weight: 1.0}) AS edges \
             CALL engram.algo.project({name: 'p', nodeLabels: ['P'], edges: edges}) YIELD projection \
             RETURN projection IS NOT NULL AS built",
        );
        expect(&format!("a row projection with an edge outside its labels was not built: {r:?}"), r == Ok(vec![vec![Value::Bool(true)]]));
    }

    // Precision locking cannot restrict a pattern whose map reads its row
    // before the statement runs, so what it read is held by read-set
    // validation: a node it found that another changes to hold the value no
    // longer refuses the commit, which no restriction on the value would, as
    // it is asked of the node as it is now. A value every row shares is
    // worked out and restricted, a function's of a literal too: a node made
    // meanwhile with it refuses. Neither is refused for another label's node.
    // The tally is another number each time: one set to what it is writes
    // nothing, and a transaction that wrote nothing is held to nothing.
    {
        let k = 1 + rng.below(50) as i64;
        let commits = |look: &str, meanwhile: &str| -> Result<bool, String> {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            g.set_precision_locking(true);
            run(&g, &format!("CREATE (:Held {{k: {k}, v: 1}}), (:Held {{k: 0, v: 2}}), (:Tally {{c: 0}})"))?;
            let (open, looked) = g.with_txn(g.open_txn(), || run(&g, look));
            let then = looked.and_then(|_| run(&g, meanwhile));
            if let Err(e) = then {
                g.rollback_owned(open);
                return Err(e);
            }
            Ok(g.commit_owned(open).is_ok())
        };
        let by_its_row = format!("UNWIND [{k}] AS x MATCH (n:Held {{k: x}}) WITH sum(n.v) AS c MATCH (t:Tally) SET t.c = c + 1");
        let by_a_function = format!("MATCH (n:NeverMinted {{k: toInteger('{k}')}}) WITH count(n) AS c MATCH (t:Tally) SET t.c = c + 1");
        for (what, look, meanwhile, want) in [
            ("a node read by a row's value and changed", &by_its_row, format!("MATCH (n:Held {{k: {k}}}) SET n.k = {k} + 100"), false),
            ("a look by a row's value, another label's node", &by_its_row, format!("CREATE (:Elsewhere {{k: {k}}})"), true),
            ("a node made that a function's value looked for", &by_a_function, format!("CREATE (:NeverMinted {{k: {k}}})"), false),
            ("a look by a function's value, another label's node", &by_a_function, format!("CREATE (:Elsewhere {{k: {k}}})"), true),
        ] {
            let got = commits(look, &meanwhile);
            expect(&format!("{what}: the commit was taken {got:?}, want {want}"), got == Ok(want));
        }
    }

    // A scan of a label nobody has made answers nothing; and the checkpoint
    // is refused where no paged store is.
    {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_precision_locking(true);
        let r = rows(&g, "MATCH (n:NeverMinted {k: toInteger('1')}) RETURN n");
        expect(&format!("a scan of an unminted label was not answered empty: {r:?}"), r == Ok(Vec::new()));
        let r = rows(&g, "CALL engram.checkpoint() YIELD tail RETURN tail");
        expect(&format!("a checkpoint was answered with no paged store behind it: {r:?}"), r.is_err_and(|e| e.contains("paged")));
    }

    // The range index's fold: past its threshold a reader publishes the
    // overlay and the maintenance pass folds it; past the cap a reader
    // folds. Every id is found throughout.
    {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let fold_at = 4;
        g.set_range_fold_at(fold_at);
        g.set_prop_column_budget(0);
        g.set_columnar_scans(false);
        let _ = run(&g, "CREATE INDEX m_id FOR (n:Message) ON (n.id)");
        let _ = run(&g, "UNWIND range(0, 149) AS i CREATE (:Message {id: i})-[:HAS]->(:X)");
        let finds = |id: i64| rows(&g, &format!("MATCH (m:Message {{id: {id}}})-[:HAS]->(x) RETURN x")).map(|r| r.len());
        let mut found = finds(1) == Ok(1);
        let created = |from: i64, n: i64| {
            let _ = run(&g, &format!("UNWIND range({from}, {from} + {n} - 1) AS i CREATE (:Message {{id: i}})-[:HAS]->(:X)"));
        };
        created(10_000, 2 * fold_at as i64);
        found &= finds(10_000) == Ok(1);
        let mut folded = false;
        for _ in 0..64 {
            let r = g.refresh_stale_derived();
            if r.range_folds > 0 {
                folded = true;
                break;
            }
            if r.range_folds_abandoned > 0 {
                break;
            }
        }
        expect("the maintenance pass did not fold the range index", folded);
        created(20_000, (fold_at * engram_graph::READER_FOLD_FACTOR) as i64 + 1 + rng.below(8) as i64);
        found &= finds(20_000) == Ok(1) && finds(1) == Ok(1) && finds(10_001) == Ok(1);
        expect("an id was lost to a range index fold", found);
    }

    // A label's membership: past its fold threshold a reader publishes the
    // overlay, and the maintenance pass folds it in place. Four thousand
    // writes, so on odd seeds; the delta past the cap (`commit_window`) takes
    // the even ones.
    if !seed.is_multiple_of(2) {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_deferred_members_fold(true);
        let n = 4_200 + rng.below(100) as i64;
        let _ = run(&g, "UNWIND range(1, 100) AS i CREATE (:Member {i: i})");
        let _ = g.members(Some("Member"));
        let _ = run(&g, &format!("UNWIND range(101, {n}) AS i CREATE (:Member {{i: i}})"));
        let before = g.members(Some("Member")).map(|v| v.len()).ok();
        let report = g.refresh_stale_derived();
        let after = g.members(Some("Member")).map(|v| v.len()).ok();
        expect(
            &format!("the maintenance pass did not fold a label's membership, or lost a member: {before:?} {after:?} {report:?}"),
            report.members_refolded == 1 && before == Some(n as usize) && after == Some(n as usize),
        );
    }

    // A retrieval sidecar damaged on disk: refused, the reason recorded, the
    // index built instead, and its answers the same; and an OPTIONAL SEARCH
    // whose every hit its WHERE removes keeps one null row.
    {
        let dir = std::env::temp_dir().join(format!("engram-sim-retrieval-{}-{seed}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() {
            expect("the scratch directory could not be made", false);
            return;
        }
        let store = Store::new();
        let with_dir = || {
            let g = Graph::new(store.clone(), Realm(1), Namespace(1));
            g.set_retrieval_dir(Some(dir.clone()));
            g
        };
        let first = with_dir();
        let _ = run(&first, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v");
        let n = 6 + rng.below(6) as i64;
        for i in 0..n {
            let mut v = [0.05f64; 4];
            v[(i % 4) as usize] = 1.0;
            v[((i + 1) % 4) as usize] = 0.1 * (1 + i / 4) as f64;
            let _ = run(&first, &format!("CREATE (:Doc {{i: {i}, v: [{}]}})", v.map(|x| format!("{x:.2}")).join(", ")));
        }
        let ask = "CALL db.index.vector.queryNodes('emb', 3, [1.0, 0.1, 0.05, 0.05]) YIELD node, score RETURN node.i AS i, score";
        let want = rows(&first, ask);
        let persisted = first.persist_retrieval_indexes();
        let file = std::fs::read_dir(&dir)
            .ok()
            .and_then(|d| d.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "egrx")));
        match (persisted, file) {
            (Ok(1), Some(file)) => {
                if let Ok(mut bytes) = std::fs::read(&file) {
                    let mid = bytes.len() / 2;
                    bytes[mid] ^= 0x40;
                    let _ = std::fs::write(&file, &bytes);
                }
                let again = with_dir();
                let got = rows(&again, ask);
                expect(
                    &format!("a damaged sidecar was adopted, or the index built instead answered otherwise: {got:?} against {want:?}"),
                    want.is_ok() && got == want && again.retrieval_sidecar_refusal().is_some(),
                );
                let r = rows(
                    &again,
                    "OPTIONAL MATCH (d:Doc) SEARCH d IN (VECTOR INDEX emb FOR [1.0, 0.1, 0.05, 0.05] LIMIT 2) WHERE d.i < 0 RETURN d",
                );
                expect(&format!("an OPTIONAL SEARCH with nothing surviving kept no null row: {r:?}"), r == Ok(vec![vec![Value::Null]]));
            }
            other => expect(&format!("the vector index's sidecar was not persisted: {other:?}"), false),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The memory ceiling (remediation plan H11): reached, a statement is
    // refused at its door, at once, as a pressure a client may retry; lifted,
    // the same statement runs. The flag is the process's, which is why every
    // run holds `ONE_RUN_AT_A_TIME`: raised here, it would refuse another
    // run's statements in another thread.
    {
        use std::sync::atomic::Ordering::Relaxed;

        use engram_graph::RunError;
        use engram_graph::interp::MEMORY_CEILING_REACHED;

        /// Lowers the ceiling however the arm ends.
        struct Lower;
        impl Drop for Lower {
            fn drop(&mut self) {
                MEMORY_CEILING_REACHED.store(false, Relaxed);
            }
        }
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let Ok(stmt) = parse_any("UNWIND range(1, 3) AS i RETURN sum(i) AS s") else {
            expect("the ceiling's statement did not parse", false);
            return;
        };
        let lower = Lower;
        MEMORY_CEILING_REACHED.store(true, Relaxed);
        let refused = run_stmt(&g, &stmt, BTreeMap::new());
        drop(lower);
        let ran = run_stmt(&g, &stmt, BTreeMap::new()).map(|r| r.rows);
        expect(
            &format!("a statement was not refused at the memory ceiling, or not run once it lifted: {refused:?} {ran:?}"),
            matches!(refused, Err(RunError::MemoryPressure { .. })) && ran.is_ok_and(|r| r == vec![vec![Value::Int(6)]]),
        );
    }
}

/// Precision locking at the store's commit (the write path's phase 0): a
/// transaction carrying a predicate guard is checked against what committed
/// after its snapshot, read from the recent-commit window. A row matching the
/// predicate aborts it, in a delta past the latch's bound too, which is tested
/// before the latch; and with no window to read the store is walked for what
/// was changed since (ledger L-2773). Each verdict asserted, with the
/// rows each transaction meant to write present exactly when it committed.
fn commit_window(seed: u64, violations: &mut Vec<String>) {
    use std::sync::Arc;

    use engram_store::{ChangeGuard, StoreError};

    /// Matches a put to a key whose body starts `phantom`.
    struct Phantoms;
    impl ChangeGuard for Phantoms {
        fn conflicts(&self, _: &Store, key: &[u8], is_put: bool) -> bool {
            is_put && key.get(engram_key::PREFIX_LEN..).is_some_and(|b| b.starts_with(b"phantom"))
        }
    }
    let mut expect = |what: &str, ok: bool| {
        if !ok {
            violations.push(format!("commit window: {what}"));
        }
    };
    let p = prefix(4, Kind::NODE);
    let mine = |n: u64| format!("mine-{n}").into_bytes();
    let guarded = |store: &Store, n: u64| {
        let mut t = store.begin();
        t.set_change_guard(Arc::new(Phantoms));
        let _ = t.put(&p, &mine(n), StoredValue::Plain(vec![1]));
        t
    };

    // A row its predicate matches, committed after its snapshot: aborted,
    // nothing of it published.
    let store = Store::new();
    let t = guarded(&store, 1);
    let _ = store.put(&p, format!("phantom-{}", seed % 97).as_bytes(), StoredValue::Plain(vec![2]));
    let r = t.commit();
    expect(
        &format!("a transaction a phantom entered committed: {r:?}"),
        matches!(r, Err(StoreError::Conflict)) && store.get(&p, &mine(1)).is_none(),
    );
    // A delta past the bound: tested before the commit latch (ledger L-2770),
    // and a phantom among the rows aborts it. The delta is walked in key
    // order, and the other rows are named to sort before the phantom, so a
    // pass cut to its first `PRECISION_MAX_DELTA` keys would miss it. The same
    // rows with no phantom commit. Four thousand writes, so on even seeds; the
    // membership fold (`engine_paths`) takes the odd ones.
    if seed.is_multiple_of(2) {
        let t = guarded(&store, 2);
        let past = 4_097 + seed % 8;
        for i in 0..past {
            let _ = store.put(&p, format!("another-{i}").as_bytes(), StoredValue::Plain(vec![3]));
        }
        let _ = store.put(&p, b"phantom-late", StoredValue::Plain(vec![2]));
        let r = t.commit();
        expect(
            &format!("a transaction a phantom entered among more rows than the latch tests committed: {r:?}"),
            matches!(r, Err(StoreError::Conflict)) && store.get(&p, &mine(2)).is_none(),
        );
        let t = guarded(&store, 2);
        for i in 0..past {
            let _ = store.put(&p, format!("again-{i}").as_bytes(), StoredValue::Plain(vec![3]));
        }
        let r = t.commit();
        expect(
            &format!("a transaction no phantom entered did not commit past the latch's bound: {r:?}"),
            r.is_ok() && store.get(&p, &mine(2)).is_some(),
        );
    }
    // No window to read: the store is walked, and a phantom in it aborts.
    store.set_commit_window_validation(false);
    for (n, body, stands) in [(3, b"phantom-unseen".as_slice(), false), (4, b"another-unseen".as_slice(), true)] {
        let t = guarded(&store, n);
        let _ = store.put(&p, body, StoredValue::Plain(vec![2]));
        let r = t.commit();
        expect(
            &format!("a transaction with no window to read, its phantom {}: {r:?}", !stands),
            r.is_ok() == stands && store.get(&p, &mine(n)).is_some() == stands,
        );
    }
}

/// NO TWO NODES OF ONE KEY, EVER (ledger L-2773): MERGEs of a few keys with no
/// uniqueness constraint, in transactions left open while others commit, over
/// a store whose commit window keeps a key or a few, so nearly every commit is
/// of a transaction older than it. Seals and compactions fall between the
/// steps and, by the walk's hook, inside a walk, as another tenant's commits
/// do. A commit is refused as a conflict or stands; each key is made once.
fn old_transactions(seed: u64, violations: &mut Vec<String>) {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use engram_cypher::{Value, parse_any};
    use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};

    const KEYS: u64 = 4;
    let mut rng = Rng::new(seed ^ 0x01D7_4A25_0000_0000);
    let store = Store::new();
    store.set_commit_window_capacity(1 + rng.below(4) as usize);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let run = |src: &str| -> Result<Vec<Vec<Value>>, String> {
        let stmt = parse_any(src).map_err(|e| e.to_string())?;
        run_stmt(&g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
    };
    let _ = run("CREATE INDEX held_key FOR (n:Held) ON (n.key)");
    g.set_precision_locking(true);
    let far = prefix(9, Kind::NODE);
    // One thing beside the transactions: another tenant's commits, a seal or a
    // compaction.
    let beside = move |store: &Store, rng: &mut Rng| match rng.below(4) {
        0 => {
            store.seal();
        }
        1 => {
            store.compact_all();
        }
        _ => {
            for _ in 0..=rng.below(3) {
                let body = rng.below(1_000).to_be_bytes();
                let _ = store.put(&far, &body, StoredValue::Plain(vec![1]));
            }
        }
    };
    // Inside a walk too, once in sixteen of its parts.
    let (inside, held) = (Mutex::new(Rng::new(rng.next_u64())), store.clone());
    store.set_span_window_hook(Some(Arc::new(move || {
        let mut rng = inside.lock().unwrap_or_else(|e| e.into_inner());
        if rng.below(16) == 0 {
            beside(&held, &mut rng);
        }
    })));
    let mut open: Vec<GraphTxn> = Vec::new();
    let mut wrong = |what: String| violations.push(format!("old transactions: {what}"));
    for step in 0..40 {
        match rng.below(3) {
            0 | 1 if open.len() < 4 => {
                let src = format!("MERGE (n:Held {{key: {}}})", rng.below(KEYS));
                let (txn, r) = g.with_txn(g.open_txn(), || run(&src));
                if let Err(e) = r {
                    wrong(format!("step {step}: `{src}`: {e}"));
                }
                open.push(txn);
            }
            2 => beside(&store, &mut rng),
            _ => {
                let txn = open.swap_remove(rng.below(open.len() as u64) as usize);
                if let Err(e) = g.commit_owned(txn) {
                    if !matches!(e, GraphError::TxnConflict) {
                        wrong(format!("step {step}: a commit ended otherwise than by a conflict: {e:?}"));
                    }
                }
            }
        }
    }
    for txn in open {
        let _ = g.commit_owned(txn);
    }
    // The hook holds the store, and the store the hook.
    store.set_span_window_hook(None);
    match run("MATCH (n:Held) WITH n.key AS k, count(*) AS c WHERE c > 1 RETURN k, c") {
        Ok(rows) if rows.is_empty() => {}
        r => wrong(format!("a key was made twice: {r:?}")),
    }
    // And one that nobody is beside commits.
    for key in 0..KEYS {
        let _ = run(&format!("MERGE (n:Held {{key: {key}}})"));
    }
    match run("MATCH (n:Held) RETURN count(n)") {
        Ok(rows) if rows == [vec![Value::Int(KEYS as i64)]] => {}
        r => wrong(format!("{KEYS} keys were merged at the end, and there are {r:?}")),
    }
}

/// What one run of the commit latch's budget of time came to
/// ([`latch_budget_run`]): the seed's choices, the outcome, and how far the
/// store's refusal counters rose over the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatchBudgetRun {
    /// Rows made and deleted under the range after its read point.
    pub made: u64,
    /// Whether the reader validated from the commit window.
    pub window: bool,
    /// Whether the deletes were sealed into a segment before the commit.
    pub sealed: bool,
    /// The virtual clock's readings, each the nanoseconds it stood at.
    pub readings: Vec<u64>,
    /// Whether the clocked store refused the reader's commit.
    pub refused: bool,
    /// Whether the store given no clock committed the same reader.
    pub unclocked_committed: bool,
    /// `RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET`'s rise over the run.
    pub past_the_budget: u64,
    /// `RANGE_READS_REFUSED_PAST_THE_POINT_READ_CAP`'s rise over the run.
    pub past_the_cap: u64,
}

/// [`LatchBudgetRun`] for `seed`, run alone: the run holds the lock every
/// seed's run holds, so the counters' rise over it is its own.
pub fn latch_budget_run(seed: u64) -> LatchBudgetRun {
    let _one = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    latch_budget(seed)
}

/// THE COMMIT LATCH'S BUDGET OF TIME, crossed by a virtual clock (ledger
/// L-2522). A transaction reads a range at its snapshot and writes
/// elsewhere; rows are then made and deleted under the range, each of which
/// costs its commit one point read under the commit latch and refuses
/// nothing. The store is given a clock the run moves itself
/// ([`engram_store::LatchClock::new`]): each reading after the first moves
/// it on by a step the seed draws, between a quarter of the budget and the
/// whole of it, so the budget is crossed at the second reading or as late as
/// the fifth, and the commit is refused there, before the count's cap. The
/// same rows on a store given no clock commit: there the cap alone holds
/// the reads. Each call builds its own stores and clock, so one seed's two
/// runs make the same reads and readings.
fn latch_budget(seed: u64) -> LatchBudgetRun {
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::{Arc, Mutex};

    use engram_store::{
        LatchClock, RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET as PAST_THE_BUDGET,
        RANGE_READS_REFUSED_PAST_THE_POINT_READ_CAP as PAST_THE_CAP,
    };

    let mut rng = Rng::new(seed ^ 0x1A7C_4B0D_0000_0000);
    let every = LatchClock::READS_BETWEEN_READINGS as u64;
    // Enough rows for the clock's fifth reading, and more by the seed.
    let made = 4 * every + 1 + rng.below(4 * every);
    let window = rng.below(2) == 0;
    let sealed = rng.below(2) == 0;
    let clock_seed = rng.next_u64();
    let p = prefix(6, Kind::KV);
    // A store with one row under the range, and a reader of the range that
    // writes elsewhere; then the rows made and deleted after its read point.
    let reader = |clock: Option<LatchClock>| {
        let store = Store::new();
        store.set_commit_window_validation(window);
        if let Some(clock) = clock {
            let _ = store.set_latch_clock(clock);
        }
        let _ = store.put(&p, b"pair:old", StoredValue::Plain(vec![1]));
        if sealed {
            let _ = store.seal();
        }
        let mut t = store.begin();
        t.note_read_range(&p, b"pair:");
        let _ = t.put(&p, b"elsewhere", StoredValue::Plain(vec![2]));
        for i in 0..made {
            let body = format!("pair:made{i:03}");
            let _ = store.put(&p, body.as_bytes(), StoredValue::Plain(vec![3]));
            store.delete(&p, body.as_bytes());
        }
        if sealed {
            let _ = store.seal();
        }
        t.commit()
    };
    // The virtual clock: where it stands, the seeded steps, and each reading.
    let state = Arc::new(Mutex::new((0u64, Rng::new(clock_seed), Vec::<u64>::new())));
    let read = Arc::clone(&state);
    let clock = LatchClock::new(move || {
        let mut s = read.lock().unwrap_or_else(|e| e.into_inner());
        let (at, rng, readings) = &mut *s;
        if !readings.is_empty() {
            let quarter = LatchClock::BUDGET_NS / 4;
            *at += quarter + rng.below(3 * quarter + 1);
        }
        readings.push(*at);
        *at
    });
    let (budget_before, cap_before) = (PAST_THE_BUDGET.load(Relaxed), PAST_THE_CAP.load(Relaxed));
    let refused = reader(Some(clock)).is_err();
    let unclocked_committed = reader(None).is_ok();
    let past_the_budget = PAST_THE_BUDGET.load(Relaxed) - budget_before;
    let past_the_cap = PAST_THE_CAP.load(Relaxed) - cap_before;
    let readings = state.lock().unwrap_or_else(|e| e.into_inner()).2.clone();
    LatchBudgetRun {
        made,
        window,
        sealed,
        readings,
        refused,
        unclocked_committed,
        past_the_budget,
        past_the_cap,
    }
}

/// What one run of the block cache giving way to statements came to
/// ([`cache_gives_way_run`], ledger L-2534): the seed's choices, the
/// refusals by when they came, and where the cache was left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGivesWayRun {
    /// What each borrower grows to, in MiB, as the seed drew it.
    pub borrowers_mb: Vec<u64>,
    /// The statement pool at the first sample, in MiB, the cache's room in it.
    pub pool_mb: u64,
    /// The cache's room in the pool at the first sample, in MiB.
    pub room_mb: u64,
    /// The statements refused while what statements held fit in the pool
    /// with the cache's room in it, two steps of a cut under it: which (the
    /// borrowers by their place, the runaway last), and what the pool held
    /// then, in MiB. Empty, if the cache gives way as it should.
    pub refused_within: Vec<(usize, u64)>,
    /// The statement refused once the runaway took the pool past what the
    /// cache would give, what the pool held then, and the pool the cache had
    /// given, in MiB.
    pub refused_past: Vec<(usize, u64, u64)>,
    /// The refusals a full pool made over the run, by its counter.
    pub pool_full_refusals: u64,
    /// The cuts of the cache the statements' sizings made.
    pub cuts: u64,
    /// What those cuts fell short of what they asked, in MiB.
    pub shortfall_mb: u64,
    /// The cache's target once the run ended, in MiB.
    pub target_mb: u64,
    /// What the cache held once the run ended, in MiB.
    pub resident_mb: u64,
    /// What the statements still counted as borrowed from the cache once
    /// all had ended.
    pub borrowed_after: u64,
}

/// [`CacheGivesWayRun`] for `seed`, run alone: the run holds the lock every
/// seed's run holds, so the process's figures over it are its own.
pub fn cache_gives_way_run(seed: u64) -> CacheGivesWayRun {
    let _one = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    cache_gives_way(seed)
}

/// THE BLOCK CACHE GIVES WAY TO STATEMENTS (ledger L-2534), a seeded mix of
/// borrowers and a runaway against a ceiling of 2,048 MiB. A warm cache of
/// the seed's size is registered as the server registers its own; the
/// scenario plays the governor, publishing the pool, its cache room and the
/// borrow ledger every few sizings as the seed draws, on a model of the
/// process's memory — a constant besides the cache, what the cache holds,
/// and what statements hold. Two to four borrowers, each a statement of its
/// own realm on a thread of its own, grow in steps of one to eight MiB in
/// the seed's order to what the seed drew, together two steps of a cut or
/// more under the pool, and what they hold past their equal shares a step
/// under half the cache's room, which the cache keeps for statements within
/// their shares: none is refused, the cache cut by their sizings. Then a
/// runaway grows past the pool the cache will give, and the work-conserving
/// share refuses the largest excess. Each statement's thread does only what the scenario
/// tells it, one step at a time, so one seed's two runs size alike, cut the
/// cache alike, and refuse alike.
// Real threads: a statement's meter and its cancel flag are its thread's,
// so each statement needs one of its own. The scenario tells each what to do
// one step at a time and waits for its answer, so no scheduling enters what
// the run does or reads.
#[allow(clippy::disallowed_methods)]
fn cache_gives_way(seed: u64) -> CacheGivesWayRun {
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::mpsc::{Receiver, Sender, channel};

    use engram_graph::interp::MEMORY_MAX_MB;
    use engram_graph::stmt_memory::{
        BORROWED_FROM_CACHE, CACHE_CUT_SHORTFALL_BYTES, CACHE_CUTS, POOL_FULL_REFUSALS, STATEMENT_POOL,
        STATEMENT_POOL_CACHE_ROOM, STATEMENT_SHARE_FLOOR, granted_since_sample, holders, publish_pool, result_bytes,
        sample_borrowed_bytes, statement_bytes, transaction_bytes, with_statement_charge_for_test,
    };
    use engram_store::paged::BlockCache;

    const MIB: u64 = 1024 * 1024;
    const CEILING: u64 = 2048 * MIB;
    const BESIDES: u64 = 560 * MIB;
    const FLOOR: usize = 64 << 20;
    const BLOCK: u64 = 256 << 10;
    /// Two steps of a sizing's cut: the margin under the pool the borrowers
    /// stay within.
    const MARGIN: u64 = 128 * MIB;

    /// Puts the process's figures back however the run ends.
    struct Governed(u64, u64, u64, u64);
    impl Drop for Governed {
        fn drop(&mut self) {
            engram_graph::build_budget::set_block_cache(None);
            publish_pool(self.1, self.2, granted_since_sample());
            STATEMENT_SHARE_FLOOR.store(self.3, Relaxed);
            MEMORY_MAX_MB.store(self.0, Relaxed);
        }
    }

    /// What a statement's thread is told: size to so many bytes, or end.
    enum Told {
        Size(u64),
        End,
    }

    /// A statement of its own realm on a thread of its own, sizing as told.
    struct Statement {
        realm: u32,
        tell: Sender<Told>,
        answers: Receiver<Result<(), String>>,
        thread: std::thread::JoinHandle<()>,
    }

    impl Statement {
        /// Started, and entered before this returns: the statements enter
        /// in the run's order, so a tie between two excesses, which the
        /// share breaks by the order they entered in, falls alike every run.
        fn start(realm: u32) -> Statement {
            let (tell, told) = channel::<Told>();
            let (answer, answers) = channel::<Result<(), String>>();
            let thread = std::thread::spawn(move || {
                let g = engram_graph::Graph::new(Store::new(), Realm(realm), Namespace(1));
                with_statement_charge_for_test(&g, |size| {
                    let _ = answer.send(Ok(()));
                    while let Ok(Told::Size(bytes)) = told.recv() {
                        let _ = answer.send(size(bytes).map_err(|e| format!("{e:?}")));
                    }
                });
            });
            let _ = answers.recv();
            Statement {
                realm,
                tell,
                answers,
                thread,
            }
        }

        fn size(&self, bytes: u64) -> Result<(), String> {
            let _ = self.tell.send(Told::Size(bytes));
            self.answers.recv().unwrap_or_else(|_| Err("its thread ended".to_string()))
        }

        fn end(self) {
            let _ = self.tell.send(Told::End);
            let _ = self.thread.join();
        }
    }

    /// What statements, held results and open transactions hold.
    fn held() -> u64 {
        statement_bytes().saturating_add(result_bytes()).saturating_add(transaction_bytes())
    }

    /// A governor's sample, in the server's order, on the model's memory:
    /// the pool and its cache room, published, and what statements borrow
    /// past their equal shares taken.
    fn sample(cache: &BlockCache) -> (u64, u64) {
        let room = (cache.resident_bytes() as u64).saturating_sub(cache.floor_bytes() as u64);
        let statements = held();
        let rss = BESIDES + cache.resident_bytes() as u64 + statements;
        let granted = granted_since_sample();
        let (high, tenth) = (CEILING * 9 / 10, CEILING / 10);
        let pool = high.saturating_sub(rss.saturating_sub(statements).saturating_sub(room)).max(tenth);
        let without = high.saturating_sub(rss.saturating_sub(statements)).max(tenth);
        publish_pool(pool, pool - without, granted);
        let _ = sample_borrowed_bytes();
        (pool, pool - without)
    }

    /// The pool a sizing is judged against now: the pool published without
    /// the cache's room, and with what the cache has given since.
    fn given() -> u64 {
        let (pool, room) = (STATEMENT_POOL.load(Relaxed), STATEMENT_POOL_CACHE_ROOM.load(Relaxed));
        let room = room.min(pool);
        pool - room + granted_since_sample().min(room)
    }

    /// The run's tally: what each statement holds, which are stopped, the
    /// refusals by when they came, and the sizings made.
    struct Tally {
        sizes: Vec<u64>,
        stopped: Vec<bool>,
        within: Vec<(usize, u64)>,
        past: Vec<(usize, u64, u64)>,
        sizings: u64,
        every: u64,
    }

    impl Tally {
        /// One step of statement `i` by `by` bytes, the governor sampling
        /// every few: each statement newly stopped, with what the pool held.
        fn step(&mut self, statements: &[Statement], cache: &BlockCache, i: usize, by: u64, within: bool) {
            self.sizes[i] += by;
            let holding = held() + by;
            let answered = statements[i].size(self.sizes[i]);
            // The pool the sizing was judged against, read before a sample
            // publishes another.
            let judged = given();
            self.sizings += 1;
            if self.sizings.is_multiple_of(self.every) {
                let _ = sample(cache);
            }
            let looks = holders();
            for (j, s) in statements.iter().enumerate() {
                let now = looks.iter().any(|h| h.realm == s.realm && h.stopped) || (j == i && answered.is_err());
                if now && !self.stopped[j] {
                    self.stopped[j] = true;
                    if within {
                        self.within.push((j, holding / MIB));
                    } else {
                        self.past.push((j, holding / MIB, judged / MIB));
                    }
                }
            }
        }
    }

    let mut rng = Rng::new(seed ^ 0x2534_CAC4_E000_0000);
    let governed = Governed(
        MEMORY_MAX_MB.swap(CEILING / MIB, Relaxed),
        STATEMENT_POOL.load(Relaxed),
        STATEMENT_POOL_CACHE_ROOM.load(Relaxed),
        STATEMENT_SHARE_FLOOR.swap(64 * MIB, Relaxed),
    );
    // The warm cache: 768 MiB or more, by the seed, of blocks read twice.
    let cache = BlockCache::new(1536 << 20);
    cache.set_floor_bytes_for_test(FLOOR);
    let warm = 768 * MIB + rng.below(257) * MIB;
    for i in 0..warm / BLOCK {
        drop(cache.admit_for_test(11, i * 4096, BLOCK as usize));
    }
    engram_graph::build_budget::set_block_cache(Some(&cache));
    let (cuts, shortfall, full) =
        (CACHE_CUTS.load(Relaxed), CACHE_CUT_SHORTFALL_BYTES.load(Relaxed), POOL_FULL_REFUSALS.load(Relaxed));
    let (pool, room) = sample(&cache);
    // The borrowers' sizes: together two steps of a cut under the pool, or
    // more, split by the seed's weights.
    let n = 2 + rng.below(3) as usize;
    let together = pool - MARGIN - rng.below(193) * MIB;
    let weights: Vec<u64> = (0..n).map(|_| 1 + rng.below(8)).collect();
    let sum: u64 = weights.iter().sum();
    let drawn: Vec<u64> = weights.iter().map(|w| together / MIB * w / sum).collect();
    // What they hold past their equal shares — the runaway's realm counts,
    // in flight from the start — within a step of a cut under half the
    // cache's room, each excess cut back by as much.
    let share = pool / MIB / (n as u64 + 1);
    let allowance = (room / MIB / 2).saturating_sub(MARGIN / MIB / 2);
    let excess: u64 = drawn.iter().map(|b| b.saturating_sub(share)).sum();
    let borrowers_mb: Vec<u64> = drawn
        .iter()
        .map(|&b| if excess > allowance && b > share { share + (b - share) * allowance / excess } else { b })
        .collect();
    let statements: Vec<Statement> = (0..=n).map(|i| Statement::start(2534 + i as u32)).collect();
    let mut tally = Tally {
        sizes: vec![0; n + 1],
        stopped: vec![false; n + 1],
        within: Vec::new(),
        past: Vec::new(),
        sizings: 0,
        every: 4 + rng.below(12),
    };
    // The borrowers grow in the seed's order, one to eight MiB a step.
    loop {
        let growing: Vec<usize> =
            (0..n).filter(|&i| !tally.stopped[i] && tally.sizes[i] < borrowers_mb[i] * MIB).collect();
        if growing.is_empty() {
            break;
        }
        let i = growing[rng.below(growing.len() as u64) as usize];
        let by = ((1 + rng.below(8)) * MIB).min(borrowers_mb[i] * MIB - tally.sizes[i]);
        tally.step(&statements, &cache, i, by, true);
    }
    // The runaway grows past the pool until the share refuses someone.
    let runaway = n;
    while tally.past.is_empty() && tally.sizes[runaway] < pool + 512 * MIB && !tally.stopped[runaway] {
        let by = (1 + rng.below(8)) * MIB;
        tally.step(&statements, &cache, runaway, by, false);
    }
    for s in statements {
        s.end();
    }
    let run = CacheGivesWayRun {
        borrowers_mb,
        pool_mb: pool / MIB,
        room_mb: room / MIB,
        refused_within: tally.within,
        refused_past: tally.past,
        pool_full_refusals: POOL_FULL_REFUSALS.load(Relaxed) - full,
        cuts: CACHE_CUTS.load(Relaxed) - cuts,
        shortfall_mb: (CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) - shortfall) / MIB,
        target_mb: cache.target_bytes() as u64 / MIB,
        resident_mb: cache.resident_bytes() as u64 / MIB,
        borrowed_after: BORROWED_FROM_CACHE.load(Relaxed),
    };
    drop(governed);
    run
}

/// [`latch_budget`] as a seed's run checks it: the clocked commit refused at
/// the first reading the budget was spent by, counted once by the budget and
/// never by the cap, and the store given no clock committing the same rows.
fn latch_budget_held(seed: u64, violations: &mut Vec<String>) {
    use engram_store::LatchClock;

    let run = latch_budget(seed);
    let began = run.readings.first().copied().unwrap_or(0);
    let crossed = run.readings.iter().position(|at| at - began >= LatchClock::BUDGET_NS);
    let held = run.refused
        && run.unclocked_committed
        && run.past_the_budget == 1
        && run.past_the_cap == 0
        && (2..=5).contains(&run.readings.len())
        && crossed == Some(run.readings.len() - 1);
    if !held {
        violations.push(format!("latch budget: the virtual clock's crossing was not refused as it says: {run:?}"));
    }
}

/// Every `sometimes!` event the swept subsystems declare.
pub fn declared_events() -> Vec<engram_observe::SometimesEvent> {
    let mut out = Vec::new();
    out.extend(Store::register().sometimes_events().to_vec());
    out.extend(
        engram_log::CommitLog::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(Shard::register().sometimes_events().to_vec());
    out.extend(engram_key::KeyCodec::register().sometimes_events().to_vec());
    out.extend(
        engram_exec::ExecOperators::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_crypto::CryptoSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_crypto::KeyRingSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_keystore::KeystoreSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_authz::AuthzSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_audit::AuditSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_authz::LimitSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_objstore::ObjectStorage::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_blob::BlobLayer::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_cypher::CypherFrontend::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_graph::GraphLayer::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_graph::columns::ColumnCrypto::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_graph::FederationSeam::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_graph::AccessControl::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_bolt::BoltWire::register()
            .sometimes_events()
            .to_vec(),
    );
    out.extend(
        engram_store::replica::Replication::register()
            .sometimes_events()
            .to_vec(),
    );
    out
}

/// The sweep: run `seeds` consecutive seeds from `base`, fail on any per-seed
/// violation, and enforce the coverage floor across the whole sweep.
pub fn sweep(base: u64, seeds: u64) -> Result<SweepReport, SweepFailure> {
    sweep_runs(base, seeds, run_seed, &declared_events())
}

/// The sweep's decision logic, parametrized over the runner.
///
/// Public so its FAILURE branches are testable with fabricated reports. On a
/// healthy corpus none of them execute, so canaries that disabled them came
/// back NOT DETECTED — enforcement whose only exercise is a healthy input is
/// enforcement nobody has watched fire, and this seam is what lets the tests
/// hand it unhealthy input on purpose.
pub fn sweep_runs(
    base: u64,
    seeds: u64,
    mut run: impl FnMut(u64) -> RunReport,
    declared: &[engram_observe::SometimesEvent],
) -> Result<SweepReport, SweepFailure> {
    let mut traces = Vec::new();
    let mut failures = Vec::new();
    for seed in base..base + seeds {
        let report = run(seed);
        // A trace violation (an `always!` broken, an `unreachable!` reached)
        // is a seed failure exactly like an invariant string — merged HERE so
        // the merge itself sits in testable code rather than in the runner.
        let mut violations = report.violations.clone();
        for v in report.trace.violations() {
            violations.push(format!("trace violation: {}", v.name));
        }
        if !violations.is_empty() {
            failures.push((seed, report.config.clone(), violations));
        }
        traces.push(report.trace);
    }
    if !failures.is_empty() {
        return Err(SweepFailure::SeedViolations(failures));
    }

    let coverage = engram_observe::coverage(declared.iter(), traces.iter());
    if !coverage.is_covered() {
        // The floor. Never-fired is a FAILURE, not a note: a simulation that
        // never reaches a state proves nothing about behaviour in it, and the
        // report would otherwise read as a clean bill for territory never
        // visited.
        return Err(SweepFailure::CoverageFloor {
            never_fired: coverage.never_fired,
        });
    }
    Ok(SweepReport {
        seeds,
        hit: coverage.hit,
        undeclared: coverage.undeclared,
    })
}

/// A passing sweep's summary.
#[derive(Debug)]
pub struct SweepReport {
    /// Seeds run.
    pub seeds: u64,
    /// Declared events observed.
    pub hit: Vec<String>,
    /// Observed events nobody declared — outside the floor, reported so the
    /// declared set cannot quietly fall behind the code.
    pub undeclared: Vec<String>,
}

/// Why a sweep failed.
#[derive(Debug)]
pub enum SweepFailure {
    /// Seeds with invariant violations: (seed, config, violations).
    SeedViolations(Vec<(u64, Config, Vec<String>)>),
    /// Declared events that never fired across the whole sweep.
    CoverageFloor {
        /// The gap.
        never_fired: Vec<String>,
    },
}
