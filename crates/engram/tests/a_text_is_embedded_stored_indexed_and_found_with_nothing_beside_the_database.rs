//! NEAREST NEIGHBOURS WITH NOTHING BESIDE THE DATABASE: texts embedded by the
//! built-in embedder, stored as vectors, indexed, and found by every road there
//! is, in a program and for a driver over Bolt. The model is made up as the test
//! runs, so what is near what means nothing; that every road finds the SAME
//! nearest, by the vectors that are stored, is what is held here.
#[path = "../../engram-embed/tests/support/tiny.rs"]
mod tiny;

#[path = "support/scratch.rs"]
mod scratch;

use std::collections::BTreeMap;
use std::path::PathBuf;

use engram::server::ServeOptions;
use engram::{Database, ErrorCode, Options, Param, Params, Row, Security, Session, Value, ValueRef};
use engram_test_tls::{connect, pki};
use tiny::PLAIN;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(what: &str) -> TmpDir {
        let dir = TmpDir(std::env::temp_dir().join(format!("engram-lib-builtin-{what}-{}", std::process::id())));
        scratch::clear(&dir.0);
        dir
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        scratch::clear(&self.0);
    }
}

/// A folder with the made-up model.
fn folder(what: &str) -> TmpDir {
    let dir = TmpDir::new(what);
    PLAIN.write(&dir.0);
    dir
}

fn rows(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

fn floats(v: &Value) -> Vec<f32> {
    match v.view() {
        ValueRef::Vector(v) => v.as_f32().expect("32-bit floats").to_vec(),
        other => panic!("no vector: {other:?}"),
    }
}

fn int(v: &Value) -> i64 {
    v.as_int().expect("a whole number")
}

/// The numbers of the `k` nearest to `q`, by comparing it with every one.
fn nearest(all: &[(i64, Vec<f32>)], q: &[f32], k: usize) -> Vec<i64> {
    let cosine = |v: &[f32]| {
        let dot = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(a, b)| f64::from(*a) * f64::from(*b)).sum::<f64>();
        dot(v, q) / (dot(v, v) * dot(q, q)).sqrt()
    };
    let mut by: Vec<(f64, i64)> = all.iter().map(|(n, v)| (cosine(v), *n)).collect();
    by.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    by.truncate(k);
    by.into_iter().map(|b| b.1).collect()
}

fn sorted(mut v: Vec<i64>) -> Vec<i64> {
    v.sort_unstable();
    v
}

const THINGS: [&str; 12] =
    ["kettle", "harbour", "ladder", "orchard", "lantern", "bridge", "violin", "glacier", "notebook", "tunnel", "market", "compass"];
const DEEDS: [&str; 10] = [
    "was repaired",
    "was painted green",
    "failed twice",
    "is closed on Mondays",
    "was sold",
    "needs a new belt",
    "was measured",
    "opened in spring",
    "lost its key",
    "was moved by hand",
];

/// `n` notes, each text another, and an index over what they mean.
fn notes(s: &mut Session, n: i64) {
    rows(s, "CREATE VECTOR INDEX meanings FOR (n:Remark) ON n.meaning OPTIONS {indexConfig: {`vector.dimensions`: 16}}");
    for from in (0..n).step_by(40) {
        let texts: Vec<Param> = (from..n.min(from + 40))
            .map(|i| {
                let (a, b, c) = (i as usize % 12, i as usize / 12 % 10, i / 120);
                let text = format!("The {} {} for the {c}th time.", THINGS[a], DEEDS[b]);
                Param::Map(BTreeMap::from([("n".to_string(), Param::from(i)), ("text".to_string(), Param::from(text))]))
            })
            .collect();
        s.run(
            "UNWIND $notes AS note CREATE (r:Remark {n: note.n, text: note.text}) SET r.meaning = ai.text.embed(note.text, 'builtin')",
            Params::new().with("notes", Param::List(texts)),
        )
        .unwrap_or_else(|e| panic!("the notes from {from} on: {e}"));
    }
}

#[test]
fn every_road_finds_the_same_neighbours() {
    let model = folder("roads");
    let options = Options::in_memory().workers(2).embed_builtin_own(&model.0, None).expect("the made-up model");
    let db = Database::open(options).expect("a database opens");
    assert!(
        db.open_report().notices.iter().any(|n| n.contains("`builtin` turns text into vectors in this process")),
        "the open does not say it: {:?}",
        db.open_report().notices
    );
    let mut s = db.session().expect("a session");
    notes(&mut s, 240);
    let all: Vec<(i64, Vec<f32>)> = rows(&mut s, "MATCH (r:Remark) RETURN r.n, r.meaning").iter().map(|r| (int(&r[0]), floats(&r[1]))).collect();
    assert_eq!(all.len(), 240);
    assert_eq!(all[0].1.len(), PLAIN.width);

    const ASKED: &str = "Who painted the ladder green?";
    let question = floats(&rows(&mut s, &format!("RETURN ai.text.embed('{ASKED}', 'builtin')"))[0][0]);
    let due = nearest(&all, &question, 10);

    let numbers = |s: &mut Session, text: &str| rows(s, text).iter().map(|r| int(&r[0])).collect::<Vec<i64>>();
    let by_search = format!("MATCH (r:Remark) SEARCH r IN (VECTOR INDEX meanings FOR ai.text.embed('{ASKED}', 'builtin') LIMIT 10) RETURN r.n");
    assert_eq!(sorted(numbers(&mut s, &by_search)), sorted(due.clone()), "SEARCH finds others than the nearest");
    let by_call = format!("CALL db.index.vector.queryNodes('meanings', 10, ai.text.embed('{ASKED}', 'builtin')) YIELD node RETURN node.n");
    assert_eq!(sorted(numbers(&mut s, &by_call)), sorted(due.clone()), "db.index.vector.queryNodes finds others than the nearest");
    let by_order = format!("MATCH (r:Remark) RETURN r.n ORDER BY vector.similarity.cosine(r.meaning, ai.text.embed('{ASKED}', 'builtin')) DESC LIMIT 10");
    assert_eq!(sorted(numbers(&mut s, &by_order)), sorted(due.clone()), "an ordered scan finds others than the nearest");
    let typed: Vec<i64> = s
        .graph()
        .vector_search("meanings", question, 10)
        .expect("the typed search")
        .into_rows()
        .map(|r| {
            let v = r.into_values();
            let node = v[0].view().as_node().expect("a node");
            node.get("n").and_then(|n| n.as_int()).expect("its number")
        })
        .collect();
    assert_eq!(sorted(typed), sorted(due), "the typed search finds others than the nearest");

    // Each one's nearest, of all at once.
    let pairs = rows(
        &mut s,
        "CALL engram.algo.knn.stream({nodeLabels: ['Remark'], nodeProperties: {meaning: 'COSINE'}, topK: 3, similarityCutoff: -1.0}) \
         YIELD node1, node2 RETURN node1, node2",
    );
    let number_of: BTreeMap<i64, i64> = rows(&mut s, "MATCH (r:Remark) RETURN id(r), r.n").iter().map(|r| (int(&r[0]), int(&r[1]))).collect();
    for (n, v) in all.iter().step_by(37) {
        let others: Vec<(i64, Vec<f32>)> = all.iter().filter(|o| o.0 != *n).cloned().collect();
        let of: Vec<i64> = pairs.iter().filter(|p| number_of[&int(&p[0])] == *n).map(|p| number_of[&int(&p[1])]).collect();
        assert_eq!(sorted(of), sorted(nearest(&others, v, 3)), "engram.algo.knn finds others than the nearest of {n}");
    }
    drop(s);
    db.close().expect("closed");
}

/// The index at its defaults over more than it compares one by one. How many of
/// the ten nearest it finds is printed; far fewer than most is a fault.
#[test]
fn an_index_at_its_defaults_finds_most_of_the_nearest() {
    let model = folder("recall");
    let options = Options::in_memory().workers(2).embed_builtin_own(&model.0, None).expect("the made-up model");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    notes(&mut s, 3_000);
    let all: Vec<(i64, Vec<f32>)> = rows(&mut s, "MATCH (r:Remark) RETURN r.n, r.meaning").iter().map(|r| (int(&r[0]), floats(&r[1]))).collect();
    let (mut found, mut asked) = (0, 0);
    for i in 0..40 {
        let text = format!("Was the {} moved, or the {}?", THINGS[i % 12], THINGS[(i * 5 + 1) % 12]);
        let question = floats(&rows(&mut s, &format!("RETURN ai.text.embed('{text}', 'builtin')"))[0][0]);
        let due = nearest(&all, &question, 10);
        let is = rows(
            &mut s,
            &format!("CALL db.index.vector.queryNodes('meanings', 10, ai.text.embed('{text}', 'builtin')) YIELD node RETURN node.n"),
        );
        found += is.iter().filter(|r| due.contains(&int(&r[0]))).count();
        asked += 10;
    }
    println!("recall@10 at the index's defaults, 3,000 vectors of 16 numbers: {found} of {asked}");
    assert!(found * 10 >= asked * 9, "the index finds {found} of the {asked} nearest");
    drop(s);
    db.close().expect("closed");
}

#[test]
fn what_it_does_not_take_is_refused_by_name_and_points_elsewhere() {
    let model = folder("limits");
    let options = Options::in_memory().workers(2).embed_builtin_own(&model.0, Some(8)).expect("a length the model names");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    assert_eq!(floats(&rows(&mut s, "RETURN ai.text.embed('short', 'builtin')")[0][0]).len(), 8, "a vector is not of the length that was asked for");
    let mut refused = |text: &str| s.run(text, ()).expect_err("refused").to_string();
    let said = refused("RETURN ai.text.embed(reduce(t = '', i IN range(1, 600) | t + 'x '), 'builtin')");
    assert!(said.contains("embed it in parts"), "a text too long is refused otherwise: {said}");
    let said = refused("CALL ai.text.embedBatch([i IN range(1, 65) | 'x' + toString(i)], 'builtin') YIELD vector RETURN count(vector)");
    assert!(said.contains("more than the 64 of a call"), "a call too large is refused for something else: {said}");
    assert!(said.contains("--embed-provider"), "a call too large does not say where to turn: {said}");
    let said = refused("RETURN ai.text.embed('x', 'builtin', {space: 'another@1'})");
    assert!(said.contains("not `another@1`"), "another space is served: {said}");
    // An index of another model's vectors, of the very same length.
    rows(&mut s, "CREATE VECTOR INDEX others FOR (n:Remark) ON n.other OPTIONS {indexConfig: {`vector.dimensions`: 8, `engram.space`: 'another@1'}}");
    let said = s
        .run("CALL db.index.vector.queryNodes('others', 1, ai.text.embed('x', 'builtin')) YIELD node RETURN node", ())
        .expect_err("refused")
        .to_string();
    assert!(said.contains("another@1"), "vectors of two models were compared: {said}");
    // THE CONTROLS: as many texts as a call may have, and an index of no other model's.
    let counted = |s: &mut Session, texts: &str| int(&rows(s, &format!("CALL ai.text.embedBatch({texts}, 'builtin') YIELD vector RETURN count(vector)"))[0][0]);
    assert_eq!(counted(&mut s, "[i IN range(1, 64) | 'x' + toString(i)]"), 64);
    // The same text is asked for once, however often it stands in the list.
    assert_eq!(counted(&mut s, "[i IN range(1, 200) | 'x']"), 200);
    rows(&mut s, "CREATE VECTOR INDEX own FOR (n:Remark) ON n.own OPTIONS {indexConfig: {`vector.dimensions`: 8}}");
    rows(&mut s, "CALL db.index.vector.queryNodes('own', 1, ai.text.embed('x', 'builtin')) YIELD node RETURN node");
    drop(s);
    db.close().expect("closed");
}

/// A read of 300 rows is split over threads, each of which asks for the texts of
/// its part. On two workers one statement may ask, and that it is on several
/// threads refuses it nothing. It is seen that they were several: one that waited
/// for another.
#[test]
fn a_read_of_many_rows_is_one_that_asks_however_many_threads_run_it() {
    // However few CPUs there are.
    engram_server::set_query_parallelism(4);
    let model = folder("split");
    let options = Options::in_memory().workers(2).embed_builtin_own(&model.0, None).expect("the made-up model");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    rows(&mut s, "UNWIND range(1, 300) AS i CREATE (:Remark {n: i, text: 'the ' + toString(i)})");
    let before = engram_server::built_in::waited_for_its_own();
    let mut runs = 0;
    while runs < 5 || (engram_server::built_in::waited_for_its_own() == before && runs < 50) {
        runs += 1;
        let found = s.run("MATCH (n:Remark) WITH DISTINCT n.text AS t WITH t, ai.text.embed(t, 'builtin') AS v RETURN count(v)", ());
        let found = found.unwrap_or_else(|e| panic!("a statement was refused beside itself: {e}")).into_result_set();
        let n: Vec<i64> = found.into_rows().map(|r| int(&r.into_values()[0])).collect();
        assert_eq!(n, [300]);
    }
    assert!(engram_server::built_in::waited_for_its_own() > before, "in {runs} runs no two threads asked at once: this shows nothing");
    drop(s);
    db.close().expect("closed");
}

#[test]
fn it_is_off_until_a_folder_is_named_and_what_is_no_model_is_refused_as_it_is_named() {
    let db = Database::open(Options::in_memory()).expect("a database opens");
    let said = db.session().expect("a session").run("RETURN ai.text.embed('x', 'builtin')", ()).expect_err("off").to_string();
    assert!(said.contains("no embedding provider `builtin`"), "{said}");
    db.close().expect("closed");

    let model = folder("refused");
    let of = |own: bool| {
        let options = Options::in_memory();
        if own { options.embed_builtin_own(&model.0, None) } else { options.embed_builtin(&model.0) }
    };
    let e = of(false).expect_err("no model this build knows");
    assert!(e.code() == ErrorCode::BadOptionValue && e.to_string().contains("none of the models this build knows"), "{e}");
    assert!(of(true).is_ok(), "THE CONTROL: the same files, whole and named as a program's own");
    let weights = model.0.join("model.safetensors");
    let mut bytes = std::fs::read(&weights).expect("read");
    bytes.pop();
    std::fs::write(&weights, bytes).expect("written");
    let e = of(true).expect_err("a file cut short");
    assert_eq!(e.code(), ErrorCode::BadOptionValue, "{e}");
}

/// The nearest as one text, so that a driver's row is compared as it comes.
#[test]
fn a_driver_over_bolt_finds_the_same_neighbours_by_every_road() {
    let model = folder("bolt-roads");
    let options = Options::in_memory()
        .workers(2)
        .security(Security::Toml(pki().unauthenticated_config()))
        .embed_builtin_own(&model.0, None)
        .expect("the made-up model");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    notes(&mut s, 120);
    let all: Vec<(i64, Vec<f32>)> = rows(&mut s, "MATCH (r:Remark) RETURN r.n, r.meaning").iter().map(|r| (int(&r[0]), floats(&r[1]))).collect();
    let question = floats(&rows(&mut s, "RETURN ai.text.embed('What was sold?', 'builtin')")[0][0]);
    let due: String = sorted(nearest(&all, &question, 5)).iter().map(|n| format!("{n},")).collect();
    drop(s);

    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated()).expect("served");
    let mut driver = connect(server.local_addr()).expect("a driver connects");
    const ASKED: &str = "ai.text.embed('What was sold?', 'builtin')";
    for road in [
        format!("MATCH (r:Remark) SEARCH r IN (VECTOR INDEX meanings FOR {ASKED} LIMIT 5)"),
        format!("CALL db.index.vector.queryNodes('meanings', 5, {ASKED}) YIELD node AS r"),
        format!("CALL engram.vector.search('meanings', 5, {ASKED}, {{exact: true}}) YIELD node AS r"),
        format!("MATCH (r:Remark) WITH r ORDER BY vector.similarity.cosine(r.meaning, {ASKED}) DESC LIMIT 5"),
    ] {
        let text = format!("{road} WITH r.n AS n ORDER BY n RETURN reduce(t = '=', n IN collect(n) | t + toString(n) + ',') AS found");
        let found = driver.query(&text).unwrap_or_else(|e| panic!("`{text}`: {e}"));
        assert!(format!("{found:?}").contains(&format!("={due}\"")), "`{road}` finds others than {due}: {found:?}");
    }
    drop(driver);
    db.close().expect("closed");
}

#[test]
fn a_driver_over_bolt_asks_it_too() {
    let model = folder("bolt");
    let options = Options::in_memory()
        .workers(2)
        .security(Security::Toml(pki().unauthenticated_config()))
        .embed_builtin_own(&model.0, None)
        .expect("the made-up model");
    let db = Database::open(options).expect("a database opens");
    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated()).expect("served");
    let mut driver = connect(server.local_addr()).expect("a driver connects");
    let rows = driver.query("RETURN toString(vector_dimension_count(ai.text.embed('four', 'builtin')) = 16)").expect("the driver's statement asks it too");
    assert!(format!("{rows:?}").contains("true"), "{rows:?}");
    drop(driver);
    db.close().expect("closed");
}
