//! `LOAD CSV [WITH HEADERS] FROM url AS row [FIELDTERMINATOR 'c']`, and the call
//! `engram.load.csv` it is, over a source of files a test holds in memory.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::csv_source::{CsvFile, CsvIdentity, CsvRefusal, CsvSource, plain_name};
use engram_graph::load_csv::{FILES_MAX, ImportRecord, take_imports};
use engram_graph::{Graph, ScopedExec, follower::with_replay, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Files by name. Each opened is counted, and how many are open at once.
#[derive(Default)]
struct Files {
    text: Mutex<BTreeMap<String, Vec<u8>>>,
    opened: AtomicUsize,
    open: Arc<AtomicUsize>,
    most: AtomicUsize,
    /// Changed at each opening after this many: another file each time.
    changes_after: AtomicU64,
}

struct Open(Vec<u8>, usize, CsvIdentity, Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.3.fetch_sub(1, SeqCst);
    }
}

impl CsvFile for Open {
    fn identity(&self) -> CsvIdentity {
        self.2
    }
    fn read(&mut self, into: &mut [u8]) -> Result<usize, CsvRefusal> {
        // A few bytes at a time, so that every record is in pieces.
        let n = into.len().min(self.0.len() - self.1).min(7_001);
        into[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
        self.1 += n;
        Ok(n)
    }
}

impl CsvSource for Files {
    fn open(&self, _: Realm, _: Namespace, url: &str) -> Result<Box<dyn CsvFile>, CsvRefusal> {
        let name = plain_name(url).ok_or(CsvRefusal::NotAName)?;
        let text = self.text.lock().expect("lock").get(name).cloned().ok_or(CsvRefusal::NoFile)?;
        let n = self.opened.fetch_add(1, SeqCst) as u64;
        self.most.fetch_max(self.open.fetch_add(1, SeqCst) + 1, SeqCst);
        let changed = i128::from(n.saturating_sub(self.changes_after.load(SeqCst)));
        let index = name.bytes().fold(0, |h, b| h * 31 + u64::from(b));
        let identity = CsvIdentity { volume: 1, index, bytes: text.len() as u64, changed };
        Ok(Box::new(Open(text, 0, identity, Arc::clone(&self.open))))
    }
}

fn graph(files: &[(&str, &str)]) -> (Graph, Arc<Files>) {
    let g = Graph::new(Store::new(), Realm(7), Namespace(3));
    g.set_precision_locking(true);
    let f = Arc::new(Files { changes_after: AtomicU64::new(u64::MAX), ..Files::default() });
    *f.text.lock().expect("lock") = files.iter().map(|(n, t)| (n.to_string(), t.as_bytes().to_vec())).collect();
    g.set_csv_source(Some(Arc::clone(&f) as Arc<dyn CsvSource>));
    drop(take_imports());
    (g, f)
}

/// An autocommit statement's rows, or its error's text.
fn answer(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).map_err(|e| format!("parse: {e}"))?;
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    answer(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn list(items: &[Option<&str>]) -> Value {
    Value::List(items.iter().map(|i| i.map_or(Value::Null, text)).collect::<Vec<_>>().into())
}

fn ends(told: &[ImportRecord]) -> Vec<(&str, &str)> {
    told.iter().map(|r| (r.file.as_str(), r.ended)).collect()
}

/// How many openings are told, however few lines tell them.
fn openings() -> u64 {
    take_imports().iter().map(|r| r.openings).sum()
}

const PEOPLE: &str = "id,name\n1,Ada\n2,\n3,\"\",over\n";
const WHOLE: &str = "read to its end";
const NONE: &str = "refused: no such file to read";

#[test]
fn a_record_is_a_row() {
    let (g, _) = graph(&[("people.csv", PEOPLE), ("semi.csv", "a;b\nc;d")]);
    assert_eq!(
        ok(&g, "LOAD CSV FROM 'file:///people.csv' AS row RETURN row"),
        vec![
            vec![list(&[Some("id"), Some("name")])],
            vec![list(&[Some("1"), Some("Ada")])],
            vec![list(&[Some("2"), None])],
            vec![list(&[Some("3"), Some(""), Some("over")])],
        ]
    );
    assert_eq!(
        ok(&g, "LOAD CSV WITH HEADERS FROM 'people.csv' AS p WITH p WHERE p.id <> '1' RETURN p.id, p.name, size(keys(p))"),
        vec![vec![text("2"), Value::Null, Value::Int(2)], vec![text("3"), text(""), Value::Int(2)]]
    );
    assert_eq!(
        ok(&g, "LOAD CSV FROM 'semi.csv' AS row FIELDTERMINATOR ';' RETURN row[1] AS b"),
        vec![vec![text("b")], vec![text("d")]]
    );
    // The call it is, with what the clause has no word for.
    assert_eq!(
        ok(&g, "CALL engram.load.csv('people.csv', {headers: true}) YIELD line, leftOut RETURN line, leftOut"),
        vec![vec![Value::Int(2), Value::Int(0)], vec![Value::Int(3), Value::Int(0)], vec![Value::Int(4), Value::Int(1)]]
    );
    assert_eq!(
        ok(&g, "CALL engram.load.csv('people.csv') YIELD row, line WHERE line = 2 RETURN row[1] AS name"),
        vec![vec![text("Ada")]]
    );
    // Two files, and one line for each: the four readings of the first together.
    let told = take_imports();
    assert_eq!(ends(&told), [("people.csv", WHOLE), ("semi.csv", WHOLE)]);
    let p = &told[0];
    assert_eq!((p.openings, p.records, p.left_out, p.left_out_first, p.bytes), (4, 16, 2, 4, 4 * PEOPLE.len() as u64));
}

#[test]
fn it_goes_where_a_clause_that_reads_goes() {
    let (g, _) = graph(&[("people.csv", PEOPLE)]);
    ok(&g, "LOAD CSV WITH HEADERS FROM 'people.csv' AS p CREATE (:Person {id: toInteger(p.id), name: p.name})");
    assert_eq!(ok(&g, "MATCH (p:Person) RETURN count(p) AS n, sum(p.id) AS s"), vec![vec![Value::Int(3), Value::Int(6)]]);
    assert_eq!(
        ok(&g, "MATCH (p:Person {id: 1}) CALL { LOAD CSV FROM 'people.csv' AS row RETURN count(row) AS n } RETURN n"),
        vec![vec![Value::Int(4)]]
    );
    for (q, why) in [
        ("LOAD CSV FROM 'people.csv' AS row", "ends no query"),
        ("CALL { LOAD CSV FROM 'people.csv' AS row } RETURN 1", "ends no query"),
        ("LOAD CSV 'people.csv' AS row RETURN row", "FROM"),
        ("LOAD CSV WITH HEADER FROM 'people.csv' AS row RETURN row", "HEADERS"),
        ("LOAD CSV FROM 'people.csv' AS row FIELDTERMINATOR $c RETURN row", "FIELDTERMINATOR"),
        ("RETURN EXISTS { CALL engram.load.csv('people.csv') YIELD row RETURN row } AS e", "EXISTS"),
        ("RETURN COLLECT { CALL engram.load.csv('people.csv') YIELD line RETURN line } AS e", "COLLECT"),
    ] {
        let says = answer(&g, q).expect_err(q);
        assert!(says.starts_with("parse: ") && says.contains(why), "`{q}`: {says}");
    }
    for q in [
        "LOAD CSV FROM 'people.csv' AS row FIELDTERMINATOR ';;' RETURN row",
        "LOAD CSV FROM 'people.csv' AS row FIELDTERMINATOR '' RETURN row",
        "LOAD CSV FROM 'people.csv' AS row FIELDTERMINATOR '\"' RETURN row",
        "LOAD CSV FROM null AS row RETURN row",
        "LOAD CSV FROM 7 AS row RETURN row",
        "CALL engram.load.csv('people.csv', {header: true}) YIELD row RETURN row",
    ] {
        let says = answer(&g, q).expect_err(q);
        assert!(says.contains("LOAD CSV"), "`{q}`: {says}");
    }
    // A name of its own is a name yet.
    assert_eq!(ok(&g, "WITH 1 AS load, 2 AS csv RETURN load + csv AS n"), vec![vec![Value::Int(3)]]);
}

/// Never kept and never moved: a file is opened once for each row that asks,
/// and a plan opens none.
#[test]
fn a_file_is_opened_for_each_row_and_by_no_plan() {
    let (g, f) = graph(&[("a.csv", "1\n2\n"), ("b.csv", "3\n")]);
    let n = |q: &str| {
        f.opened.store(0, SeqCst);
        let rows = ok(&g, q);
        (rows, f.opened.load(SeqCst), openings())
    };
    // One name for every row, in no clause that reads the row.
    let (rows, opened, told) = n("UNWIND [1, 2, 3] AS i CALL { LOAD CSV FROM 'a.csv' AS row RETURN count(row) AS n } RETURN i, n");
    assert_eq!((rows.len(), opened, told), (3, 3, 3));
    let (rows, opened, told) = n("UNWIND [1, 2, 3] AS i LOAD CSV FROM 'a.csv' AS row RETURN i, row");
    assert_eq!((rows.len(), opened, told), (6, 3, 3));
    // Names from the rows, one file closed before the next is opened.
    let (rows, opened, told) = n("UNWIND ['a.csv', 'b.csv', 'a.csv'] AS f LOAD CSV FROM f AS row RETURN f, row[0] AS v");
    assert_eq!((rows.len(), opened, told), (5, 3, 3));
    assert_eq!((f.most.load(SeqCst), f.open.load(SeqCst)), (1, 0), "a file was open beside another, or is yet");
    f.opened.store(0, SeqCst);
    // What a session answers EXPLAIN with: the word itself is the session's to read.
    let plan = parse_any("LOAD CSV FROM 'a.csv' AS row RETURN row").expect("parses");
    engram_graph::explain::describe(&g, &plan, &BTreeMap::new()).expect("a plan");
    assert_eq!((f.opened.load(SeqCst), take_imports()), (0, vec![]), "EXPLAIN opened the file");
}

/// Every opening is told, a refused one too, with the name and how it ended.
#[test]
fn each_opening_is_told() {
    let (g, f) = graph(&[("a.csv", "1\n"), ("bad.csv", "secret\n\"open")]);
    let says = answer(&g, "UNWIND ['a.csv', 'none.csv', 'a.csv'] AS f LOAD CSV FROM f AS row RETURN row").expect_err("none");
    assert!(says.contains("no readable file"), "{says}");
    assert_eq!(ends(&take_imports()), [("a.csv", WHOLE), ("none.csv", NONE)]);
    let says = answer(&g, "LOAD CSV FROM '/etc/passwd' AS row RETURN row").expect_err("a path");
    assert!(!says.contains("passwd"), "{says}");
    assert_eq!(ends(&take_imports()), [("", "refused: no name of a file")], "a client's text is on the record");
    let says = answer(&g, "LOAD CSV FROM 'bad.csv' AS row RETURN row").expect_err("an open quote");
    assert!(says.contains("line 2") && !says.contains("secret"), "{says}");
    assert_eq!(ends(&take_imports()), [("bad.csv", "refused: a fault of its text")]);
    // One file as often as a statement asks, or is run again, is one line.
    let often = format!("UNWIND range(0, {FILES_MAX}) AS i LOAD CSV FROM 'a.csv' AS row RETURN count(row) AS n");
    assert_eq!(ok(&g, &often), vec![vec![Value::Int(FILES_MAX as i64 + 1)]]);
    let told = take_imports();
    assert_eq!((told.len(), told[0].openings), (1, FILES_MAX as u64 + 1));
    // But no statement asks for any number of names.
    let names = (0..=FILES_MAX).map(|i| (format!("f{i}.csv"), b"1\n".to_vec()));
    f.text.lock().expect("lock").extend(names);
    let many = format!("UNWIND range(0, {FILES_MAX}) AS i LOAD CSV FROM 'f' + toString(i) + '.csv' AS row RETURN count(row) AS n");
    let says = answer(&g, &many).expect_err("one more");
    assert!(says.contains("at most"), "{says}");
    assert_eq!(take_imports().len(), FILES_MAX);
    assert_eq!(f.open.load(SeqCst), 0);
    // And without a source there is none to ask.
    g.set_csv_source(None);
    let says = answer(&g, "LOAD CSV FROM 'a.csv' AS row RETURN row").expect_err("off");
    assert!(says.contains("[load_csv] dir"), "{says}");
}

/// A statement reads one file as one: opened again it is the file it was, or
/// the statement is refused. The next statement begins anew.
#[test]
fn a_file_that_changed_under_its_statement_is_refused() {
    let (g, f) = graph(&[("a.csv", "1\n2\n"), ("b.csv", "3\n")]);
    f.changes_after.store(0, SeqCst);
    for q in [
        "UNWIND [1, 2] AS i LOAD CSV FROM 'a.csv' AS row RETURN i, row",
        "UNWIND [1, 2] AS i CALL (i) { LOAD CSV FROM 'a.csv' AS row CREATE (:R {i: i}) } IN TRANSACTIONS OF 1 ROW",
    ] {
        let says = answer(&g, q).expect_err(q);
        assert!(says.contains("changed since this statement first read it"), "`{q}`: {says}");
        assert_eq!(ends(&take_imports()), [("a.csv", WHOLE), ("a.csv", "refused: another file than the statement read before")]);
    }
    // Run again after a lost race, as a server runs one: told is not taken
    // between the two.
    let q = "LOAD CSV FROM 'a.csv' AS row RETURN count(row) AS n";
    ok(&g, q);
    assert!(answer(&g, q).is_err(), "another run read another file");
    drop(take_imports());
    ok(&g, q);
    // Two files are two.
    drop(take_imports());
    ok(&g, "UNWIND ['a.csv', 'b.csv'] AS f LOAD CSV FROM f AS row RETURN row");
}

/// No fault of a file is gone past, or a statement would try a thousand names
/// and read off which are there. The batches before it stand.
#[test]
fn on_error_continue_does_not_go_past_a_file() {
    let (g, _) = graph(&[("a.csv", "1\n"), ("bad.csv", "\"open"), ("c.csv", "3\n")]);
    for bad in ["none.csv", "../a.csv", "bad.csv"] {
        drop(take_imports());
        ok(&g, "MATCH (n:Made) DELETE n");
        let q = format!(
            "UNWIND ['a.csv', '{bad}', 'c.csv'] AS f CALL (f) {{ LOAD CSV FROM f AS row CREATE (:Made {{v: row[0]}}) }} \
             IN TRANSACTIONS OF 1 ROW ON ERROR CONTINUE"
        );
        let says = answer(&g, &q).expect_err("it was gone past");
        assert!(says.contains("LOAD CSV"), "{bad}: {says}");
        assert_eq!(take_imports().len(), 2, "{bad}: it went on to the next file");
        assert_eq!(ok(&g, "MATCH (n:Made) RETURN n.v AS v"), vec![vec![text("1")]], "{bad}");
    }
}

/// Four threads for each call, and how many parts they ran.
struct Threads(AtomicUsize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        4
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.0.fetch_add(n, SeqCst);
        for from in (0..n).step_by(4) {
            std::thread::scope(|s| {
                for i in from..n.min(from + 4) {
                    s.spawn(move || f(i));
                }
            });
        }
    }
}

/// THE THREAD IS THE STATEMENT'S: in batches said to run at once, and in a body
/// run for many rows on a graph with four threads to help, every opening is
/// told, since every one was made here.
#[test]
fn every_opening_is_told_whoever_helps() {
    let (g, f) = graph(&[("a.csv", "1\n2\n")]);
    let exec = Arc::new(Threads(AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&exec) as Arc<dyn ScopedExec>));
    g.set_parallel_expand(true);
    g.set_parallel_min_rows(2);
    ok(&g, "UNWIND range(1, 600) AS i CREATE (:M {i: i})-[:T]->(:N {i: i})");
    // Outside a transaction: nobody helps a statement inside one.
    let read = |q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        run_query(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e:?}"));
    };
    // The premise: they do help where a statement lets them.
    read("MATCH (m:M) WITH m.i AS i, size([(m)-[:T]->(n:N) WHERE n.i > 0 | n.i]) AS c RETURN i, c ORDER BY i");
    assert!(exec.0.load(SeqCst) > 0, "no part ran on a helper, so this shows nothing");
    for (q, n) in [
        ("UNWIND range(1, 60) AS i CALL (i) { LOAD CSV FROM 'a.csv' AS row CREATE (:R {i: i}) } IN 4 CONCURRENT TRANSACTIONS OF 7 ROWS", 60),
        ("MATCH (m:M)-[:T]->(n:N) CALL (n) { LOAD CSV FROM 'a.csv' AS row RETURN n.i AS k, count(row) AS c } RETURN m.i AS i, k + c AS c ORDER BY i", 600),
        ("MATCH (m:M) LOAD CSV FROM 'a.csv' AS row MATCH (m)-[:T]->(n) RETURN n.i AS i, row", 600),
    ] {
        f.opened.store(0, SeqCst);
        drop(take_imports());
        ok(&g, q);
        assert_eq!((f.opened.load(SeqCst), openings()), (n, n as u64), "`{q}`");
        if !q.contains("CREATE") {
            f.opened.store(0, SeqCst);
            drop(take_imports());
            read(q);
            assert_eq!((f.opened.load(SeqCst), openings()), (n, n as u64), "with helpers: `{q}`");
        }
    }
}

/// A follower has not the file its primary read.
#[test]
fn a_replay_is_refused_by_name() {
    let (g, f) = graph(&[("a.csv", "1\n")]);
    let q = parse_statement("LOAD CSV FROM 'a.csv' AS row CREATE (:R {v: row[0]})").expect("parses");
    let (txn, r) = g.with_txn(g.open_txn(), || with_replay(true, || run_query(&g, &q, BTreeMap::new())));
    g.rollback_owned(txn);
    let says = r.expect_err("a replay read a file").to_string();
    assert!(says.contains("replay"), "{says}");
    assert_eq!(f.opened.load(SeqCst), 0);
}

/// `linenumber()` IS THE RECORD READ LAST FOR THE ROW, a header counted, and `file()` its file, as the statement names it:
/// after a WITH as before it, for each of two files, and in an update.
#[test]
fn a_row_tells_its_record_and_its_file() {
    let files = [("people.csv", "name,born\nAda,1815\n\"Gra\nce\",1906\nMary,1912\n"), ("towns.csv", "Lund\nMalm\n")];
    let (g, _) = graph(&files);
    let n = |xs: &[i64]| xs.iter().map(|x| vec![Value::Int(*x)]).collect::<Vec<_>>();
    for (src, want) in [
        ("LOAD CSV FROM 'people.csv' AS row RETURN linenumber() AS n", n(&[1, 2, 3, 4])),
        ("LOAD CSV WITH HEADERS FROM 'people.csv' AS row RETURN linenumber() AS n", n(&[2, 3, 4])),
        ("LOAD CSV WITH HEADERS FROM 'people.csv' AS row WITH row WHERE row.born > '1850' RETURN linenumber() AS n", n(&[3, 4])),
        ("LOAD CSV WITH HEADERS FROM 'people.csv' AS row WITH * WITH row.name AS name RETURN linenumber() AS n", n(&[2, 3, 4])),
        ("LOAD CSV WITH HEADERS FROM 'people.csv' AS row LET b = row.born FILTER b > '1850' RETURN linenumber() AS n", n(&[3, 4])),
        ("LOAD CSV WITH HEADERS FROM 'people.csv' AS row WITH linenumber() AS line, count(*) AS c RETURN line + c AS n", n(&[3, 4, 5])),
        ("LOAD CSV FROM 'towns.csv' AS row WITH row WHERE linenumber() = 2 RETURN linenumber() AS n", n(&[2])),
        ("LOAD CSV FROM 'towns.csv' AS a LOAD CSV FROM 'people.csv' AS b WITH a, b WHERE a[0] = 'Lund' RETURN linenumber() AS n", n(&[1, 2, 3, 4])),
        ("LOAD CSV FROM 'towns.csv' AS row RETURN COUNT { UNWIND range(1, linenumber()) AS x RETURN x } AS n", n(&[1, 2])),
        ("LOAD CSV FROM 'towns.csv' AS row RETURN max(linenumber()) AS n", n(&[2])),
    ] {
        assert_eq!(ok(&g, src), want, "`{src}`");
    }
    let named = "LOAD CSV FROM 'file:///towns.csv' AS row WITH row RETURN DISTINCT file() AS f";
    assert_eq!(ok(&g, named), [[text("file:///towns.csv")]], "the name as the statement wrote it, and no path of the server's");
    ok(&g, "LOAD CSV FROM 'towns.csv' AS row CREATE (:Town {name: row[0], line: linenumber(), file: file()})");
    assert_eq!(ok(&g, "MATCH (t:Town) RETURN t.name AS n, t.line AS l, t.file AS f ORDER BY l"), [
        [text("Lund"), Value::Int(1), text("towns.csv")],
        [text("Malm"), Value::Int(2), text("towns.csv")],
    ]);
    // Of no file, each is null; and what carries them is in no row a statement is answered.
    assert_eq!(ok(&g, "RETURN linenumber() AS l, file() AS f"), [[Value::Null, Value::Null]]);
    assert_eq!(ok(&g, "LOAD CSV FROM 'towns.csv' AS row WITH *, linenumber() AS l RETURN *")[0].len(), 2);
}

/// A plan shows the two as they were written, and none of the names that carry them.
#[test]
fn a_plan_shows_the_functions_and_not_what_carries_them() {
    let (g, _) = graph(&[("towns.csv", "Lund\n")]);
    let src = "LOAD CSV FROM 'towns.csv' AS row WITH row WHERE linenumber() > 0 WITH *, file() AS f RETURN *, linenumber() AS n";
    let stmt = engram_cypher::parse_any(src).expect("parses");
    let plan = engram_graph::explain::describe(&g, &stmt, &BTreeMap::new()).expect("a plan");
    let told = format!("{plan:?}");
    assert!(told.contains("linenumber() > 0") && told.contains("file() AS f") && told.contains("linenumber() AS n"), "{told}");
    assert!(!told.contains("csv line") && !told.contains("csv file") && !told.contains("\\0"), "{told}");
}

/// Rows a WITH has gathered are nobody's record: asked for there, the two are refused, and say how to have them.
#[test]
fn a_gathered_row_has_no_record_and_says_so() {
    let (g, _) = graph(&[("towns.csv", "Lund\nMalm\n")]);
    for src in [
        "LOAD CSV FROM 'towns.csv' AS row WITH count(row) AS c RETURN linenumber() AS n",
        "LOAD CSV FROM 'towns.csv' AS row WITH DISTINCT row RETURN file() AS f",
        "LOAD CSV FROM 'towns.csv' AS row CALL (row) { RETURN linenumber() AS n } RETURN n",
    ] {
        let why = answer(&g, src).expect_err(src);
        assert!(why.contains("WITH row, linenumber() AS line") && !why.contains('\u{0}'), "`{src}`: {why}");
    }
    let kept = "LOAD CSV FROM 'towns.csv' AS row WITH DISTINCT row, linenumber() AS n CALL (n) { RETURN n AS m } RETURN m";
    assert_eq!(ok(&g, kept), [[Value::Int(1)], [Value::Int(2)]]);
    for src in ["RETURN linenumber(1) AS n", "RETURN file('x') AS f"] {
        assert!(answer(&g, src).is_err(), "`{src}`");
    }
}
