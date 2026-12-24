//! The seeds the `cypher_parse` fuzz target starts from: statements of every
//! kind a client sends — reads with every clause, writes, MERGE with its
//! actions, subqueries and a UNION inside one, procedure calls, list and
//! pattern comprehensions, CASE, temporal and map expressions, parameters, a
//! shortest path, index and constraint commands, and the administrative statements
//! of roles, grants, keys and encrypted properties — committed as
//! `fuzz/corpus/cypher_parse/*.seed` (ledger L-839), and each parsed here as
//! the target parses it.
//!
//! The fuzzer mutates from a statement the parser takes, so it spends its
//! time past the first token rather than rediscovering the grammar. The
//! seeds are text, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Every seed: its file name without `.seed`, and the statement.
const SEEDS: &[(&str, &str)] = &[
    (
        "a-read-with-every-clause",
        "MATCH (p:Person)-[k:KNOWS*1..3]->(f:Person) WHERE p.age > $min AND f.name STARTS WITH 'A' \
         WITH p, count(DISTINCT f) AS friends ORDER BY friends DESC SKIP 1 LIMIT 10 \
         RETURN p.name AS name, friends",
    ),
    (
        "an-optional-match-and-an-exists",
        "MATCH (a:Account {id: $id}) OPTIONAL MATCH (a)-[t:TRANSFER]->(b) \
         WHERE exists { (b)-[:BLOOMS_IN_FLOWS_INTO]->(:Person) } RETURN a, collect(t.amount) AS amounts",
    ),
    (
        "writes",
        "CREATE (a:Person {name: 'Ann', born: date('1987-02-03')})-[:KNOWS {since: 2001}]->(b:Person {name: 'Bo'}) \
         SET a.tags = ['x', 'y'], b += {city: 'Oslo'} REMOVE a.temp DETACH DELETE b",
    ),
    (
        "a-merge-with-its-actions",
        "MERGE (c:City {name: $name}) ON CREATE SET c.created = timestamp() ON MATCH SET c.seen = c.seen + 1 RETURN c",
    ),
    (
        "an-unwind-and-aggregates",
        "UNWIND range(1, 100) AS x WITH x % 7 AS k, sum(x) AS s, avg(x) AS m, min(x) AS lo, max(x) AS hi \
         RETURN k, s, m, lo, hi ORDER BY k",
    ),
    (
        "a-subquery-with-a-union-inside",
        "MATCH (f:Forum) CALL { WITH f MATCH (f)-[:HAS_MEMBER]->(p:Person) RETURN p UNION \
         WITH f MATCH (f)-[:HAS_MODERATOR]->(p:Person) RETURN p } RETURN f.title, count(p)",
    ),
    (
        "a-procedure-call",
        "CALL db.index.vector.queryNodes('docs', 10, $q) YIELD node, score WHERE score > 0.5 RETURN node.id, score",
    ),
    (
        "comprehensions-and-case",
        "MATCH (p:Person) RETURN [x IN p.scores WHERE x > 3 | x * 2] AS doubled, \
         [(p)-[:LIKES]->(m) | m.title] AS liked, \
         CASE WHEN p.age < 18 THEN 'minor' WHEN p.age IS NULL THEN null ELSE 'adult' END AS band, \
         reduce(t = 0, s IN p.scores | t + s) AS total",
    ),
    (
        "temporal-and-map-expressions",
        "RETURN datetime('2026-10-18T09:30:00+02:00') + duration('P1Y2M3DT4H') AS later, \
         {a: 1, b: [true, null, 2.5e-3], c: {d: 'e'}}.c.d AS deep, $param.key AS fromParam",
    ),
    (
        "an-index-and-a-constraint",
        "CREATE INDEX person_name IF NOT EXISTS FOR (p:Person) ON (p.name)",
    ),
    (
        "a-unique-constraint",
        "CREATE CONSTRAINT account_id IF NOT EXISTS FOR (a:Account) REQUIRE a.id IS UNIQUE",
    ),
    (
        "a-shortest-path",
        "MATCH p = shortestPath((a:Person {id: 1})-[:KNOWS*..6]-(b:Person {id: 2})) RETURN length(p), nodes(p)",
    ),
    ("a-grant-with-a-condition-and-an-expiry", "GRANT READ ON GRAPH 1/1 TO analyst WHERE attr.region IN ['eu', 'uk'] AND attr.dept = 'risk' VALID UNTIL '2027-01-01T00:00:00Z'"),
    ("a-role-created", "CREATE ROLE analyst IF NOT EXISTS FOR REALM 1"),
    (
        "an-encrypted-property",
        "ALTER PROPERTY ssn ON GRAPH 1/1 ENCRYPT WITH KEY pii MODE SEARCHABLE",
    ),
    ("a-column-key", "CREATE COLUMN KEY pii ON GRAPH 1/1"),
];

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/cypher_parse")
}

/// The `.seed` files committed, by name.
fn committed() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(corpus()) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds the fuzzer starts from are the ones written here, name for name
/// and byte for byte, and the target parses them as this suite does.
#[test]
fn the_committed_cypher_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> =
        SEEDS.iter().map(|(name, text)| (name.to_string(), text.as_bytes().to_vec())).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/cypher_parse and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-cypher --test fuzz_seeds -- --ignored write_the_cypher_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/cypher_parse.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("engram_cypher::parse_any(&src)") && text.contains("engram_cypher::parse_statement(&src)"),
        "{} no longer parses its input as this suite does",
        source.display()
    );
}

/// Every seed parses, on a stack the size the server gives its workers, as
/// the target parses it: a statement, or an administrative one. A seed the
/// parser refuses would leave the fuzzer starting from the refusal.
#[test]
fn every_cypher_seed_parses() {
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(|| {
            let refused: Vec<String> = SEEDS
                .iter()
                .filter_map(|(name, text)| engram_cypher::parse_any(text).err().map(|e| format!("{name}: {e:?}")))
                .collect();
            assert!(refused.is_empty(), "seeds the parser refuses: {refused:#?}");
        })
        .expect("a thread")
        .join()
        .expect("every seed parses");
}

/// Writes `fuzz/corpus/cypher_parse/*.seed` from the seeds above, and removes
/// any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-cypher --test fuzz_seeds -- --ignored write_the_cypher_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_cypher_fuzz_seeds() {
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !SEEDS.iter().any(|(s, _)| s == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for (name, text) in SEEDS {
        std::fs::write(corpus().join(format!("{name}.seed")), text).expect("write a seed");
    }
}
