//! The examples of the book's Cypher pages answer what the pages print, and
//! what `cypher-support-gaps.md` lists as missing is refused. A gap that starts
//! to answer fails here, and names the page that still lists it.

use std::collections::BTreeMap;

use engram_cypher::{parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The rows of `src`, one string each, or the refusal.
fn run(g: &Graph, src: &str) -> Result<Vec<String>, String> {
    let q = parse_statement(src).map_err(|e| format!("does not parse: {e}"))?;
    let r = run_query(g, &q, BTreeMap::new()).map_err(|e| e.to_string())?;
    Ok(r.rows.iter().map(|row| format!("{row:?}")).collect())
}

/// `src` answers what `want`, a list of plain values, does.
fn same(g: &Graph, src: &str, want: &str) {
    let got = run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    let want = run(g, want).unwrap_or_else(|e| panic!("`{want}`: {e}"));
    assert_eq!(got, want, "`{src}`");
}

/// The three people of `cypher-support-clauses.md`.
fn people() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE (ada:Person {name: 'Ada', born: 1815}), (charles:Person {name: 'Charles', born: 1791}), \
         (mary:Person {name: 'Mary', born: 1780}), (ada)-[:KNOWS {since: 1833}]->(charles), \
         (mary)-[:KNOWS {since: 1828}]->(ada), (:City {name: 'Oslo'})",
    )
    .expect("the pages' data");
    g
}

#[test]
fn the_pattern_examples_answer() {
    let g = people();
    same(
        &g,
        "MATCH (n:Person|City) RETURN count(n) AS n",
        "RETURN 4 AS n",
    );
    same(
        &g,
        "MATCH (n) WHERE n:Person|City RETURN count(n) AS n",
        "RETURN 4 AS n",
    );
    same(&g, "MATCH (n:!City) RETURN count(n) AS n", "RETURN 3 AS n");
    same(&g, "MATCH (n:%) RETURN count(n) AS n", "RETURN 4 AS n");
    same(
        &g,
        "MATCH ()-[r:!KNOWS]->() RETURN count(r) AS n",
        "RETURN 0 AS n",
    );
    same(
        &g,
        "MATCH (p:Person WHERE p.born < 1800)-[k:KNOWS WHERE k.since < 1830]->(q) RETURN p.name AS name, q.name AS knows",
        "RETURN 'Mary' AS name, 'Ada' AS knows",
    );
    same(
        &g,
        "MATCH (n) WITH collect(n) AS xs RETURN size([x IN xs WHERE (x:Person|City) | x.name]) AS n",
        "RETURN 4 AS n",
    );
    same(
        &g,
        "MATCH (:Person {name: 'Mary'})-[ks:KNOWS*1..2]->(q) WHERE all(k IN ks WHERE k.since < 1830) RETURN q.name AS n",
        "RETURN 'Ada' AS n",
    );
    same(
        &g,
        "MATCH (:Person {name: 'Mary'})-[k:KNOWS WHERE k.since < 1830]->{1,2}(q) RETURN q.name AS name, size(k) AS hops",
        "RETURN 'Ada' AS name, 1 AS hops",
    );
    for (after, inside) in [
        ("{2}", "*2"),
        ("{1,3}", "*1..3"),
        ("{,3}", "*0..3"),
        ("{2,}", "*2.."),
        ("+", "*1.."),
        ("*", "*0.."),
    ] {
        same(
            &g,
            &format!(
                "MATCH (a:Person)-[:KNOWS]->{after}(b) RETURN a.name AS a, b.name AS b ORDER BY a, b"
            ),
            &format!(
                "MATCH (a:Person)-[:KNOWS{inside}]->(b) RETURN a.name AS a, b.name AS b ORDER BY a, b"
            ),
        );
    }
}

#[test]
fn the_clause_examples_answer() {
    let g = people();
    assert_eq!(run(&g, "MATCH (p:Person) FINISH"), Ok(Vec::new()));
    same(
        &g,
        "MATCH (p:Person) RETURN p.name AS n ORDER BY n OFFSET 1 LIMIT 1",
        "RETURN 'Charles' AS n",
    );
    same(&g, "CALL db.labels", "CALL db.labels()");
    same(&g, "CALL db.labels() YIELD *", "CALL db.labels()");
    same(
        &g,
        "MATCH (p:Person) WHERE EXISTS { MATCH (p)-[:KNOWS]->(q {name: 'Ada'}) RETURN 1 AS x \
         UNION MATCH (p)<-[:KNOWS]-(q {name: 'Ada'}) RETURN 1 AS x } RETURN p.name AS n ORDER BY n",
        "UNWIND ['Charles', 'Mary'] AS n RETURN n",
    );
}

#[test]
fn the_function_examples_answer() {
    let g = people();
    same(
        &g,
        "UNWIND [duration('P1M'), duration('P40D'), duration('PT25H')] AS d RETURN toString(sum(d)) AS total",
        "RETURN 'P1M40DT25H' AS total",
    );
    same(
        &g,
        "UNWIND [-1, 0, 7, null] AS x \
         RETURN x, CASE x WHEN IS NULL THEN 'none' WHEN 0, < 0 THEN 'low' ELSE 'high' END AS level",
        "UNWIND [[-1, 'low'], [0, 'low'], [7, 'high'], [null, 'none']] AS p RETURN p[0] AS x, p[1] AS level",
    );
    for (expr, want) in [
        ("'a' + 1", "'a1'"),
        ("'a' || 'b'", "'ab'"),
        ("[1] || [2]", "[1, 2]"),
        ("'a' || null", "null"),
        ("round(-1.5)", "-1.0"),
        ("round(-1.55, 1)", "-1.6"),
        ("round(1.25, 1, 'HALF_EVEN')", "1.2"),
        ("bTrim('xxyhixy', 'xy')", "'hi'"),
        ("trim(BOTH 'x' FROM 'xhix')", "'hi'"),
        ("char_length('Ada')", "3"),
        ("isNaN(0 / 0.0)", "true"),
        (
            "upper('a') + lower('B') + toString(ceiling(1.2)) + toString(ln(1))",
            "'Ab2.00.0'",
        ),
        ("toStringList([1, true])", "['1', 'true']"),
        ("toBooleanList(['true', 'x'])", "[true, null]"),
        ("1 IS TYPED INTEGER", "true"),
    ] {
        same(
            &g,
            &format!("RETURN {expr} AS v"),
            &format!("RETURN {want} AS v"),
        );
    }
    same(
        &g,
        "UNWIND [1, 2, 3] AS x RETURN collect_list(x) AS v",
        "RETURN [1, 2, 3] AS v",
    );
    for refused in ["'a' || 1", "char_length([1])", "round(1.5, -1)"] {
        assert!(
            run(&g, &format!("RETURN {refused} AS v")).is_err(),
            "`{refused}`"
        );
    }
}

/// A schema statement, which `run` does not take.
fn declare(g: &Graph, src: &str) {
    let ddl = parse_any(src).unwrap_or_else(|e| panic!("`{src}` does not parse: {e}"));
    run_stmt(g, &ddl, BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e}"));
}

/// `schema-indexes.md`, "More than one property" and "Sorting": an index
/// changes no answer, whatever the types of its properties' values. The label
/// is past the 512 nodes from which a lookup may use an index.
#[test]
fn the_range_index_examples_answer_the_same_with_and_without_the_index() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "UNWIND range(0, 1999) AS i \
         CREATE (:Seat {hall: CASE WHEN i < 1000 THEN 'North' ELSE 'South' END, \
         row: substring('ABCDEFGHIJ', (i / 100) % 10, 1), number: i % 100, numberText: toString(i % 100)})",
    )
    .expect("the seats");
    run(
        &g,
        "UNWIND range(0, 599) AS i CREATE (:Person {name: 'p' + toString(i), born: 1400 + i})",
    )
    .expect("the people");

    let by_text =
        "MATCH (s:Seat {hall: 'North', row: 'C', numberText: '14'}) RETURN s.number AS number";
    let by_number =
        "MATCH (s:Seat {hall: 'North', row: 'C', number: 14}) RETURN s.numberText AS text";
    let newest = "MATCH (p:Person) RETURN p.name AS name ORDER BY p.born DESC LIMIT 10";
    let answers = |g: &Graph| {
        same(g, by_text, "RETURN 14 AS number");
        same(g, by_number, "RETURN '14' AS text");
        same(
            g,
            newest,
            "UNWIND range(0, 9) AS i RETURN 'p' + toString(599 - i) AS name",
        );
    };
    answers(&g);
    declare(
        &g,
        "CREATE INDEX seat_place IF NOT EXISTS FOR (s:Seat) ON (s.hall, s.row, s.numberText)",
    );
    declare(
        &g,
        "CREATE INDEX seat_number IF NOT EXISTS FOR (s:Seat) ON (s.hall, s.row, s.number)",
    );
    declare(
        &g,
        "CREATE INDEX person_born IF NOT EXISTS FOR (p:Person) ON (p.born)",
    );
    answers(&g);
    // Asked again, now that the first asking has built what it needs.
    answers(&g);
}

/// WHAT `cypher-support-gaps.md` LISTS AS MISSING: each is refused as it is read, so that none
/// passes for failing as it runs. When one of these answers, take its row out of that page, of `known-limits.md` and of `cypher-support.md`.
/// Every one is asked before anything is said.
#[test]
fn what_the_book_lists_as_missing_is_refused() {
    let g = people();
    let mut answered = Vec::new();
    for src in [
        "MATCH (a)-[:!KNOWS*1..3]->(b) RETURN b",
        "MATCH (a)-[r:KNOWS*1..3 WHERE r.since = 1]->(b) RETURN b",
        // A repetition with no end where everything may stand again, and one inside another.
        "MATCH REPEATABLE ELEMENTS (a)-->+(b) RETURN b",
        "MATCH REPEATABLE ELEMENTS TRAIL (a)-->{1,2}(b) RETURN b",
        "MATCH p = SIMPLE (a)-->{1,2}(b) RETURN p",
        "MATCH (a) ((x) ((y)-->(z))+ (w))+ (b) RETURN b",
        "CALL db.labels() YIELD * RETURN 1 AS x",
        "CALL db.labels YIELD label RETURN label",
    ] {
        match run(&g, src) {
            Ok(rows) => answered.push(format!("`{src}` answers {rows:?}: the book lists it as missing")),
            Err(e) if e.starts_with("does not parse") => {}
            Err(e) => answered.push(format!("`{src}` is read, and fails as it runs: {e}")),
        }
    }
    assert!(answered.is_empty(), "{}", answered.join("\n"));
}

/// What once stood on that list answers what it means.
#[test]
fn what_was_missing_answers_what_it_means() {
    let g = people();
    let mary = "(:Person {name: 'Mary'})";
    let two = "UNWIND [['Ada', 1], ['Charles', 2]] AS r RETURN r[0] AS name, r[1] AS hops";
    for (src, want) in [
        // A TRAIL is what a path is without a word: the same rows with it and without.
        (format!("MATCH p = ANY SHORTEST TRAIL {mary}-->+(b) RETURN b.name AS name, length(p) AS hops ORDER BY hops"), two),
        (format!("MATCH p = ANY SHORTEST {mary}-->+(b) RETURN b.name AS name, length(p) AS hops ORDER BY hops"), two),
        (format!("MATCH p = ALL SHORTEST ACYCLIC {mary}-[:KNOWS]-+(b) RETURN b.name AS name, length(p) AS hops ORDER BY hops"), two),
        // Over two steps in any direction Mary is met again only where a relationship may be used again.
        (
            format!("MATCH REPEATABLE ELEMENTS {mary}-[:KNOWS]-{{2}}(b) RETURN b.name AS name ORDER BY name"),
            "UNWIND ['Charles', 'Mary'] AS name RETURN name",
        ),
        (format!("MATCH {mary}-[:KNOWS]-{{2}}(b) RETURN b.name AS name ORDER BY name"), "RETURN 'Charles' AS name"),
        (
            "MATCH (a:Person {name: 'Mary'}), (b:Person {name: 'Charles'}) \
             RETURN length(shortestPath((a)-[:KNOWS*]->(b))) AS n, shortestPath((b)-[:KNOWS*]->(a)) AS none"
                .to_string(),
            "RETURN 2 AS n, null AS none",
        ),
        ("LET x = 1 RETURN x".to_string(), "RETURN 1 AS x"),
        ("MATCH (n:Person) FILTER n.born > 1800 RETURN n.name AS name".to_string(), "RETURN 'Ada' AS name"),
    ] {
        same(&g, &src, want);
    }
    run(&g, "INSERT (:Town {name: 'Bergen'})").expect("an INSERT is a CREATE");
    same(&g, "MATCH (n:Town) RETURN n.name AS name", "RETURN 'Bergen' AS name");
}

/// The example of "Newest first, from an index", with the page read from the index and with `--no-index-order-page`.
#[test]
fn the_newest_first_example_answers_the_same_with_and_without_the_option() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    declare(
        &g,
        "CREATE INDEX item_owner_time IF NOT EXISTS FOR (i:Item) ON (i.owner, i.time)",
    );
    run(
        &g,
        "UNWIND range(100, 999) AS n CREATE (:Item {owner: CASE WHEN n % 3 = 0 THEN 'ada' ELSE 'mary' END, \
         title: 't' + toString(n), time: '2026-11-01T00:00:00.' + toString(n) + 'Z'})",
    )
    .expect("the items");
    let src = "MATCH (i:Item) WHERE i.owner = 'ada' AND i.time < '2026-12-01T00:00:00Z' \
               RETURN i.title AS title ORDER BY i.time DESC LIMIT 200";
    let want = "UNWIND range(0, 199) AS k RETURN 't' + toString(999 - 3 * k) AS title";
    for on in [false, true] {
        g.set_index_order_page(on);
        same(&g, src, want);
    }
}

/// The examples of `cypher-support-paths.md`: a repeated part, a selector, and a
/// condition after the pattern beside one around the whole path.
#[test]
fn the_repeated_part_and_selector_examples_answer() {
    let g = people();
    same(
        &g,
        "MATCH (:Person {name: 'Mary'}) ((x)-[k:KNOWS]->(y) WHERE x.born < y.born){1,2} (b) \
         RETURN [n IN x | n.name] AS through, b.name AS name",
        "RETURN ['Mary'] AS through, 'Ada' AS name",
    );
    let ends = "(:Person {name: 'Mary'})-[:KNOWS]->+(b:Person {name: 'Charles'})";
    for selector in [
        "SHORTEST 1",
        "SHORTEST 3",
        "ALL SHORTEST",
        "SHORTEST 2 GROUPS",
        "ANY",
    ] {
        same(
            &g,
            &format!("MATCH p = {selector} {ends} RETURN b.name AS name, length(p) AS hops"),
            "RETURN 'Charles' AS name, 2 AS hops",
        );
    }
    same(
        &g,
        "MATCH (b:Person {name: 'Charles'}) MATCH p = SHORTEST 3 (:Person {name: 'Mary'})-[:KNOWS]->+(b) \
         RETURN length(p) AS hops",
        "RETURN 2 AS hops",
    );
    // Mary to Charles in one step as well: the shortest is one, and the one of two is
    // found only where the condition stands inside.
    run(
        &g,
        "MATCH (a:Person {name: 'Mary'}), (b:Person {name: 'Charles'}) CREATE (a)-[:KNOWS {since: 1840}]->(b)",
    )
    .expect("the short way");
    same(
        &g,
        &format!("MATCH p = SHORTEST 1 {ends} WHERE length(p) > 1 RETURN count(p) AS n"),
        "RETURN 0 AS n",
    );
    same(
        &g,
        &format!("MATCH p = SHORTEST 1 ({ends} WHERE length(p) > 1) RETURN length(p) AS n"),
        "RETURN 2 AS n",
    );
}
