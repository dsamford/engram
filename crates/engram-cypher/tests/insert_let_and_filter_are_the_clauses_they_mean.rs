//! `INSERT`, `LET` and `FILTER` are read as the `CREATE` and the `WITH` they
//! mean, are refused where those would be read as something else, and take no
//! name from a statement that uses one of the three words for its own.

use engram_cypher::{ClausesDo, parse_any, parse_statement, what_its_clauses_do};

/// `written` is the statement `meant`, clause for clause.
#[track_caller]
fn is(written: &str, meant: &str) {
    let read = parse_statement(written).unwrap_or_else(|e| panic!("`{written}`: {e}"));
    let want = parse_statement(meant).unwrap_or_else(|e| panic!("`{meant}`: {e}"));
    assert_eq!(read, want, "`{written}` is not read as `{meant}`");
}

/// `src` is refused, and the refusal says `why`.
#[track_caller]
fn refused(src: &str, why: &str) {
    match parse_statement(src) {
        Ok(q) => panic!("`{src}` was read, and says nothing of `{why}`: {q:?}"),
        Err(e) => assert!(e.to_string().contains(why), "`{src}`: {e}"),
    }
}

#[test]
fn let_gives_variables_beside_those_there_are() {
    is("LET x = 1 RETURN x", "WITH *, 1 AS x RETURN x");
    is("MATCH (n) LET x = n.a, y = n.b + 1 RETURN x, y", "MATCH (n) WITH *, n.a AS x, n.b + 1 AS y RETURN x, y");
    is("MATCH (n) let x = n.a LET y = x RETURN y", "MATCH (n) WITH *, n.a AS x WITH *, x AS y RETURN y");
    is("MATCH (n) LET big = n.a > 5 RETURN n, big", "MATCH (n) WITH *, n.a > 5 AS big RETURN n, big");
    is("LET x = 1 RETURN x UNION LET x = 2 RETURN x", "WITH *, 1 AS x RETURN x UNION WITH *, 2 AS x RETURN x");
}

#[test]
fn filter_keeps_the_rows_its_predicate_holds_for() {
    is("UNWIND [1, 2] AS x FILTER x > 1 RETURN x", "UNWIND [1, 2] AS x WITH * WHERE x > 1 RETURN x");
    is("UNWIND [1, 2] AS x FILTER WHERE x > 1 RETURN x", "UNWIND [1, 2] AS x WITH * WHERE x > 1 RETURN x");
    is("UNWIND [1, 2] AS x FILTER (x > 1) RETURN x", "UNWIND [1, 2] AS x WITH * WHERE (x > 1) RETURN x");
    is("MATCH (n) WHERE n.a FILTER n.b RETURN n", "MATCH (n) WHERE n.a WITH * WHERE n.b RETURN n");
    is("MATCH (n) FILTER (n)-->() RETURN n", "MATCH (n) WHERE (n)-->() RETURN n");
}

/// The rows of a MATCH, filtered, are those of the MATCH with that WHERE. An
/// OPTIONAL MATCH gives a row of nulls where its WHERE leaves nothing, and a
/// FILTER after it then takes that row away.
#[test]
fn a_filter_right_after_a_match_is_its_where() {
    is("MATCH (n:Crate {k: 1}) FILTER n.a > 5 RETURN n", "MATCH (n:Crate {k: 1}) WHERE n.a > 5 RETURN n");
    is(
        "MATCH (a) OPTIONAL MATCH (a)-->(b) FILTER b.k = 1 RETURN a",
        "MATCH (a) OPTIONAL MATCH (a)-->(b) WITH * WHERE b.k = 1 RETURN a",
    );
    // A shortest path's WHERE decides which paths are looked at; a FILTER
    // judges the shortest one.
    is(
        "MATCH p = shortestPath((a:Dock)-[r:ON*]->(b:Pallet)) FILTER all(x IN r WHERE x.open) RETURN p",
        "MATCH p = shortestPath((a:Dock)-[r:ON*]->(b:Pallet)) WITH * WHERE all(x IN r WHERE x.open) RETURN p",
    );
}

#[test]
fn insert_is_create() {
    is("INSERT (:Crate&Heavy {k: 1})", "CREATE (:Crate:Heavy {k: 1})");
    is("INSERT (n IS Crate & Heavy) RETURN n", "CREATE (n:Crate:Heavy) RETURN n");
    is("INSERT (), (a {k: 1})", "CREATE (), (a {k: 1})");
    is(
        "MATCH (a:Crate) INSERT p = (a)-[r:ON {at: 1}]->(:Pallet)<-[IS ON]-(b) RETURN p, r, b",
        "MATCH (a:Crate) CREATE p = (a)-[r:ON {at: 1}]->(:Pallet)<-[:ON]-(b) RETURN p, r, b",
    );
    is("MATCH (n) FOREACH (i IN [1, 2] | INSERT (:Tag {i: i}))", "MATCH (n) FOREACH (i IN [1, 2] | CREATE (:Tag {i: i}))");
    is("INSERT (:Crate) FINISH", "CREATE (:Crate) FINISH");
}

#[test]
fn insert_writes_its_pattern_by_narrower_rules_than_create() {
    for (src, why) in [
        ("INSERT (:Crate:Heavy)", "`&` between the labels of INSERT"),
        ("INSERT (:Crate|Heavy)", "`&` between the labels of INSERT"),
        ("INSERT (:$($label))", "a name written out in INSERT"),
        ("INSERT (n $props)", "properties written out in INSERT"),
        ("INSERT (n WHERE n.k = 1)", "closing a node of INSERT"),
        ("INSERT (a)-->(b)", "INSERT names each relationship's"),
        ("INSERT (a)-[r]->(b)", "the relationship's type in INSERT"),
        ("INSERT (a)-[:ON|UNDER]->(b)", "one type and no length on a relationship of INSERT"),
        ("INSERT (a)-[:ON*2]->(b)", "one type and no length on a relationship of INSERT"),
        ("INSERT (a)-[:ON]-(b)", "to have one direction"),
        ("INSERT (a)<-[:ON]->(b)", "to have one direction"),
    ] {
        refused(src, why);
    }
}

#[test]
fn a_let_gives_no_variable_a_second_value() {
    for src in [
        "MATCH (n) LET n = 1 RETURN n",
        "MATCH ()-[n]->() LET n = 1 RETURN n",
        "MATCH n = ()-->() LET n = 1 RETURN n",
        "UNWIND [1] AS n LET n = 1 RETURN n",
        "WITH 1 AS n LET n = 2 RETURN n",
        "LET n = 1, n = 2 RETURN n",
        "LET n = 1 LET n = 2 RETURN n",
        "MATCH (a) CALL (a) { RETURN 1 AS n } LET n = 2 RETURN n",
        "MATCH (n) CALL (n) { LET n = 1 RETURN 2 AS m } RETURN m",
        "MATCH (n) CALL (n) { WITH 1 AS y LET n = y RETURN 2 AS m } RETURN m",
        "MATCH (n) CALL (*) { LET n = 1 RETURN 2 AS m } RETURN m",
        "MATCH (n) CALL (*) { CALL (*) { LET n = 1 RETURN 2 AS m } RETURN m } RETURN m",
        "CALL db.labels() YIELD label AS n LET n = 1 RETURN n",
        // The variables around a subquery are not its own to give.
        "MATCH (n) WHERE EXISTS { LET n = 1 RETURN n } RETURN 1 AS one",
        "MATCH (n) WITH n WHERE COUNT { MATCH (m) WHERE EXISTS { LET n = 1 RETURN n } RETURN m } > 0 RETURN n",
        "MATCH (n) RETURN COLLECT { LET n = 1 RETURN n } AS list",
    ] {
        refused(src, "Variable `n` already declared");
    }
    // One that is gone, or that is not there yet, is free.
    for src in [
        "MATCH (n) WITH n.x AS y LET n = y RETURN n",
        "MATCH (m) RETURN COLLECT { LET n = 1 RETURN n } AS n",
        "MATCH (m) WHERE EXISTS { LET n = 1 RETURN n } WITH m LET n = 2 RETURN n",
        "MATCH (n) CALL { LET n = 1 RETURN n AS m } RETURN m",
        "MATCH (m) CALL (*) { LET n = 1 RETURN n AS k } LET n = 2 RETURN n",
    ] {
        parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
}

#[test]
fn what_a_with_takes_and_they_do_not_is_refused_in_their_own_words() {
    for (src, why) in [
        ("LET a = 1, b = a RETURN b", "read none of the variables it gives"),
        ("LET b = a, a = 1 RETURN b", "read none of the variables it gives"),
        ("MATCH (n) LET c = count(n) RETURN c", "the aggregate count()"),
        ("MATCH (n) LET c = 1 + size(collect(n)) RETURN c", "the aggregate collect()"),
        ("MATCH (n) FILTER count(*) > 1 RETURN n", "in FILTER"),
        ("MATCH (n) LET x = 1", "a clause after LET"),
        ("MATCH (n) FILTER n.a > 1", "a clause after FILTER"),
        ("UNWIND [1] AS x FILTER x > 1 UNION RETURN 1 AS x", "a clause after FILTER"),
        ("MATCH (n) FOREACH (i IN [1] | LET x = i) RETURN n", "which LET is not"),
        ("MATCH (n) FOREACH (i IN [1] | FILTER i > 1) RETURN n", "which FILTER is not"),
        ("MATCH (n) LET x 1 RETURN x", "`=` after the variable of a LET"),
    ] {
        refused(src, why);
    }
    // A comprehension's own variable is not the LET's, whatever its name.
    is("LET x = [x IN [1, 2] | x + 1] RETURN x", "WITH *, [x IN [1, 2] | x + 1] AS x RETURN x");
}

/// A `WITH` that begins the body of a CALL takes in what is around the CALL; a
/// LET there does not.
#[test]
fn a_let_that_begins_a_call_takes_nothing_in() {
    is("MATCH (n) CALL { LET x = 1 RETURN x } RETURN x", "MATCH (n) CALL { WITH 1 AS x RETURN x } RETURN x");
    is(
        "MATCH (n) CALL (n) { LET x = n.a RETURN x } RETURN x",
        "MATCH (n) CALL (n) { WITH *, n.a AS x RETURN x } RETURN x",
    );
    is(
        "MATCH (n) CALL { WITH n LET x = n.a RETURN x } RETURN x",
        "MATCH (n) CALL { WITH n WITH *, n.a AS x RETURN x } RETURN x",
    );
    refused("MATCH (n) CALL { LET x = n.a RETURN x } RETURN x", "list what the CALL takes in");
    refused("MATCH (n) CALL { RETURN 1 AS x UNION LET x = n.a RETURN x } RETURN x", "list what the CALL takes in");
    refused("MATCH (n) CALL { LET x = EXISTS { (n)-->() } RETURN x } RETURN x", "to hold no subquery");
    refused("MATCH (n) CALL { FILTER true RETURN 1 AS x } RETURN x", "a clause before FILTER");
}

#[test]
fn they_begin_and_stand_in_a_subquery() {
    is(
        "MATCH (n) WHERE EXISTS { MATCH (n)-->(m) LET v = m.x FILTER v > 1 RETURN v } RETURN n",
        "MATCH (n) WHERE EXISTS { MATCH (n)-->(m) WITH *, m.x AS v WITH * WHERE v > 1 RETURN v } RETURN n",
    );
    // In a WHERE: a RETURN's item keeps its own text beside what it means.
    is(
        "MATCH (n) WHERE COLLECT { LET x = 1 RETURN x } = [1] RETURN n",
        "MATCH (n) WHERE COLLECT { WITH *, 1 AS x RETURN x } = [1] RETURN n",
    );
    is(
        "MATCH (n) WHERE COUNT { UNWIND [1] AS x RETURN x UNION LET x = 1 RETURN x } = 1 RETURN n",
        "MATCH (n) WHERE COUNT { UNWIND [1] AS x RETURN x UNION WITH *, 1 AS x RETURN x } = 1 RETURN n",
    );
    refused("MATCH (n) WHERE EXISTS { INSERT (:Crate) } RETURN n", "an updating clause inside");
}

/// The same statement with each of the words in backticks, which make a name of
/// whatever they hold.
#[test]
fn a_variable_a_label_a_property_or_an_alias_of_such_a_name_stays_one() {
    for src in [
        "MATCH (let:Filter)-[insert:LET]->(filter:Insert {let: 1}) WHERE let.filter = insert.let RETURN let.insert AS filter",
        "MATCH (n) SET n.let = 1, n.filter = 2, n.insert = 3, n:Let:Filter REMOVE n.insert",
        "MATCH let = (a)-->(b) RETURN let",
        "MATCH filter = (a)-->(b), insert = (c) RETURN filter, insert",
        "WITH 1 AS let, 2 AS filter, 3 AS insert RETURN let + filter - insert AS filter ORDER BY filter",
        "UNWIND [{let: 1, filter: 2}] AS insert RETURN insert.let, insert {.filter, let: 1}",
        "WITH 1 AS filter, 2 AS let, {k: 1} AS collect RETURN collect {filter, let}",
        "WITH 1 AS filter, {k: 1} AS collect RETURN collect {filter}",
        "MATCH (n) WHERE EXISTS { filter = (n)-->() } RETURN n",
        "MATCH (n) WHERE EXISTS { let = (n)-->() } RETURN n",
        "MATCH (n) RETURN [let IN [1] WHERE let > 0 | let] AS insert",
        "LET let = true FILTER let RETURN let",
        "UNWIND [1] AS insert INSERT (let:Insert {filter: insert}) RETURN let",
        "MATCH (n) CREATE (filter:Let)-[:INSERT]->(n) RETURN filter",
    ] {
        let quoted: String = src
            .split_inclusive(|c: char| !c.is_ascii_alphanumeric())
            .map(|part| {
                let word = part.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
                // A clause's word is left as it is: each is written in capitals
                // and stands before a space here, which no name does.
                let clause = ["LET ", "FILTER ", "INSERT "].contains(&part);
                if clause || !["let", "filter", "insert"].contains(&word.to_ascii_lowercase().as_str()) {
                    part.to_string()
                } else {
                    format!("`{word}`{}", &part[word.len()..])
                }
            })
            .collect();
        let read = parse_any(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        let want = parse_any(&quoted).unwrap_or_else(|e| panic!("`{quoted}`: {e}"));
        assert_eq!(without_texts(&read), without_texts(&want), "`{src}` is not read as `{quoted}`");
    }
}

/// A statement as text without the source each projected expression keeps, which
/// the backticks are in.
fn without_texts(stmt: &engram_cypher::Stmt) -> String {
    format!("{stmt:?}").replace('`', "")
}

/// A server's reader tells from one look at the words whether a statement
/// writes.
#[test]
fn an_insert_is_told_for_a_write_and_the_others_for_reads() {
    for (src, does) in [
        ("INSERT (:Crate {k: 1})", ClausesDo::Write),
        ("MATCH (n) INSERT p = (n)-[:ON]->(:Pallet)", ClausesDo::Write),
        ("MATCH (n) INSERT end = (n)-[:ON]->(:Pallet)", ClausesDo::Write),
        ("UNWIND [1] AS insert INSERT (:Crate {k: insert})", ClausesDo::Write),
        ("MATCH (n) FOREACH (i IN [1] | INSERT (:Tag))", ClausesDo::Write),
        ("MATCH (n) LET x = n.a SET n.b = x", ClausesDo::Write),
        ("MATCH (n) LET x = n.a FILTER x > 1 RETURN x", ClausesDo::Read),
        ("LET set = 1, delete = 2 RETURN 1 AS x", ClausesDo::Read),
        ("MATCH insert = (a)-->(b) RETURN insert", ClausesDo::Read),
        ("MATCH (insert:Insert {insert: 1}) RETURN insert.insert AS insert", ClausesDo::Read),
    ] {
        parse_any(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        assert_eq!(what_its_clauses_do(src), does, "what `{src}` does was told wrong");
    }
}
