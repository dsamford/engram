//! Whether a statement writes, told from where its words stand, not from
//! which words it holds (batch 3p, B).
//!
//! A server's connection reader tells its lane which statements write, so
//! that a write is answered while every engine worker is held by a long
//! read. It judged by bare words: any CREATE, MERGE, SET, DELETE, DETACH,
//! REMOVE, DROP or FOREACH outside strings and comments. The lexer reserves
//! those words wherever they stand, so a read naming a property `set` or
//! `delete` was taken for a write, and so was a `CREATE INDEX` or `CREATE
//! CONSTRAINT`, which builds over a whole label. `writes_at_a_clause` reads
//! one lex of the text, with no parse — the reader's stack is not the one a
//! parse needs — and counts a word only where a clause may begin. Here it is
//! held to the parser: for every statement, it says a write exactly when the
//! parsed statement is a query with an updating clause and no `CALL`, and a
//! read alone (`what_its_clauses_do`) exactly when it is a query with
//! neither.

use engram_cypher::stmt::{Clause, Query, SingleQuery, Stmt};
use engram_cypher::{ClausesDo, parse_any, what_its_clauses_do, writes_at_a_clause};

/// Whether the parsed statement `src` is a query with an updating clause and
/// no `CALL` clause at any nesting: what the scan is held to.
fn parsed_writes(src: &str) -> bool {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("`{src}` parses: {e}"));
    let Stmt::Query(q) = stmt else {
        return false;
    };
    let effects = q.effects();
    (effects.writes || effects.deletes) && effects.procedures.is_empty() && !calls_a_subquery(&q)
}

fn calls_a_subquery(q: &Query) -> bool {
    let arms: &[SingleQuery] = match q {
        Query::Single(s) => std::slice::from_ref(s),
        Query::Union { arms, .. } => arms,
    };
    arms.iter().any(|a| a.clauses.iter().any(|c| matches!(c, Clause::CallSubquery { .. })))
}

/// Writes, among them the shapes a dual-write follower and a driver's
/// managed transaction send.
const WRITES: &[&str] = &[
    "CREATE (:W {i: $i})",
    "MERGE (u:User {id: $id}) SET u.at = $at",
    "MERGE (u:User {id: $id}) ON CREATE SET u.made = $at ON MATCH SET u.seen = $at",
    "UNWIND $rows AS row MERGE (n:Item {id: row.id}) SET n += row.props",
    "MATCH (n:Item {id: $id}) DETACH DELETE n",
    "MATCH (n:Item {id: $id}) DELETE n",
    "MATCH (n:Item {id: $id}) REMOVE n.flag",
    "MATCH (n:Item {id: $id}) REMOVE n:Stale",
    "MATCH (a {id: $a}), (b {id: $b}) CREATE (a)-[:TOWS {set: true}]->(b)",
    "MATCH (n) WITH n ORDER BY n.x LIMIT 10 SET n.y = 1",
    "MATCH (n) WITH n LIMIT 10 DELETE n",
    "UNWIND $ids AS i FOREACH (x IN [i] | CREATE (:Seen {i: x}))",
    "MATCH (n:Set) SET n.delete = false RETURN n.set",
    "// a comment first\nMERGE (n:K {k: 1}) RETURN n",
    "MATCH (n) RETURN n.x AS x UNION MATCH (m) CREATE (:Made) RETURN 1 AS x",
    "CREATE (n:Item {id: $id}) RETURN n.id AS id",
    "MATCH (n) WITH * DELETE n",
    "MATCH (n) WITH DISTINCT * SET n.seen = true",
    "MATCH (n) RETURN * UNION MATCH (n) WITH * CREATE (:Made) RETURN n",
];

/// Reads: the words as property keys, map keys, labels, aliases, strings and
/// comments; schema commands, administration and CALLs.
const NOT_WRITES: &[&str] = &[
    "MATCH (n) WHERE n.delete = false RETURN n.set",
    "MATCH (n:Create) RETURN n.merge AS remove",
    "RETURN {set: 1, create: 2, delete: 3} AS m",
    "RETURN 'CREATE' AS word // SET",
    "MATCH (n) WHERE n.x = 1 RETURN n.detach, n.foreach",
    "WITH 1 AS x RETURN [y IN [1, 2] | y * 2] AS doubled",
    "MATCH (n) WHERE EXISTS { MATCH (n)-[:R]->() } RETURN count(n) AS c",
    "MATCH (n) RETURN COUNT { (n)--() } AS degree",
    "CREATE INDEX item_id FOR (n:Item) ON (n.id)",
    "CREATE CONSTRAINT item_id_unique FOR (n:Item) REQUIRE n.id IS UNIQUE",
    "CREATE RANGE INDEX item_at FOR (n:Item) ON (n.at)",
    "DROP INDEX item_id",
    "SHOW INDEXES",
    "CREATE ROLE helpers FOR REALM 1",
    "CALL db.labels()",
    "CALL { CREATE (:Inner) } IN TRANSACTIONS",
    "MATCH (n) CALL { WITH n SET n.x = 1 } RETURN n",
    "MATCH (n:Item) RETURN n",
    "MATCH SHORTEST 2 (a)-[:R]->+(b) RETURN b",
    "MATCH ALL SHORTEST PATHS (a)-[:R]->+(b) RETURN b",
    "MATCH (a) ((x)-[r:R]->(y) WHERE x.set < y.set){2,5} (b) RETURN r",
];

#[test]
fn a_statement_is_told_to_write_exactly_when_its_parse_says_so() {
    for src in WRITES.iter().chain(NOT_WRITES) {
        assert_eq!(
            writes_at_a_clause(src),
            parsed_writes(src),
            "`{src}`: the scan and the parse disagree on whether it writes"
        );
    }
    for src in WRITES {
        assert!(writes_at_a_clause(src), "`{src}` writes and was not told to");
    }
    for src in NOT_WRITES {
        assert!(!writes_at_a_clause(src), "`{src}` was told to write");
    }
}

/// A CLAUSE WORD IS NO OPERAND: A STATEMENT NAMING ONE AS A VARIABLE IN AN
/// EXPRESSION DOES NOT PARSE (batch 3p, B's re-review). The scan counts a
/// clause word after `*` or `CONTAINS` as a clause, as it does after any
/// token its operand list leaves out. That is right only because no
/// statement that parses has a clause word there: an alias may be a
/// reserved word (`AS set`), but only the soft keywords (`count`, `exists`
/// and their like) are read back as variables, so a product or a `CONTAINS`
/// with a clause word for its operand is refused as a syntax error, and
/// answered as one at once, wherever it runs. Were the parser to read
/// clause words back as variables, this fails, and the scan's operand list
/// must take `*` (not after `WITH` or `RETURN`) and `CONTAINS`.
#[test]
fn a_clause_word_after_an_operator_does_not_parse() {
    for src in [
        "MATCH (n) WITH n.v AS set RETURN 2 * set",
        "MATCH (n) WITH n, n.k AS set WHERE n.s CONTAINS set RETURN n",
        "MATCH (n) WITH n.v AS delete RETURN n.w * delete AS x",
        "MATCH (n) WITH n, n.k AS remove WHERE n.s CONTAINS remove RETURN n",
        "MATCH (n) WITH n.v AS create RETURN n.w * create.x AS x",
    ] {
        assert!(parse_any(src).is_err(), "`{src}` parses, reading a clause word back as a variable");
    }
}

/// Text that does not lex writes nothing the scan could be told by.
#[test]
fn text_that_does_not_lex_is_not_a_write() {
    assert!(!writes_at_a_clause("CREATE (n {s: 'unterminated"));
}

/// Whether the parsed statement `src` is a query with no updating clause and
/// no `CALL` clause: what the scan's read is held to.
fn parsed_reads_alone(src: &str) -> bool {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("`{src}` parses: {e}"));
    let Stmt::Query(q) = stmt else {
        return false;
    };
    let effects = q.effects();
    !(effects.writes || effects.deletes) && effects.procedures.is_empty() && !calls_a_subquery(&q)
}

/// More reads, beside those among [`NOT_WRITES`]: the shapes a driver's read
/// transaction sends.
const READS: &[&str] = &[
    "MATCH (n:Item {id: $id}) RETURN n",
    "UNWIND $ids AS id MATCH (n:Item {id: id}) RETURN n.at AS at",
    "MATCH (n) WHERE n.at IS NULL RETURN count(*) AS c",
    "MATCH p = (a)-[:R*1..3]->(b) RETURN length(p) AS hops ORDER BY hops LIMIT 5",
    "OPTIONAL MATCH (n:Item) RETURN collect(n.id) AS ids",
];

/// A STATEMENT IS TOLD TO READ ALONE EXACTLY WHEN ITS PARSE SAYS SO (batch
/// 3p, B's second re-review). A server classes a transaction's `COMMIT` by
/// what its statements did: one that only read publishes nothing, and is
/// answered as the transaction's bounds are, while one that ran a schema
/// command, an administrative statement or a `CALL` may publish anything.
/// So the scan tells a read apart from what it does not tell, and is held to
/// the parser for it as for a write.
#[test]
fn a_statement_is_told_to_read_alone_exactly_when_its_parse_says_so() {
    for src in WRITES.iter().chain(NOT_WRITES).chain(READS) {
        let parsed = if parsed_writes(src) {
            ClausesDo::Write
        } else if parsed_reads_alone(src) {
            ClausesDo::Read
        } else {
            ClausesDo::Other
        };
        assert_eq!(what_its_clauses_do(src), parsed, "`{src}`: the scan and the parse disagree on what it does");
    }
    for src in READS {
        assert_eq!(what_its_clauses_do(src), ClausesDo::Read, "`{src}` reads alone and was not told to");
    }
    assert_eq!(
        what_its_clauses_do("MATCH (n {s: 'unterminated"),
        ClausesDo::Other,
        "text that does not lex was told what it does"
    );
}
