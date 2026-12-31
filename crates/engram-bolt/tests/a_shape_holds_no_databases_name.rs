//! What is written down of a statement for whoever runs the server, its shape
//! and its digest, holds no database's name: a tenant's name for one is its
//! text.

use engram_bolt::{statement_digest, statement_shape};

#[test]
fn a_name_is_a_mark_and_what_is_beside_it_stands() {
    for (q, shape) in [
        ("CREATE DATABASE harbor IF NOT EXISTS", "CREATE DATABASE ? IF NOT EXISTS"),
        ("CREATE OR REPLACE DATABASE `harbor-2`", "CREATE OR REPLACE DATABASE ?"),
        ("DROP DATABASE harbor.east", "DROP DATABASE ?"),
        ("ALTER DATABASE harbor SET ACCESS READ ONLY", "ALTER DATABASE ? SET ACCESS READ ONLY"),
        ("SHOW DATABASE harbor", "SHOW DATABASE ?"),
        ("SHOW HOME DATABASE YIELD name", "SHOW HOME DATABASE YIELD name"),
        // A name may begin with a word of the language, or be one.
        ("DROP DATABASE order.east", "DROP DATABASE ?"),
        ("CREATE OR REPLACE DATABASE limit", "CREATE OR REPLACE DATABASE ?"),
        ("GRANT READ ON GRAPH 7/1 DATABASE skip TO clerks", "GRANT READ ON GRAPH ? / ? DATABASE ? TO clerks"),
        ("SHOW TRANSACTIONS YIELD database WHERE true", "SHOW TRANSACTIONS YIELD database WHERE ?"),
        ("GRANT READ ON GRAPH 7/1 DATABASE harbor TO clerks", "GRANT READ ON GRAPH ? / ? DATABASE ? TO clerks"),
        ("USE harbor RETURN 1", "USE ? RETURN ?"),
        ("USE NAMESPACE 2 RETURN 1", "USE NAMESPACE ? RETURN ?"),
    ] {
        let words = |s: &str| s.split_whitespace().collect::<String>();
        assert_eq!(words(&statement_shape(q)), words(shape), "a shape holds a database's name, or not the rest: {q}");
    }
    // A query's own words are no names of databases.
    for q in ["CREATE (database:Database)", "MATCH (n) RETURN n.use AS database ORDER BY database"] {
        assert!(!statement_shape(q).contains('?'), "{q}: {}", statement_shape(q));
    }
}

/// A slip in the word a name is told by, and the statement refused for it:
/// no word that may be the name is written down, one of the language too.
#[test]
fn a_misspelt_statement_holds_no_name_either() {
    let words = |s: &str| s.split_whitespace().collect::<String>();
    for (q, shape) in [
        ("CREAT DATABASE harbor", "? ? ?"),
        ("CRETAE OR REPLACE DATABASE harbor", "? ? ? ? ?"),
        ("DORP DATABASE harbor IF EXISTS", "? ? ? ? ?"),
        ("CREATE DATBASE harbor", "CREATE ? ?"),
        ("CREATE DATBASE order", "CREATE ? ?"),
        ("SHOW DATABSE harbor", "SHOW ? ?"),
        ("SHOW HOME DATABSE harbor", "SHOW HOME ? ?"),
        ("SHOW DATABSE harbor YIELD name", "SHOW ? ? ? ?"),
        ("SHOW harbor", "SHOW ?"),
        ("UES harbor MATCH (n) RETURN n", "? ? ? (?) ? ?"),
        ("EXPLAIN UES harbor MATCH (n) RETURN n", "EXPLAIN ? ? ? (?) ? ?"),
        ("MATCH DATABASE harbor", "MATCH DATABASE ?"),
        ("CREATE DATABASE har-bor", "CREATE DATABASE ? - ?"),
        ("USE harbor.east MTCH (n) RETURN n", "USE ? . ? ? (?) ? ?"),
        ("GRANT READ ON GRAPH 7/1 DATBASE harbor TO clerks", "GRANT READ ON GRAPH ? / ? ? ? ? ?"),
        ("CREATE DATABASE harbor NOW", "CREATE DATABASE ? ?"),
        ("'CREATE' DATABASE harbor", "? DATABASE ?"),
        ("CALL { UES harbor MATCH (n) RETURN n } RETURN n", "CALL { ? ? ? (?) ? ? } ? ?"),
    ] {
        assert_eq!(words(&statement_shape(q)), words(shape), "a refused statement's shape holds what may be a name: {q}");
    }
    let (a, b) = (statement_digest("CREAT DATABASE harbor"), statement_digest("CREAT DATABASE quarry"));
    assert_eq!(a, b, "a refused statement's digest confirms a name");
    // What gives no such cause, or is taken, is written down as ever.
    for (q, shape) in [
        ("MATCH (n) RETRUN n", "MATCH (n) RETRUN n"),
        ("CREATE p = (:Crate) RETURN p", "CREATE p = (:Crate) RETURN p"),
        ("SHOW INDEXES YIELD name", "SHOW INDEXES YIELD name"),
        ("SHOW FULLTEXT INDEXES", "SHOW FULLTEXT INDEXES"),
        ("EXPLAIN CREATE INDEX by_n FOR (c:Crate) ON (c.n)", "EXPLAIN CREATE INDEX by_n FOR (c:Crate) ON (c.n)"),
        ("UNWIND $rows AS database RETURN database", "UNWIND $rows AS database RETURN database"),
    ] {
        assert_eq!(words(&statement_shape(q)), words(shape), "{q}");
    }
}

/// Guessed at, a name is not confirmed by a digest.
#[test]
fn a_digest_does_not_tell_one_name_from_another() {
    for (a, b) in [
        ("CREATE DATABASE harbor", "CREATE DATABASE quarry"),
        ("USE harbor MATCH (n) RETURN n", "USE quarry.east MATCH (n) RETURN n"),
        ("GRANT READ ON GRAPH 7/1 DATABASE harbor TO clerks", "GRANT READ ON GRAPH 7/1 DATABASE quarry TO clerks"),
    ] {
        assert_eq!(statement_digest(a), statement_digest(b), "a digest tells one database's name from another: {a}");
    }
    assert_ne!(statement_digest("DROP DATABASE harbor"), statement_digest("STOP DATABASE harbor"));
}
