//! `DATABASE name` after the graph of a column statement: which statements
//! take it, what each says then, and that without it each says what it did.

use engram_cypher::{AdminCmd, Stmt, parse_any};

fn read(src: &str) -> AdminCmd {
    match parse_any(src) {
        Ok(Stmt::Admin(cmd)) => cmd,
        other => panic!("{src}: {other:?}"),
    }
}

#[test]
fn every_column_statement_takes_one() {
    for (before, after) in [
        ("CREATE COLUMN KEY hr ON GRAPH 7/1", ""),
        ("ROTATE COLUMN KEY hr ON GRAPH 7/1", ""),
        ("ROTATE COLUMN KEY hr ON GRAPH 7/1", " RESEAL"),
        ("DROP COLUMN KEY hr ON GRAPH 7/1", " CASCADE"),
        ("ALTER PROPERTY pay ON GRAPH 7/1", " ENCRYPT WITH KEY hr MODE SEARCHABLE"),
        ("ALTER PROPERTY pay ON GRAPH 7/1", " DECRYPT FORCE"),
        ("ALTER PROPERTY pay ON GRAPH 7/1", " AUDIT READS"),
        ("ALTER PROPERTY pay ON GRAPH 7/1", " NO AUDIT READS"),
        ("SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1", ""),
    ] {
        let of = read(&format!("{before}{after}"));
        assert!(!matches!(of, AdminCmd::OnDatabase { .. }), "{before}{after}");
        assert_eq!(
            read(&format!("{before} DATABASE `harbor-2`{after}")),
            AdminCmd::OnDatabase {
                name: "harbor-2".into(),
                of: Box::new(of)
            },
            "a column statement on a database was read as one on its home: {before}{after}"
        );
    }
    for src in ["CREATE COLUMN KEY hr ON GRAPH 7/1 DATABASE", "SHOW ENCRYPTED PROPERTIES DATABASE harbor", "ROTATE KEYS FOR REALM 7 DATABASE harbor"] {
        assert!(parse_any(src).is_err(), "{src} was taken");
        let without = src.split(" DATABASE").next().expect("what stands before it");
        assert!(parse_any(without).is_ok(), "THE CONTROL: {without}");
    }
}
