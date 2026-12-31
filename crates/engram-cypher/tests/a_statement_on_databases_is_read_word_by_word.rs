//! The statements on a namespace's databases, and a grant on one: which
//! words are read, what they say, and what is refused by name.

use engram_cypher::admin::databases::{DatabaseChange, DatabaseCmd, ShowDatabases, WhichDatabases};
use engram_cypher::{AdminCmd, AdminResource, Stmt, parse_any};

fn read(src: &str) -> AdminCmd {
    match parse_any(src) {
        Ok(Stmt::Admin(cmd)) => cmd,
        other => panic!("{src}: not read as a statement on databases: {other:?}"),
    }
}

fn create(name: &str, or_replace: bool, if_not_exists: bool, graph: Option<(u32, u32)>) -> AdminCmd {
    AdminCmd::Database(DatabaseCmd::Create {
        name: name.to_string(),
        or_replace,
        if_not_exists,
        graph,
    })
}

#[test]
fn create_database_is_read() {
    assert_eq!(read("CREATE DATABASE harbor"), create("harbor", false, false, None));
    assert_eq!(read("create database Harbor.east if not exists;"), create("Harbor.east", false, true, None));
    assert_eq!(read("CREATE OR REPLACE DATABASE `harbor-2`"), create("harbor-2", true, false, None));
    assert_eq!(read("CREATE DATABASE harbor ON GRAPH 7/1"), create("harbor", false, false, Some((7, 1))));
    for waits in ["WAIT", "WAIT 5", "WAIT 5 SEC", "WAIT 5 SECOND", "WAIT 5 SECONDS", "NOWAIT"] {
        assert_eq!(read(&format!("CREATE DATABASE harbor {waits}")), create("harbor", false, false, None), "{waits}");
    }
}

#[test]
fn drop_database_is_read() {
    let drop = |name: &str, if_exists, graph| {
        AdminCmd::Database(DatabaseCmd::Drop {
            name: name.to_string(),
            if_exists,
            graph,
        })
    };
    assert_eq!(read("DROP DATABASE harbor"), drop("harbor", false, None));
    assert_eq!(read("drop database `harbor-2` if exists destroy data wait 5;"), drop("harbor-2", true, None));
    assert_eq!(read("DROP DATABASE harbor ON GRAPH 7/1 NOWAIT"), drop("harbor", false, Some((7, 1))));
    for src in ["DROP DATABASE", "DROP DATABASE harbor DUMP DATA", "DROP DATABASE harbor IF NOT EXISTS", "DROP DATABASE harbor quarry"] {
        assert!(parse_any(src).is_err(), "{src} was taken");
    }
}

#[test]
fn show_databases_is_read() {
    let show = |which| AdminCmd::Database(DatabaseCmd::Show(ShowDatabases { which, tail: None }));
    assert_eq!(read("SHOW DATABASES"), show(WhichDatabases::All));
    assert_eq!(read("SHOW DATABASE harbor"), show(WhichDatabases::Named("harbor".into())));
    assert_eq!(read("SHOW HOME DATABASE"), show(WhichDatabases::Home));
    assert_eq!(read("SHOW DEFAULT DATABASE;"), show(WhichDatabases::Default));
}

#[test]
fn a_listing_is_read_with_what_follows_it() {
    let after = |src: &str| match read(src) {
        AdminCmd::Database(DatabaseCmd::Show(ShowDatabases { which, tail: Some(tail) })) => (which, tail),
        other => panic!("{src}: {other:?}"),
    };
    let (which, tail) = after("SHOW DATABASES YIELD name AS n, access ORDER BY n LIMIT 2 WHERE n <> 'system' RETURN count(n) AS c;");
    assert_eq!(which, WhichDatabases::All);
    assert!(tail.yields);
    let yields = tail.tail.yields.as_ref().expect("the columns it names");
    assert_eq!(yields, &[("name".to_string(), Some("n".to_string())), ("access".to_string(), None)]);
    assert_eq!(tail.tail.rest.len(), 1);
    let (which, tail) = after("SHOW DATABASE harbor WHERE name = 'harbor'");
    assert_eq!(which, WhichDatabases::Named("harbor".into()));
    assert!(!tail.yields, "a bare WHERE was read as a YIELD");
    assert!(after("SHOW HOME DATABASE YIELD *").1.yields);
    // It reshapes the listing, and reads nothing of the graph.
    for src in [
        "SHOW DATABASES YIELD name MATCH (n) RETURN n",
        "SHOW DATABASES YIELD name CALL db.labels() YIELD label RETURN label",
        "SHOW DATABASES WHERE EXISTS { (:Crate) }",
        "SHOW DATABASES YIELD name CREATE (:Crate)",
        "SHOW DATABASES RETURN 1",
        "SHOW DATABASES YIELD",
    ] {
        assert!(parse_any(src).is_err(), "a listing's tail reaches the graph: {src}");
    }
}

#[test]
fn a_change_to_a_database_is_read() {
    let change = |name: &str, to, if_exists, graph| {
        AdminCmd::Database(DatabaseCmd::Change {
            name: name.to_string(),
            to,
            if_exists,
            graph,
        })
    };
    assert_eq!(read("START DATABASE harbor"), change("harbor", DatabaseChange::Start, false, None));
    assert_eq!(read("stop database Harbor wait 10 seconds;"), change("Harbor", DatabaseChange::Stop, false, None));
    assert_eq!(read("STOP DATABASE harbor ON GRAPH 7/1 NOWAIT"), change("harbor", DatabaseChange::Stop, false, Some((7, 1))));
    assert_eq!(read("ALTER DATABASE harbor SET ACCESS READ ONLY"), change("harbor", DatabaseChange::ReadOnly, false, None));
    assert_eq!(
        read("ALTER DATABASE `harbor-2` IF EXISTS SET ACCESS READ WRITE ON GRAPH 7/1"),
        change("harbor-2", DatabaseChange::ReadWrite, true, Some((7, 1)))
    );
    for src in [
        "START DATABASE",
        "STOP DATABASE harbor IF EXISTS",
        "ALTER DATABASE harbor",
        "ALTER DATABASE harbor SET ACCESS READ",
        "ALTER DATABASE harbor SET ACCESS WRITE",
        "ALTER DATABASE harbor SET TOPOLOGY 1 PRIMARY",
        "ALTER DATABASE harbor SET ACCESS READ ONLY READ WRITE",
    ] {
        assert!(parse_any(src).is_err(), "{src} was taken");
    }
}

#[test]
fn a_grant_names_a_database_after_its_graph() {
    let on = |src: &str| match read(src) {
        AdminCmd::Grant { resource, .. } => resource,
        other => panic!("{src}: {other:?}"),
    };
    let of = |of: AdminResource| AdminResource::InDatabase {
        name: "harbor".into(),
        of: Box::new(of),
    };
    assert_eq!(on("GRANT READ ON GRAPH 7/1 TO clerks"), AdminResource::Graph { realm: 7, ns: 1 });
    assert_eq!(
        on("GRANT READ ON GRAPH 7/1 DATABASE harbor TO clerks"),
        of(AdminResource::Graph { realm: 7, ns: 1 }),
        "a grant on a database was read as one on its home"
    );
    assert_eq!(
        on("GRANT READ ON GRAPH 7/1 DATABASE harbor NODES Crate TO clerks"),
        of(AdminResource::Label {
            realm: 7,
            ns: 1,
            label: "Crate".into()
        }),
        "a grant on a database was read as one on its home"
    );
}

#[test]
fn what_is_not_there_is_refused() {
    for src in [
        "CREATE DATABASE",
        "CREATE DATABASE harbor OPTIONS {existingData: 'use'}",
        "CREATE DATABASE harbor TOPOLOGY 1 PRIMARY",
        "CREATE OR REPLACE DATABASE harbor IF NOT EXISTS",
        "CREATE DATABASE harbor IF EXISTS",
        "CREATE DATABASE harbor RETURN 1",
    ] {
        assert!(parse_any(src).is_err(), "{src} was taken");
    }
    // The grammar takes a `SHOW` of anything, for the engine to refuse by its
    // name as it runs: what matters here is that it lists no databases.
    for src in ["SHOW HOME", "SHOW DEFAULT", "SHOW DATABSE harbor"] {
        assert!(!matches!(parse_any(src), Ok(Stmt::Admin(_))), "{src} was taken for a listing of databases");
    }
    // The words are no reserved ones.
    for src in ["CREATE (database:Database {home: 1})", "MATCH (n) WHERE n.database = 1 RETURN n.home AS database"] {
        assert!(matches!(parse_any(src), Ok(Stmt::Query(_))), "{src} is a query");
    }
}
