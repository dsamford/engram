//! The graph-algorithm ceilings are settings, so an embedded database can
//! move them.
//!
//! Every algorithm refusal tells its caller to raise a ceiling. The server
//! binary reads the five `ENGRAM_ALGO_*` variables, and an embedded database
//! reads no environment, so until the ceilings were settings the advice could
//! not be followed in-process: SSSP over a weighted graph of 50 million
//! edges was refused at the 2 GiB default, with no way for the embedder to
//! raise it. Each test here sets a ceiling by its NAME and watches a
//! statement obey it, so a setting that is accepted and never reaches the
//! graph fails here.

use engram::{Database, Error, Options};

const PAGERANK: &str = "CALL engram.algo.pagerank.stream({nodeLabels:['N'], \
                        relationshipTypes:['R']}) YIELD score RETURN count(score)";

const BETWEENNESS: &str = "CALL engram.algo.betweenness.stream({nodeLabels:['N'], \
                           relationshipTypes:['R']}) YIELD score RETURN count(score)";

/// A database opened with `options`, holding a three-node cycle.
fn triangle(options: Options) -> Result<Database, Error> {
    let db = Database::open(options)?;
    let mut s = db.session()?;
    s.run("UNWIND range(0, 2) AS i CREATE (:N {i: i})", ())?;
    s.run(
        "MATCH (a:N), (b:N) WHERE b.i = (a.i + 1) % 3 CREATE (a)-[:R]->(b)",
        (),
    )?;
    Ok(db)
}

/// The value the open database reports for `name`.
fn setting(db: &Database, name: &str) -> String {
    db.admin()
        .settings()
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

#[test]
fn each_ceiling_set_by_name_reaches_the_refusal_that_names_it() -> Result<(), Error> {
    for (name, variable) in [
        ("algo_node_ceiling", "ENGRAM_ALGO_NODE_CEILING"),
        ("algo_edge_ceiling", "ENGRAM_ALGO_EDGE_CEILING"),
        ("algo_byte_ceiling", "ENGRAM_ALGO_BYTE_CEILING"),
    ] {
        let db = triangle(Options::in_memory().set(name, "0")?)?;
        assert_eq!(setting(&db, name), "0");
        let e = db
            .session()?
            .run(PAGERANK, ())
            .expect_err("a ceiling of zero refuses any projection");
        // The refusal names the server's variable and the setting this
        // database was given, so the advice can be followed either way.
        assert!(e.message().contains(variable), "{name}: {}", e.message());
        assert!(
            e.message().contains(&format!("the setting `{name}`")),
            "{name}: {}",
            e.message()
        );
        db.close()?;
    }
    Ok(())
}

#[test]
fn the_all_pairs_ceiling_set_by_name_reaches_betweenness() -> Result<(), Error> {
    let db = triangle(Options::in_memory().set("algo_work_ceiling", "1")?)?;
    let e = db
        .session()?
        .run(BETWEENNESS, ())
        .expect_err("one unit of work refuses all-pairs");
    assert!(
        e.message().contains("the setting `algo_work_ceiling`"),
        "{}",
        e.message()
    );
    // PageRank is not all-pairs, so the same ceiling leaves it alone.
    let n = db.session()?.run(PAGERANK, ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(3));
    db.close()?;
    Ok(())
}

#[test]
fn the_defaults_answer_and_a_raised_ceiling_is_the_one_reported() -> Result<(), Error> {
    // The negative half: nothing set, nothing refused. A wiring that applied
    // a parsed-as-zero default would refuse every algorithm.
    let db = triangle(Options::in_memory())?;
    let n = db.session()?.run(PAGERANK, ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(3));
    assert_eq!(setting(&db, "algo_byte_ceiling"), "2147483648");
    assert_eq!(setting(&db, "algo_cache_bytes"), "536870912");
    db.close()?;

    // Raised past the default, by name, and reported as raised.
    let db = triangle(
        Options::in_memory()
            .set("algo_byte_ceiling", "17_179_869_184")?
            .set("algo_cache_bytes", "1_073_741_824")?,
    )?;
    assert_eq!(setting(&db, "algo_byte_ceiling"), "17179869184");
    assert_eq!(setting(&db, "algo_cache_bytes"), "1073741824");
    let n = db.session()?.run(PAGERANK, ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(3));
    db.close()?;
    Ok(())
}

/// A ceiling bounds what one algorithm statement may take of the process's
/// memory and CPU, so one raised above its built-in default is a weakened
/// default, on the open report as an unlimited row budget is; at its default,
/// or lowered, it is not.
#[test]
fn a_raised_ceiling_is_a_weakened_default_on_the_open_report() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().set("algo_byte_ceiling", &u64::MAX.to_string())?)?;
    let weak = db.open_report().weakened.clone();
    db.close()?;
    assert!(
        weak.iter().any(|w| w.contains("algo_byte_ceiling") && w.contains(&u64::MAX.to_string())),
        "a ceiling raised to no bound is not on the open report: {weak:?}"
    );
    for options in [Options::in_memory(), Options::in_memory().set("algo_node_ceiling", "1000")?] {
        let db = Database::open(options)?;
        let weak = db.open_report().weakened.clone();
        db.close()?;
        assert!(
            !weak.iter().any(|w| w.contains("algo_")),
            "a ceiling at or below its default is reported weakened: {weak:?}"
        );
    }
    Ok(())
}
