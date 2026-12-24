//! An embedded database bounds no statement's memory (ledger L-2056).
//!
//! A served database governs a memory ceiling: each statement it runs
//! carries a meter, the server publishes the pool statements may hold, and
//! one past its share is refused, or stopped past the high-water mark. An
//! embedding governs no ceiling of the process it runs in — that process,
//! and its own limits, are the embedder's — so it publishes no pool, gives
//! a statement no meter, and refuses or stops none for its memory: a
//! statement that materialises hundreds of thousands of values is answered.

use engram::{Database, Error, Options};

#[test]
fn the_library_bounds_no_statements_memory() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session()?;
    let refused = engram_graph::stmt_memory::STATEMENT_BOUND_REFUSALS.load(std::sync::atomic::Ordering::Relaxed);
    let stopped = engram_graph::stmt_memory::MEMORY_STOPS.load(std::sync::atomic::Ordering::Relaxed);
    let n = s.run("UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(300_000), "the statement was not answered");
    assert_eq!(
        engram_graph::stmt_memory::STATEMENT_POOL.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "an embedding published a statement pool"
    );
    assert_eq!(
        engram_graph::stmt_memory::STATEMENT_BOUND_REFUSALS.load(std::sync::atomic::Ordering::Relaxed),
        refused,
        "an embedding refused a statement for its memory"
    );
    assert_eq!(
        engram_graph::stmt_memory::MEMORY_STOPS.load(std::sync::atomic::Ordering::Relaxed),
        stopped,
        "an embedding stopped a statement for its memory"
    );
    assert!(
        engram_graph::stmt_memory::holders().is_empty(),
        "an embedding gave a statement a meter, or held a result against a ceiling it does not govern"
    );
    db.close()?;
    Ok(())
}
