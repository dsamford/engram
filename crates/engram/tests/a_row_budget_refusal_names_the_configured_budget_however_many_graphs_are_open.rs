//! A database's row budget is one budget for every realm it holds graphs
//! for, and a statement refused under it is told the budget that was
//! configured — in-process as over Bolt.
//!
//! # What this guards
//!
//! The budget bounds what statements may materialise, all of them together:
//! set whole on every graph, each realm a program opened was handed another
//! budget's worth of memory. So the graphs held share it, a realm's share
//! being the budget over the realms with a graph open.
//!
//! That share is not the caller's to read. A refusal that printed it told a
//! session how many other realms had graphs open — and, refusal by refusal,
//! when another realm's first graph opened. An in-process session resolves
//! its graph through the same holder a Bolt session's does and is refused by
//! the same check, so it is held to the same rule: the refusal names the
//! configured budget, and is the same text however many graphs are open.

use engram::{Database, Error, Options};

/// The rows the database's statements may materialise, all realms together.
const ROW_BUDGET: usize = 10_000;
/// Twenty nodes: their three-way product is 8,000 rows, which fits the whole
/// budget and not half of it.
const FITS_THE_WHOLE: &str = "MATCH (a:N), (b:N), (c:N) RETURN a.v, b.v, c.v";
/// Their four-way product is 160,000 rows, which fits neither.
const NEVER_FITS: &str = "MATCH (a:N), (b:N), (c:N), (d:N) RETURN a.v, b.v, c.v, d.v";

/// Every run of digits in `text`.
fn numbers(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).collect()
}

#[test]
fn a_row_budget_refusal_names_the_configured_budget_however_many_graphs_are_open() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().workers(2).row_budget(Some(ROW_BUDGET)))?;
    let mut one = db.session()?;
    one.run("UNWIND range(1, 20) AS i CREATE (:N {v: i})", ())?;

    // The default graph's realm is the only one held: the budget is its.
    assert_eq!(one.run(FITS_THE_WHOLE, ())?.len(), 8_000);
    let alone = one
        .run(NEVER_FITS, ())
        .map(|rows| rows.len())
        .expect_err("160,000 rows exceed any share of the budget");
    let alone = alone.message().to_string();
    assert!(alone.contains("row budget exceeded"), "the refusal names its cause: {alone}");
    assert_eq!(
        numbers(&alone),
        [ROW_BUDGET.to_string()],
        "the configured budget is the only number the caller is told: {alone}"
    );

    // A second realm's graph is opened: the two share the budget.
    let mut two = db.session_on(2, 1)?;
    assert_eq!(two.run("RETURN 1", ())?.len(), 1);
    let shared = one.run(FITS_THE_WHOLE, ()).map(|rows| rows.len()).expect_err(
        "8,000 rows ran with two realms holding graphs: each graph was handed the whole budget, so \
         the database never divided it",
    );
    assert_eq!(
        shared.message(),
        alone,
        "a refusal changed when another realm's graph opened: it tells a session how many realms the \
         database holds graphs for"
    );
    let again = one.run(NEVER_FITS, ()).map(|rows| rows.len()).expect_err("still refused");
    assert_eq!(again.message(), alone);
    drop((one, two));
    db.close()?;
    Ok(())
}
