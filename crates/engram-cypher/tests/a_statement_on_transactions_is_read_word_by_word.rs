//! `SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS`: what is read of each, what
//! is refused, and which of them a server may answer beside its workers.

use engram_cypher::{SchemaCmd, Stmt, TransactionIds, TransactionsCmd, asks_of_transactions_alone, parse_any, parse_statement};

fn read(q: &str) -> TransactionsCmd {
    match parse_any(q) {
        Ok(Stmt::Schema(SchemaCmd::Transactions(cmd))) => *cmd,
        other => panic!("`{q}` is no statement on transactions: {other:?}"),
    }
}

fn written(ids: &[&str]) -> Option<TransactionIds> {
    Some(TransactionIds::Written(ids.iter().map(|id| (*id).to_string()).collect()))
}

#[test]
fn each_form_says_which_transactions_it_is_on() {
    for (q, terminate, ids, yields, tail) in [
        ("SHOW TRANSACTIONS", false, None, false, false),
        ("show transaction;", false, None, false, false),
        ("SHOW TRANSACTIONS 'a-transaction-1', \"a-transaction-2\"", false, written(&["a-transaction-1", "a-transaction-2"]), false, false),
        ("SHOW TRANSACTIONS ['a-transaction-1'] YIELD *", false, written(&["a-transaction-1"]), true, true),
        ("SHOW TRANSACTIONS $ids WHERE status = 'Running'", false, Some(TransactionIds::Param("ids".into())), false, true),
        ("SHOW TRANSACTIONS YIELD transactionId AS id, elapsedTime ORDER BY elapsedTime DESC LIMIT 3 RETURN id", false, None, true, true),
        ("TERMINATE TRANSACTION 'a-transaction-1'", true, written(&["a-transaction-1"]), false, false),
        ("terminate transactions $ids YIELD message", true, Some(TransactionIds::Param("ids".into())), true, true),
    ] {
        let cmd = read(q);
        assert_eq!((cmd.terminate, cmd.ids, cmd.yields, cmd.then.is_some()), (terminate, ids, yields, tail), "`{q}` was read otherwise");
    }
}

#[test]
fn what_is_neither_is_refused() {
    for q in [
        "TERMINATE TRANSACTIONS",
        "TERMINATE TRANSACTIONS YIELD message",
        "TERMINATE TRANSACTIONS 'a-transaction-1' WHERE message = 'x'",
        "TERMINATE TRANSACTIONS 7",
        "SHOW TRANSACTIONS 'a' + 'b'",
        "SHOW TRANSACTIONS YIELD transactionId MATCH (n) RETURN n",
        "SHOW TRANSACTIONS WHERE EXISTS { (n:Crate) }",
        "SHOW TRANSACTIONS TERMINATE",
    ] {
        assert!(parse_any(q).is_err(), "`{q}` was read as a statement");
    }
    // Neither rides inside a query.
    for q in ["TERMINATE TRANSACTIONS 'a'", "CALL { SHOW TRANSACTIONS } RETURN 1 AS one"] {
        assert!(parse_statement(q).is_err(), "`{q}` was read as a query");
    }
}

#[test]
fn only_one_that_ends_as_soon_as_it_has_looked_is_answered_beside_the_workers() {
    for q in [
        "SHOW TRANSACTIONS",
        "  show transactions YIELD *",
        "SHOW TRANSACTIONS YIELD username, currentQuery WHERE username = 'ada' AND currentQuery CONTAINS 'Crate' RETURN currentQuery",
        "SHOW TRANSACTIONS YIELD transactionId WHERE transactionId IN ['a', 'b']",
        "TERMINATE TRANSACTIONS $ids",
        "TERMINATE TRANSACTIONS 'a', 'b';",
    ] {
        assert!(asks_of_transactions_alone(q), "`{q}` waits for a worker");
    }
    let long = format!("SHOW TRANSACTIONS WHERE username = '{}'", "x".repeat(5_000));
    for q in [
        "MATCH (n) RETURN n",
        "SHOW INDEXES",
        "SHOW TRANSACTIONS YIELD username UNWIND [1, 2] AS i RETURN i",
        "SHOW TRANSACTIONS YIELD username RETURN range(1, 1000000000)",
        "SHOW TRANSACTIONS YIELD username AS u WITH u + u AS u RETURN u",
        "SHOW TRANSACTIONS YIELD username WHERE username IN $everybody",
        "SHOW TRANSACTIONS YIELD username RETURN [x IN [1, 2] WHERE x > 1] AS l",
        long.as_str(),
    ] {
        assert!(!asks_of_transactions_alone(q), "`{q}` may run long and is answered beside the workers");
    }
}
