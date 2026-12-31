//! A drop ends what stands on its graphs, once their keys are destroyed.
//!
//! The graphs are marked before the first key goes ([`engram_graph::going`]), so by the time
//! this is asked nothing new begins on them and nothing is published or sent. What runs is
//! stopped, open transactions are rolled back, and results nobody has read are let go of. The
//! statement that asked for the drop waits a bounded time for what runs to hear its stop, and
//! names by number alone what has not.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock, Weak};

use engram_bolt::{AdminRefusal, StatementRegistry};
use engram_cypher::{StatementCache, Value};
use engram_graph::QueryResult;
use engram_graph::going::What;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The longest a drop waits for what it stopped to end.
const WAIT_MS: u64 = 5_000;

/// How long it waits between two looks.
const LOOK_EVERY: std::time::Duration = std::time::Duration::from_millis(5);

/// The column a drop's answer has where something has not ended.
const STILL: &str = "still_ending";

thread_local! {
    /// What the administrative statement running on this thread dropped.
    static ENDED: RefCell<Vec<What>> = const { RefCell::new(Vec::new()) };
}

/// What a drop ends: the server's statements, transactions and results.
pub struct Ends {
    store: Store,
    /// What each worker keeps of the statements it parsed, their literals among them.
    texts: Arc<[Arc<StatementCache>]>,
    /// Set once the server has them: a drop gone on with at a start finds none.
    statements: OnceLock<Weak<StatementRegistry>>,
}

impl Ends {
    pub(crate) fn new(store: Store, texts: Arc<[Arc<StatementCache>]>) -> Ends {
        Ends { store, texts, statements: OnceLock::new() }
    }

    /// The server's statements are `statements`.
    pub(crate) fn over(&self, statements: &Arc<StatementRegistry>) {
        let _ = self.statements.set(Arc::downgrade(statements));
    }

    /// Let go of the texts the graph `(realm, ns)` was sent: one of its properties has just
    /// been encrypted, and a literal may be a value of it.
    pub(crate) fn let_go_of_texts(&self, realm: Realm, ns: Namespace) {
        for cache in self.texts.iter() {
            cache.let_go_of_scope((realm.0, ns.0));
        }
    }

    /// End what stands on `what`, whose keys are gone, without waiting for it: that is
    /// [`Ends::answered`]'s, once for all a statement drops.
    pub(crate) fn end(&self, what: What) {
        engram_cypher::regex::outdate_patterns();
        engram_cypher::regex::let_go_of_outdated_patterns();
        let Some(statements) = self.statements.get().and_then(Weak::upgrade) else {
            return;
        };
        let _ = statements.end_on(what);
        ENDED.with(|e| e.borrow_mut().push(what));
    }

    /// How many connections still have something ending on what was dropped, once it has all
    /// ended or the wait is over.
    fn left(&self, dropped: &[What]) -> usize {
        let Some(statements) = self.statements.get().and_then(Weak::upgrade) else {
            return 0;
        };
        let until = crate::mono_ms().saturating_add(WAIT_MS);
        loop {
            let left: usize = dropped.iter().map(|what| statements.end_on(*what)).sum();
            if left == 0 || crate::mono_ms() >= until {
                return left;
            }
            std::thread::sleep(LOOK_EVERY);
        }
    }

    /// The answer of an administrative statement, `answer`, with what it dropped and has not
    /// ended, if it dropped anything: statements, and backups, whose copy holds the graph's
    /// sealed rows until it is done.
    pub(crate) fn answered(
        ends: Option<&Ends>,
        answer: Result<QueryResult, AdminRefusal>,
    ) -> Result<QueryResult, AdminRefusal> {
        let dropped = once(ENDED.with(RefCell::take));
        let Some(ends) = ends.filter(|_| !dropped.is_empty()) else {
            return answer;
        };
        let Some(still) = still(ends.left(&dropped), ends.store.backup_holds()) else {
            return answer;
        };
        engram_observe::log_line!("[engram-server] a drop was answered with {still}");
        match answer {
            Ok(table) => Ok(with_a_column(table, &still)),
            Err(mut refused) => {
                refused.message.push_str(&format!(" ({still})"));
                Err(refused)
            }
        }
    }
}

/// `dropped` with each graph once, and none that goes with its realm: a connection that stands
/// on one is counted once.
fn once(mut dropped: Vec<What>) -> Vec<What> {
    let realms: Vec<What> = dropped.iter().copied().filter(|what| matches!(what, What::Realm(_))).collect();
    dropped.retain(|what| match what {
        What::Realm(_) => true,
        What::Graph(realm, ns) => !realms.iter().any(|whole| whole.holds((*realm, *ns))),
    });
    dropped.sort_unstable();
    dropped.dedup();
    dropped
}

/// What has not ended, by number alone; `None` where nothing is left.
fn still(statements: usize, backups: u64) -> Option<String> {
    let mut said = Vec::new();
    match statements {
        0 => {}
        1 => said.push("1 statement still ending".to_string()),
        n => said.push(format!("{n} statements still ending")),
    }
    match backups {
        0 => {}
        1 => said.push("1 backup still holds it".to_string()),
        n => said.push(format!("{n} backups still hold it")),
    }
    (!said.is_empty()).then(|| said.join("; "))
}

/// `table` with `still` in a column of its own; one row of it where the statement answers none.
fn with_a_column(mut table: QueryResult, still: &str) -> QueryResult {
    if table.rows.is_empty() {
        table.rows.push(vec![Value::Null; table.columns.len()]);
    }
    table.columns.push(STILL.to_string());
    for row in &mut table.rows {
        row.push(Value::Str(still.to_string()));
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graph_that_goes_with_its_realm_is_counted_once() {
        let graph = |realm, ns| What::Graph(Realm(realm), Namespace(ns));
        assert_eq!(
            once(vec![graph(8, 1), What::Realm(Realm(7)), graph(7, 1), graph(8, 1), graph(7, 2)]),
            vec![What::Realm(Realm(7)), graph(8, 1)]
        );
        assert_eq!(once(vec![graph(7, 2), graph(7, 1)]), vec![graph(7, 1), graph(7, 2)], "two graphs are two");
    }

    #[test]
    fn what_has_not_ended_is_named_by_number_alone() {
        assert_eq!(still(0, 0), None);
        assert_eq!(still(2, 0).as_deref(), Some("2 statements still ending"));
        assert_eq!(still(1, 1).as_deref(), Some("1 statement still ending; 1 backup still holds it"));
        let none = with_a_column(QueryResult { columns: Vec::new(), rows: Vec::new() }, "x");
        assert_eq!((none.columns, none.rows), (vec![STILL.to_string()], vec![vec![Value::Str("x".into())]]));
        let one = QueryResult { columns: vec!["realm".into()], rows: vec![vec![Value::Int(7)]] };
        assert_eq!(with_a_column(one, "x").rows, vec![vec![Value::Int(7), Value::Str("x".into())]]);
    }
}
