#![allow(clippy::disallowed_methods)]
//! The helpers that read a batch of a seek's records read with the rights of the
//! statement's session (ledger L-2779).
//!
//! An encrypted property is opened by the session's column reader, and a hidden
//! node is left out by its scope: both stand on the statement's thread and are
//! handed to each helper by the executor `Graph::exec` gives. By the bare one, a
//! helper has neither. A session that may read the property would get it as
//! absent for the rows a helper read, and one that may not see a node would
//! get its row.
//!
//! The property is SEARCHABLE: the WHERE compares a value computed from it, which
//! a RANDOMIZED one answers to nobody. A session without the grant is refused by
//! name whatever names it, helpers or none.
//!
//! 64 rows and not 33: the first batch is of 16, and helpers join from 32 up.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, ScopedExec, Visibility, run_stmt, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

#[path = "support/morsel_exec.rs"]
mod morsel_exec;
use morsel_exec::TestExec;

/// Four workers, and how often they were called on.
struct Watched(TestExec, AtomicUsize);

impl ScopedExec for Watched {
    fn width(&self) -> usize {
        self.0.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.1.fetch_add(1, Relaxed);
        self.0.for_each(n, f);
    }
}

const RUNS: i64 = 1_600;

/// Every 25th run waits, 64 of them, and every fifth of those is `Hidden` too.
/// `secret` is encrypted.
fn runs() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    for src in [
        "CREATE INDEX run_status FOR (e:Run) ON (e.status)".to_string(),
        format!(
            "UNWIND range(0, {RUNS} - 1) AS i CREATE (:Run {{n: i, secret: i * 3, \
             status: CASE WHEN i % 25 = 0 THEN 'pending' ELSE 'done' END}})"
        ),
        "MATCH (e:Run) WHERE e.n % 125 = 0 SET e:Hidden".to_string(),
    ] {
        ask(&g, &grants(&[]), None, &src);
    }
    g.set_prop_column_budget(0);
    g
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() }
}

/// The rows, or the refusal.
fn asked(g: &Graph, may: &ColumnGrants, scope: Option<Arc<AccessScope>>, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    with_access(scope, || g.with_columns(may, || run_stmt(g, &stmt, BTreeMap::new())))
        .expect("keys")
        .0
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
}

fn ask(g: &Graph, may: &ColumnGrants, scope: Option<Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    asked(g, may, scope, src).unwrap_or_else(|e| panic!("run {src}: {e}"))
}

#[test]
fn a_helper_reads_what_its_statements_session_may_read() {
    let g = runs();
    let hidden = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Hidden".to_string()].into_iter().collect() },
        ..AccessScope::default()
    });
    let listed = "MATCH (e:Run) WHERE e.status = 'pending' RETURN e.n AS n, e.secret AS s";
    let judged = "MATCH (e:Run) WHERE e.status = 'pending' AND e.secret % 2 = 1 RETURN e.n AS n";
    let plain = "MATCH (e:Run) WHERE e.status = 'pending' RETURN e.n AS n";
    for (who, may, scope) in [
        ("with the grant", grants(&["secret"]), None),
        ("without it", grants(&[]), None),
        ("with the grant, not seeing every node", grants(&["secret"]), Some(&hidden)),
        ("with neither", grants(&[]), Some(&hidden)),
    ] {
        let reads = may.decrypt.contains("secret");
        let seen: Vec<i64> = (0..RUNS).filter(|i| i % 25 == 0 && (scope.is_none() || i % 125 != 0)).collect();
        let answered: &[&str] = if reads { &[listed, judged, plain] } else { &[plain] };
        for src in answered {
            g.set_exec(None);
            let alone = ask(&g, &may, scope.cloned(), src);
            let four = Arc::new(Watched(TestExec(4), AtomicUsize::new(0)));
            g.set_exec(Some(Arc::clone(&four) as Arc<dyn ScopedExec>));
            let helped = ask(&g, &may, scope.cloned(), src);
            assert_eq!(helped, alone, "{who}: helpers read with other rights than the statement's session: {src}");
            // The premise, where the session sees every node: for one that does not,
            // which road its statement takes is not this test's to say.
            assert!(scope.is_some() || four.1.load(Relaxed) > 0, "{who}: the premise: no helper read a record: {src}");
        }
        if !reads {
            // The executor is the last one still: refused with helpers at hand.
            for src in [listed, judged] {
                let refusal = asked(&g, &may, scope.cloned(), src).expect_err(src);
                assert!(refusal.contains("`secret`") && refusal.contains("DECRYPT"), "{who}: {src}: {refusal}");
            }
        }
        g.set_exec(None);
        let of = |i: &i64| vec![Value::Int(*i)];
        assert_eq!(ask(&g, &may, scope.cloned(), plain), seen.iter().map(of).collect::<Vec<_>>(), "{who}");
        if reads {
            let want: Vec<Vec<Value>> = seen.iter().map(|i| vec![Value::Int(*i), Value::Int(i * 3)]).collect();
            assert_eq!(ask(&g, &may, scope.cloned(), listed), want, "{who}");
            let odd: Vec<Vec<Value>> = seen.iter().filter(|i| *i % 2 == 1).map(of).collect();
            assert_eq!(ask(&g, &may, scope.cloned(), judged), odd, "{who}");
        }
    }
}
