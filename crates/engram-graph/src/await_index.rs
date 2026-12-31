//! `CALL db.awaitIndex(indexName, timeOutSeconds = 300)`, Neo4j 5's: it returns once the index is built, yields nothing,
//! and is refused with Neo4j's codes for a name no index has and where the time is up first.
//!
//! WHAT THERE IS TO WAIT FOR. An index declared here is one a statement may use at once, and what it is read from is
//! built by the first that asks. Two are worked at by another thread, and are waited for:
//!
//! - a full-text index a start left for after the server listens (`Graph::warm_fulltext_after_listening`), until its
//!   turn there has ended. One that wasn't built then, for want of room or since it was dropped, is as any other: its
//!   first question builds it;
//! - the index of a constraint whose population isn't marked yet.
//!
//! A WAIT SLEEPS ON AN ENGINE WORKER. It hears its statement's stop, and it is refused where half the workers wait
//! already ([`crate::waits::place`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use engram_cypher::stmt::ConstraintKind;
use engram_cypher::{Expr, Value};
use engram_observe::counted;

use crate::interp::{Row, eval_expr, whole_number};
use crate::schema::{IndexDef, SchemaRefusal, SchemaRefusalCode};
use crate::stmt_memory::process_ms;
use crate::{Graph, GraphError, RunError};

/// What it waits where it is told no time.
const UNLESS_GIVEN_SECONDS: i64 = 300;
/// How long it sleeps between two looks, at the index and at its own stop.
const LOOKS_EVERY_MS: u64 = 50;

/// The full-text indexes a start still owes, once the server listens.
#[derive(Default)]
pub(crate) struct OwedFulltext {
    owed: Mutex<Owed>,
    fewer: Condvar,
}

#[derive(Default)]
enum Owed {
    /// Every one that is declared: the pass that builds them has not begun.
    #[default]
    All,
    These(BTreeSet<String>),
}

impl OwedFulltext {
    fn now(&self, owed: Owed) {
        *self.owed.lock().unwrap_or_else(|e| e.into_inner()) = owed;
        self.fewer.notify_all();
    }

    fn owes(&self, name: &str) -> bool {
        match &*self.owed.lock().unwrap_or_else(|e| e.into_inner()) {
            Owed::All => true,
            Owed::These(names) => names.contains(name),
        }
    }

    /// Sleep for `ms`, or until fewer are owed.
    fn sleep(&self, ms: u64) {
        let owed = self.owed.lock().unwrap_or_else(|e| e.into_inner());
        drop(self.fewer.wait_timeout(owed, Duration::from_millis(ms)));
    }

    /// The pass that builds them has begun.
    pub(crate) fn pass(&self) -> Pass<'_> {
        Pass(self)
    }
}

/// The pass that builds what is owed. However it ends, nothing is owed after it.
pub(crate) struct Pass<'g>(&'g OwedFulltext);

impl Pass<'_> {
    /// Those named are left, and no other.
    pub(crate) fn left<'n>(&self, names: impl Iterator<Item = &'n String>) {
        self.0.now(Owed::These(names.cloned().collect()));
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        self.0.now(Owed::These(BTreeSet::new()));
    }
}

/// What a look at an index finds.
enum Look {
    Built,
    /// Another thread is at it, or will be.
    Awaited,
    /// None of that name that the session is shown.
    None,
}

fn refused(code: SchemaRefusalCode, message: String) -> RunError {
    RunError::Graph(GraphError::SchemaRefused(SchemaRefusal { code, message }))
}

/// The index `name` as it stands now, `def` its own row.
fn look(graph: &Graph, name: &str, def: Option<&IndexDef>) -> Result<Look, RunError> {
    match def {
        Some(IndexDef::Fulltext { .. }) => {
            let awaited = graph.fulltext_after_listening() && graph.owed_fulltext.owes(name);
            Ok(if awaited { Look::Awaited } else { Look::Built })
        }
        Some(_) => Ok(Look::Built),
        // A constraint's own, which `SHOW INDEXES` lists under its name.
        None => {
            let prepared = graph.constraint_builds.prepared();
            let its = graph.load_constraints_named()?.into_iter().find(|c| {
                c.name == name
                    && matches!(c.def.kind, ConstraintKind::Unique | ConstraintKind::NodeKey)
                    && crate::access::sees_constraint(&c.def)
                    && !prepared.contains(&c.name)
            });
            Ok(match its {
                None => Look::None,
                Some(c) if c.building => Look::Awaited,
                Some(_) => Look::Built,
            })
        }
    }
}

/// Wait for the index `name` for up to `seconds`. `held`: its definition as the session may see it, read anew.
fn wait(
    graph: &Graph,
    name: &str,
    seconds: i64,
    held: &dyn Fn() -> Result<Option<IndexDef>, RunError>,
) -> Result<(), RunError> {
    // Of none, and of less than none, there is a look and no wait.
    let for_ms = u64::try_from(seconds).unwrap_or(0).saturating_mul(1_000);
    let began = process_ms();
    let mut place = None;
    loop {
        crate::cancel::check()?;
        match look(graph, name, held()?.as_ref())? {
            Look::Built => return Ok(()),
            Look::None => return Err(refused(SchemaRefusalCode::IndexNotFound, format!("No such index '{name}'"))),
            Look::Awaited => {}
        }
        let left = for_ms.saturating_sub(process_ms().saturating_sub(began));
        if left == 0 {
            counted!("interp.awaitIndex ran out of its time");
            return Err(refused(
                SchemaRefusalCode::ProcedureTimedOut,
                format!("Index on '{name}' did not come online within {seconds} SECONDS"),
            ));
        }
        if place.is_none() {
            place = crate::waits::place();
            if place.is_none() {
                counted!("interp.awaitIndex was refused: half the workers wait");
                return Err(refused(
                    SchemaRefusalCode::ProcedureTimedOut,
                    format!(
                        "Index on '{name}' is not online yet, and half of the server's workers wait already: ask again"
                    ),
                ));
            }
            counted!("interp.awaitIndex waited for an index");
        }
        graph.owed_fulltext.sleep(left.min(LOOKS_EVERY_MS));
    }
}

/// The call, once a row; the rows go on as they came.
pub(crate) fn run(
    graph: &Graph,
    sig: &engram_proc::ProcedureSignature,
    args: &[Expr],
    rows: Vec<Row>,
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    let asks =
        |what: &str, got: &Value| RunError::Semantic(format!("{}: {what}, got {}", sig.display, got.type_name()));
    for row in &rows {
        let index = eval_expr(graph, &args[0], row, params)?;
        let Value::Str(name) = &index else {
            return Err(asks("the index's name must be a string", &index));
        };
        let seconds = match args.get(1) {
            None => UNLESS_GIVEN_SECONDS,
            Some(e) => {
                let given = eval_expr(graph, e, row, params)?;
                whole_number(&given)
                    .ok_or_else(|| asks("the time to wait must be a whole number of seconds", &given))?
            }
        };
        wait(graph, name, seconds, &|| crate::access::hold_call(graph, sig, &[&index]))?;
    }
    Ok(rows)
}
