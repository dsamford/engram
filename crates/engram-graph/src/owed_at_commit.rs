//! Required properties, asked at the commit.
//!
//! A write that leaves its node or relationship short of a property a `NOT
//! NULL` or a key constraint requires is not refused where it is made: the
//! next statement of its transaction, or the next item of its `SET`, may give
//! the property, take the label away or delete the entity. The write NOTES
//! the entity in its transaction ([`Graph::enforce_or_owe`]), and the commit
//! asks every noted one again, as the transaction leaves it
//! ([`Graph::settle_what_is_owed`]), before anything is published. One that
//! still lacks the property refuses the commit, and nothing of the
//! transaction stands. A property of a type its constraint does not allow
//! (`property_types`) is noted and asked the same way, wherever this module
//! says required.
//!
//! THE RULE IT STANDS ON: whoever breaks a rule last is noted at that very
//! write, by the question every write was asked before. An entity noted for
//! nothing costs one look at the commit; one not noted is a rule silently
//! broken. So the set holds the entity and nothing of why, and nothing is
//! ever taken out of it.
//!
//! What is NOT deferred:
//!
//! * uniqueness, a key's too: asked at each write whose tuple is complete;
//! * a write with no transaction installed (a create through the engine's own
//!   API, a bulk load): there is no commit to wait for, and it is refused at
//!   once;
//! * the build of a constraint, which asks `Graph::enforce_one` itself: put
//!   off to the commit of its batch, a misfit would come back without the
//!   words that say an existing entity breaks the rule.
//!
//! A commit runs under no session's scope, so which rule a refusal may name
//! is decided by the scopes the writes were noted under ([`Owed::refusal`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_cypher::stmt::ConstraintKind;
use engram_observe::counted;
use engram_store::{Record, Transaction};

use crate::access::{self, AccessScope, Visibility};
use crate::property_types::{self, wrong_type};
use crate::schema::{ConstraintDef, LoadedConstraint, required_missing};
use crate::{
    FIRST_USER_TOKEN, Graph, GraphError, GraphTxn, P_LABELS, TXN_TOUCHED, columns, decode_label_set, decode_stored,
    rel_type_token, undecodable,
};

/// What one noted entity is charged: its place in the set, with the tree's
/// share.
const NOTED_BYTES: u64 = 48;

/// The scopes a transaction's notes are kept under, each once. Past it none
/// is told apart, and a refusal names nothing.
const SCOPES_KEPT: usize = 8;

/// The noted entities looked at between two looks at the stop.
const LOOKS_PER_STOP: usize = 1_024;

/// What a transaction owes its commit: the entities a write of it left short
/// of a required property.
#[derive(Default)]
pub(crate) struct Owed {
    /// Each noted entity: whether it is a relationship, and its id.
    noted: BTreeSet<(bool, u64)>,
    /// The rules the last note was made under. A declaration or a drop that
    /// commits between two of a transaction's writes refuses its commit as a
    /// conflict (`Graph::constraints_snapshot`), so one list answers for all.
    rules: Option<Arc<Vec<LoadedConstraint>>>,
    /// The scopes the notes were made under, `None` one that restricts
    /// nothing.
    scopes: Vec<Option<Arc<AccessScope>>>,
}

impl Owed {
    fn note(&mut self, rules: &Arc<Vec<LoadedConstraint>>, is_rel: bool, id: u64) {
        if self.rules.as_ref().is_none_or(|kept| !Arc::ptr_eq(kept, rules)) {
            self.rules = Some(Arc::clone(rules));
        }
        let scope = access::current();
        if !self.scopes.contains(&scope) {
            if self.scopes.len() < SCOPES_KEPT {
                self.scopes.push(scope);
            } else {
                // Too many to keep: one that sees nothing stands for all.
                self.scopes = vec![Some(Arc::new(sees_nothing()))];
            }
        }
        self.noted.insert((is_rel, id));
    }

    /// What it holds in memory, in bytes.
    pub(crate) fn held_bytes(&self) -> u64 {
        self.noted.len() as u64 * NOTED_BYTES
    }

    /// The refusal of a commit that would break `def`. It names the rule only
    /// where EVERY scope an entity was noted under is shown it by `SHOW
    /// CONSTRAINTS`: the entity's writer may be any of them, and the commit
    /// itself runs under none, which would see everything.
    fn refusal(&self, def: &ConstraintDef) -> GraphError {
        let blind = self.scopes.iter().find(|s| !access::with_access((*s).clone(), || access::sees_constraint(def)));
        if def.kind == ConstraintKind::Typed {
            return access::with_access(blind.cloned().flatten(), || wrong_type(def));
        }
        access::with_access(blind.cloned().flatten(), || required_missing(def))
    }
}

/// A scope that is shown no label and no type, and so no constraint.
fn sees_nothing() -> AccessScope {
    let none = || Visibility { only: Some(BTreeSet::new()), hidden: BTreeSet::new() };
    AccessScope { labels: none(), types: none(), denied_props: BTreeSet::new() }
}

/// What the transaction installed on this thread owes its commit, in bytes:
/// counted with what it buffers, where a write of it is handed to the store.
pub(crate) fn held_here() -> u64 {
    TXN_TOUCHED.with(|t| t.try_borrow().ok().and_then(|t| t.as_ref().map(|t| t.owed.held_bytes())).unwrap_or(0))
}

/// Whether the commit asks an entity about `def`: it requires its properties,
/// or a type of its property.
fn asked_at_commit(def: &ConstraintDef) -> bool {
    match def.kind {
        ConstraintKind::NotNull | ConstraintKind::NodeKey | ConstraintKind::Typed => true,
        ConstraintKind::Unique => false,
    }
}

/// Whether an entity of `def`'s population holding `props` breaks what the
/// commit asks of it: it lacks a property `def` requires, or holds one of a
/// type `def` does not allow.
fn breaks(def: &ConstraintDef, props: &BTreeMap<String, Value>) -> bool {
    match def.kind {
        ConstraintKind::NotNull | ConstraintKind::NodeKey => {
            def.props.iter().any(|p| props.get(p).is_none_or(|v| matches!(v, Value::Null)))
        }
        ConstraintKind::Typed => property_types::broken_by(def, props),
        ConstraintKind::Unique => false,
    }
}

impl Graph {
    /// Hold a write that leaves `owner` with `props` to the constraint `c` of
    /// `rules`: a required property it lacks is noted for the transaction's
    /// commit, or refused at once where no transaction is installed, and
    /// everything else is asked now (`Graph::enforce_one`). A key's tuple
    /// that is not complete is no other's, so nothing more is asked of it
    /// until the write that completes it.
    pub(crate) fn enforce_or_owe(
        &self,
        rules: &Arc<Vec<LoadedConstraint>>,
        c: &LoadedConstraint,
        owner: u64,
        is_rel: bool,
        props: &BTreeMap<String, Value>,
    ) -> Result<(), GraphError> {
        if breaks(&c.def, props) && self.owe(rules, is_rel, owner) {
            return Ok(());
        }
        self.enforce_one(c, owner, is_rel, props)
    }

    /// Note an entity for the commit of the transaction installed on this
    /// thread: whether there is one.
    fn owe(&self, rules: &Arc<Vec<LoadedConstraint>>, is_rel: bool, id: u64) -> bool {
        let noted = self.in_txn()
            && TXN_TOUCHED.with(|t| match t.borrow_mut().as_mut() {
                Some(touched) => {
                    touched.owed.note(rules, is_rel, id);
                    true
                }
                None => false,
            });
        if noted {
            counted!("graph.a write short of a required property was noted for its commit");
        }
        noted
    }

    /// Ask every entity `txn` noted again, as `txn` leaves it: an error is the
    /// commit's, and nothing of the transaction is to be published. One
    /// deleted, or no longer of the rule's label, owes nothing. Asked of the
    /// transaction's own writes alone, so nothing is registered for the
    /// commit that its writes did not.
    pub(crate) fn settle_what_is_owed(&self, txn: &GraphTxn) -> Result<(), GraphError> {
        let owed = &txn.touched.owed;
        let Some(rules) = owed.rules.as_ref() else {
            return Ok(());
        };
        let settled = self.look_at_the_noted(&txn.inner, owed, rules);
        // A row the thread's key view does not admit reads as deleted, which
        // owes nothing: nothing is decided across a refused read.
        if let Some(e) = crate::statement_view::view_refusal() {
            counted!("graph.a commit was refused: what it owed could not be read");
            return Err(GraphError::Store(e));
        }
        settled
    }

    fn look_at_the_noted(
        &self,
        writes: &Transaction,
        owed: &Owed,
        rules: &[LoadedConstraint],
    ) -> Result<(), GraphError> {
        for (n, &(is_rel, id)) in owed.noted.iter().enumerate() {
            if n % LOOKS_PER_STOP == LOOKS_PER_STOP - 1 && crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            let (prefix, body) = (if is_rel { &self.rels } else { &self.nodes }, id.to_be_bytes());
            let lent = writes.peek_with(prefix, &body, |row| match row {
                Some(row) => self.rule_broken_by(rules, is_rel, row),
                None => Ok(None),
            });
            let broken = match lent {
                Some(broken) => broken?,
                // Not lent: not written by the transaction, whose write failed
                // after it was noted and left nothing; or a row it holds
                // sealed, whose bytes are no record and refuse the commit.
                None => match writes.peek(prefix, &body) {
                    Some(Some(row)) => self.rule_broken_by(rules, is_rel, &row)?,
                    _ => None,
                },
            };
            if let Some(def) = broken {
                counted!("graph.a commit was refused: an entity it wrote lacks a required property");
                return Err(owed.refusal(def));
            }
        }
        Ok(())
    }

    /// The first of `rules`, in the catalogue's order, that the entity whose
    /// record is `row` breaks. Only the properties a rule of its labels
    /// names are decoded; an encrypted one is never opened, and breaks the
    /// rule whichever it is (none is declared over one): it counts as missing,
    /// and as of no type a rule allows.
    fn rule_broken_by<'r>(
        &self,
        rules: &'r [LoadedConstraint],
        is_rel: bool,
        row: &[u8],
    ) -> Result<Option<&'r ConstraintDef>, GraphError> {
        let rec = Record::decode(row).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
        let names = if is_rel {
            vec![self.token_name("typ:", rel_type_token(&rec)?)?]
        } else {
            decode_label_set(rec.get(P_LABELS))?
                .into_iter()
                .map(|t| self.token_name("lbl:", t))
                .collect::<Result<Vec<String>, GraphError>>()?
        };
        let asked: Vec<&'r ConstraintDef> = rules
            .iter()
            .map(|c| &c.def)
            .filter(|d| asked_at_commit(d) && d.on_relationships == is_rel && names.contains(&d.label))
            .collect();
        if asked.is_empty() {
            return Ok(None);
        }
        let mut held = BTreeMap::new();
        for (pid, tagged) in rec.iter() {
            if pid.0 < FIRST_USER_TOKEN {
                continue;
            }
            let name = self.token_name("prop:", pid.0)?;
            if columns::is_encrypted(tagged) {
                let over_it = |d: &&ConstraintDef| d.kind == ConstraintKind::Typed && d.props.contains(&name);
                if let Some(typed) = asked.iter().copied().find(over_it) {
                    return Ok(Some(typed));
                }
                continue;
            }
            if asked.iter().any(|d| d.props.contains(&name)) {
                let value = decode_stored(tagged).map_err(|why| undecodable(&name, why))?;
                held.insert(name, value);
            }
        }
        Ok(asked.into_iter().find(|d| breaks(d, &held)))
    }
}
