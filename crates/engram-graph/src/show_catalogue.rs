//! `SHOW FUNCTIONS` and `SHOW PROCEDURES`: what the engine has for a statement
//! to call, in Neo4j's columns.
//!
//! The procedures are the entries of [`engram_proc::CATALOG`], which a `CALL` is
//! dispatched by, and the functions those of [`engram_cypher::functions`] that
//! the evaluator answers to. Nothing here reads a graph, and nothing listed
//! says what one holds.
//!
//! # What a session is told
//!
//! The procedures it may call, and of no other that there is one. Two decide
//! that. Whoever runs the statement for a session that logged on names those its
//! rights let it call ([`with_callable`]). And the engine refuses some to any
//! statement held to a scope (`access::hold_procedure`, and the enforcer's row
//! rule), which [`the_scope_lets_call`] tells ahead of a call. A function needs no
//! right, so all of them are listed to every session.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_cypher::functions::{Function, listed};
use engram_proc::{CATALOG, ProcArg, ProcMode, ProcType, ProcedureSignature, PropertyReads, Scope};

use crate::GraphError;

type Listing = (Vec<String>, Vec<Vec<Value>>);

/// Procedures, each by its name in the catalogue.
type Names = Arc<BTreeSet<&'static str>>;

thread_local! {
    /// The procedures the running statement's session may call; `None` where
    /// nobody named them, and every one is its to call.
    static CALLABLE: RefCell<Option<Names>> = const { RefCell::new(None) };
}

/// Run `f` as a statement of a session that may call the procedures `names`,
/// each by its lower-case name in the catalogue. `None` names nothing: the
/// statement is told what one around it is, and one with none around it of all.
/// It is what `SHOW PROCEDURES` lists, and no call is held to it. What was named
/// before is put back however `f` ends.
pub fn with_callable<R>(names: Option<Arc<BTreeSet<&'static str>>>, f: impl FnOnce() -> R) -> R {
    if names.is_none() {
        return f();
    }
    struct Restore(Option<Names>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let around = self.0.take();
            CALLABLE.with(|c| *c.borrow_mut() = around);
        }
    }
    let _restore = Restore(CALLABLE.with(|c| c.replace(names)));
    f()
}

/// Whether the session's rights let it call the procedure `name`.
fn is_callable(name: &str) -> bool {
    CALLABLE.with(|c| c.borrow().as_ref().is_none_or(|names| names.contains(name)))
}

/// Whether the running statement may call `p`, so whether it is told of it.
fn may_be_called(p: &ProcedureSignature) -> bool {
    CALLABLE.with(|c| c.borrow().as_ref().is_none_or(|names| names.contains(p.name))) && the_scope_lets_call(p)
}

/// Whether the scopes the running statement is held to let it call `p` at all,
/// whatever it hands the call. A test holds this to what a call of each entry
/// is answered.
fn the_scope_lets_call(p: &ProcedureSignature) -> bool {
    let reads_all = crate::access::current().is_none();
    let writes_all = crate::access::current_write().is_none();
    match p.properties {
        PropertyReads::WholeGraph => reads_all && (writes_all || p.mode == ProcMode::Read),
        PropertyReads::Undeclared => reads_all && writes_all,
        // Held as it runs: as the statement it runs, or entity by entity.
        PropertyReads::InnerStatement(_) | PropertyReads::AsReturned => true,
        // Held as the clause it is read as, and a MERGE is refused to a
        // session that sees only some rows.
        PropertyReads::AsItsClause => !(p.name.starts_with("apoc.merge.") && crate::access::rows_restricted_now()),
        // What any other answers no pattern bound, unless it is of no graph.
        PropertyReads::NoProperty
        | PropertyReads::ConfigKeys(_)
        | PropertyReads::IndexArg(_)
        | PropertyReads::CachedResult
        | PropertyReads::PropertyNames
        | PropertyReads::PropertyArg(_)
        | PropertyReads::NamedIndexes => p.scope == Scope::Server || !crate::access::rows_restricted_now(),
    }
}

/// The listing `subject` names, every column of it, and of the functions those
/// `kind` names; `None` for another subject. `unread`: something followed that
/// is no tail of a `SHOW`.
pub(crate) fn list(subject: &str, kind: Option<&str>, unread: bool) -> Option<Result<Listing, GraphError>> {
    let listing: fn(Option<&str>) -> Listing = match subject {
        "FUNCTIONS" => functions,
        "PROCEDURES" => |_| procedures(),
        _ => return None,
    };
    if unread {
        return Some(Err(GraphError::SchemaConflict(format!(
            "SHOW {subject} is followed by what is no YIELD, WHERE or RETURN of its columns"
        ))));
    }
    Some(Ok(listing(kind)))
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn columns(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_string()).collect()
}

/// One argument or result, as Neo4j describes it: `name :: TYPE` beside its two
/// parts. An argument a call may leave out stands in brackets.
fn described(name: &str, ty: &str, optional: bool) -> Value {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), text(name));
    m.insert("type".to_string(), text(ty));
    m.insert("description".to_string(), Value::Str(written(name, ty, optional)));
    m.insert("isDeprecated".to_string(), Value::Bool(false));
    Value::Map(m)
}

fn written(name: &str, ty: &str, optional: bool) -> String {
    if optional { format!("[{name} :: {ty}]") } else { format!("{name} :: {ty}") }
}

fn functions(kind: Option<&str>) -> Listing {
    let row = |f: &Function| {
        let arguments: Vec<Value> = f.arguments().iter().map(|a| described(a.name, a.ty, a.optional)).collect();
        vec![
            text(f.name()),
            text(f.category),
            text(f.description),
            text(f.signature),
            Value::Bool(true),
            Value::List(arguments.into()),
            text(f.returns()),
            Value::Bool(f.aggregates()),
            // Any role calls any function, and none raises its caller's rights.
            Value::Null,
            Value::Null,
            Value::Bool(false),
            Value::Null,
        ]
    };
    // Every function is built in: there is no way to add one.
    // The one that does what a procedure does is told of as the procedure is.
    let told = |f: &&Function| f.name() != "ai.text.embed" || is_callable("ai.text.embedbatch");
    let rows = if kind == Some("USER DEFINED") {
        Vec::new()
    } else {
        listed().into_iter().filter(told).map(row).collect()
    };
    let names = columns(&[
        "name",
        "category",
        "description",
        "signature",
        "isBuiltIn",
        "argumentDescription",
        "returnDescription",
        "aggregating",
        "rolesExecution",
        "rolesBoostedExecution",
        "isDeprecated",
        "deprecatedBy",
    ]);
    (names, rows)
}

/// A catalogue type as Cypher writes it.
fn type_name(ty: ProcType) -> &'static str {
    match ty {
        ProcType::Any => "ANY",
        ProcType::Int => "INTEGER",
        ProcType::Float => "FLOAT",
        ProcType::Str => "STRING",
        ProcType::Bool => "BOOLEAN",
        ProcType::List => "LIST<ANY>",
        ProcType::Map => "MAP",
        ProcType::Node => "NODE",
        ProcType::Rel => "RELATIONSHIP",
        ProcType::Path => "PATH",
    }
}

fn mode_name(mode: ProcMode) -> &'static str {
    match mode {
        ProcMode::Read => "READ",
        ProcMode::Write => "WRITE",
        ProcMode::SchemaWrite => "SCHEMA",
        ProcMode::Dbms => "DBMS",
    }
}

fn signature(p: &ProcedureSignature) -> String {
    let takes: Vec<String> = p.args.iter().map(|a: &ProcArg| written(a.name, type_name(a.ty), a.optional)).collect();
    let gives: Vec<String> = p.outputs.iter().map(|c| written(c.name, type_name(c.ty), false)).collect();
    format!("{}({}) :: ({})", p.display, takes.join(", "), gives.join(", "))
}

fn procedures() -> Listing {
    let row = |p: &ProcedureSignature| {
        let takes: Vec<Value> = p.args.iter().map(|a| described(a.name, type_name(a.ty), a.optional)).collect();
        let gives: Vec<Value> = p.outputs.iter().map(|c| described(c.name, type_name(c.ty), false)).collect();
        // One that acts on the whole server is its administrator's.
        let server = p.scope == Scope::Server;
        vec![
            text(p.display),
            text(p.description),
            text(mode_name(p.mode)),
            Value::Bool(server),
            Value::Str(signature(p)),
            Value::List(takes.into()),
            Value::List(gives.into()),
            Value::Bool(server),
            Value::Null,
            Value::Null,
            Value::Bool(false),
            Value::Null,
            Value::Map(BTreeMap::from([("deprecated".to_string(), Value::Bool(false))])),
        ]
    };
    let names = columns(&[
        "name",
        "description",
        "mode",
        "worksOnSystem",
        "signature",
        "argumentDescription",
        "returnDescription",
        "admin",
        "rolesExecution",
        "rolesBoostedExecution",
        "isDeprecated",
        "deprecatedBy",
        "option",
    ]);
    (names, CATALOG.iter().filter(|p| may_be_called(p)).map(row).collect())
}
