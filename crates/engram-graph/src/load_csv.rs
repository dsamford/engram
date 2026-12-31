//! `LOAD CSV`, which the parser makes a call of `engram.load.csv(url, options)`:
//! one row for each record of a file, read through the graph's
//! [`CsvSource`](crate::csv_source::CsvSource).
//!
//! WHAT A CALL IS HELD TO. The right to it (`IMPORT` on the graph) is asked by
//! the server before the statement runs, and so before a name is worked out. A
//! statement reads one file as one: opened again — by a second row, a batch
//! tried again, a run after a lost race — it is the file it was, or the
//! statement is refused. Every opening is told ([`take_imports`]), a refused
//! one too, for the audit trail: once for each file and way it ended, with how
//! often, so that a statement run again a thousand times is one line there. A row is charged to the statement before its
//! value is made. No fault here is one that `ON ERROR CONTINUE` goes on past: a
//! statement would try a thousand names and read off which are there.
//!
//! THE THREAD IS THE STATEMENT'S. The openings are kept by thread, as an
//! export's are, and a call runs on no other: the engine's helpers evaluate
//! expressions, and this call is in none (the parser refuses it in `EXISTS`,
//! `COUNT` and `COLLECT`). A body's rows and a batched CALL's batches run one
//! after another on the thread that runs the statement, `CONCURRENT` or not. A
//! call that finds itself elsewhere is refused, and not left off the record.
//!
//! A clause leaves its rows whole before the next begins, so a file's rows
//! stand in memory at once.

use std::cell::RefCell;
use std::collections::BTreeMap;

use engram_cypher::csv::{CsvHeaders, CsvReader, CsvStep, may_part_fields};
use engram_cypher::{EvalError, Expr, Truth, Value};
use engram_key::{Namespace, Realm};
use engram_observe::counted;

use crate::csv_source::{CsvIdentity, CsvRefusal, plain_name};
use crate::interp::{Row, eval_expr, held_check};
use crate::procbind::Binding;
use crate::{Graph, RunError};

/// The files one statement names at most, a name that is none counted as one: a
/// name may come from a row.
pub const FILES_MAX: usize = 1_000;

/// The bytes of a file read at once.
const PIECE: usize = 64 * 1024;

/// The openings of one file that ended one way, refused ones too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRecord {
    /// The graph's realm.
    pub realm: Realm,
    /// The graph's namespace.
    pub ns: Namespace,
    /// The file's name; empty where the statement gave none that is one, since
    /// what it gave is a client's text.
    pub file: String,
    /// Which file it was, where one was opened.
    pub identity: Option<CsvIdentity>,
    /// How often it was opened, or refused.
    pub openings: u64,
    /// How many bytes were read, all openings together, as the counts below.
    pub bytes: u64,
    /// How many records, its headers among them.
    pub records: u64,
    /// How many had more fields than the headers.
    pub left_out: u64,
    /// The line of the first of those, 0 where there is none.
    pub left_out_first: u64,
    /// How many headers are the same as one after them, which holds the field.
    pub same_headers: u64,
    /// How it ended, in words of this module's alone.
    pub ended: &'static str,
}

thread_local! {
    /// The openings of the statement running on this thread.
    static IMPORTS: RefCell<Vec<ImportRecord>> = const { RefCell::new(Vec::new()) };
}

/// The openings made on this thread since the last call, oldest first: what the
/// adapter puts on the audit trail after each statement. Taken before one too:
/// a statement's files are its own to have read.
pub fn take_imports() -> Vec<ImportRecord> {
    IMPORTS.with(|i| std::mem::take(&mut *i.borrow_mut()))
}

/// Tell an opening: with those of the file that ended as it did, if any.
fn tell(told: ImportRecord) {
    IMPORTS.with(|i| {
        let mut i = i.borrow_mut();
        let same = |r: &&mut ImportRecord| {
            r.realm == told.realm && r.ns == told.ns && r.file == told.file && r.ended == told.ended && r.identity == told.identity
        };
        match i.iter_mut().find(same) {
            None => i.push(told),
            Some(r) => {
                if r.left_out == 0 {
                    r.left_out_first = told.left_out_first;
                }
                for (of, more) in [
                    (&mut r.openings, told.openings),
                    (&mut r.bytes, told.bytes),
                    (&mut r.records, told.records),
                    (&mut r.left_out, told.left_out),
                ] {
                    *of = of.saturating_add(more);
                }
                // Of the file, and not of each reading of it.
                r.same_headers = r.same_headers.max(told.same_headers);
            }
        }
    });
}

/// Whether `file` is one more name than a statement may give.
fn one_too_many(realm: Realm, ns: Namespace, file: &str) -> bool {
    IMPORTS.with(|i| {
        let i = i.borrow();
        if i.len() < FILES_MAX {
            return false;
        }
        let names: std::collections::BTreeSet<_> = i.iter().map(|r| (r.realm.0, r.ns.0, r.file.as_str())).collect();
        names.len() >= FILES_MAX && !names.contains(&(realm.0, ns.0, file))
    })
}

/// The file this statement read under `name` of the graph `(realm, ns)` before.
fn read_before(realm: Realm, ns: Namespace, name: &str) -> Option<CsvIdentity> {
    IMPORTS.with(|i| {
        i.borrow().iter().filter(|r| r.realm == realm && r.ns == ns && r.file == name).find_map(|r| r.identity)
    })
}

/// How a call reads its file.
struct Options {
    headers: bool,
    delimiter: char,
}

impl Options {
    fn read(given: Option<Value>) -> Result<Options, RunError> {
        let mut out = Options { headers: false, delimiter: ',' };
        let map = match given {
            None | Some(Value::Null) => return Ok(out),
            Some(Value::Map(m)) => m,
            Some(other) => return Err(refused(format!("options must be a map, got {}", other.type_name()))),
        };
        for (key, value) in map {
            match (key.as_str(), value) {
                (_, Value::Null) => {}
                ("headers", Value::Bool(b)) => out.headers = b,
                ("fieldTerminator", Value::Str(s)) => {
                    let mut chars = s.chars();
                    match (chars.next(), chars.next()) {
                        (Some(c), None) if may_part_fields(c) => out.delimiter = c,
                        _ => {
                            return Err(refused(
                                "a FIELDTERMINATOR is one character, and not a quote, a backslash or a line's end".into(),
                            ));
                        }
                    }
                }
                ("headers" | "fieldTerminator", other) => {
                    return Err(refused(format!("option `{key}` can't be {}", other.type_name())));
                }
                _ => return Err(refused("its options are `headers` and `fieldTerminator`".into())),
            }
        }
        Ok(out)
    }
}

fn refused(why: String) -> RunError {
    RunError::Semantic(format!("LOAD CSV: {why}"))
}

/// The rows of one clause and what they are charged.
struct Made<'a> {
    graph: &'a Graph,
    params: &'a BTreeMap<String, Value>,
    bindings: &'a [Binding],
    where_: Option<&'a Expr>,
    wants_row: bool,
    wants_file: bool,
    rows: Vec<Row>,
    held: crate::stmt_memory::Charge,
    bytes: u64,
}

/// `engram.load.csv(url, options)` for each of `rows`.
pub(crate) fn run(
    graph: &Graph,
    args: &[Expr],
    bindings: &[Binding],
    where_: Option<&Expr>,
    rows: &[Row],
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    if crate::follower::in_replay() {
        counted!("interp.a replayed LOAD CSV was refused");
        return Err(RunError::Unsupported(
            "LOAD CSV in a follower's replay: the file is where the statement first ran".into(),
        ));
    }
    if !crate::interp::on_a_statements_own_thread() {
        return Err(RunError::Unsupported("LOAD CSV on a helper's thread".into()));
    }
    let Some(source) = graph.csv_source() else {
        return Err(RunError::Unsupported(
            "LOAD CSV here: the security configuration this database was opened with names no folder ([load_csv] dir)".into(),
        ));
    };
    let mut made = Made {
        graph,
        params,
        bindings,
        where_,
        wants_row: bindings.iter().any(|b| b.field == "row"),
        wants_file: bindings.iter().any(|b| b.field == "file"),
        rows: Vec::new(),
        held: crate::stmt_memory::Charge::new(),
        bytes: 0,
    };
    for row in rows {
        crate::cancel::check()?;
        let url = match eval_expr(graph, &args[0], row, params)? {
            Value::Str(s) => s,
            other => return Err(refused(format!("the file's URL must be a string, got {}", other.type_name()))),
        };
        let options = Options::read(args.get(1).map(|e| eval_expr(graph, e, row, params)).transpose()?)?;
        let file = plain_name(&url).unwrap_or_default();
        if one_too_many(graph.realm(), graph.namespace(), file) {
            return Err(refused(format!("one statement reads at most {FILES_MAX} files")));
        }
        let mut told = ImportRecord {
            realm: graph.realm(),
            ns: graph.namespace(),
            file: file.to_string(),
            identity: None,
            openings: 1,
            bytes: 0,
            records: 0,
            left_out: 0,
            left_out_first: 0,
            same_headers: 0,
            // What it is until it is something else: a stop, or a refusal of
            // the statement's own, in the middle of the file.
            ended: "stopped",
        };
        let read = made.of_file(&*source, &url, &options, row, &mut told);
        tell(told);
        read?;
    }
    Ok(made.rows)
}

impl Made<'_> {
    /// The rows of the file `url` for `row`. The file is closed as this ends.
    fn of_file(
        &mut self,
        source: &dyn crate::csv_source::CsvSource,
        url: &str,
        options: &Options,
        row: &Row,
        told: &mut ImportRecord,
    ) -> Result<(), RunError> {
        let before = read_before(told.realm, told.ns, &told.file);
        let mut file = source.open(told.realm, told.ns, url).map_err(|r| ended_by(r, told))?;
        let identity = file.identity();
        if before.is_some_and(|b| b != identity) {
            counted!("interp.a CSV file that changed under its statement was refused");
            told.ended = "refused: another file than the statement read before";
            return Err(refused("the file changed since this statement first read it: run it again".into()));
        }
        told.identity = Some(identity);
        counted!("interp.a CSV file was opened");
        let Some(mut reader) = CsvReader::new(options.delimiter) else {
            return Err(refused("no such FIELDTERMINATOR".into()));
        };
        // The row's shared values once, and not once a record.
        let of_row = crate::stmt_memory::row_bytes_shared_by_its_copies(row);
        let (mut headers, mut header_fields) = (None::<CsvHeaders>, 0usize);
        let mut buffer = vec![0u8; PIECE];
        loop {
            crate::cancel::check()?;
            let n = file.read(&mut buffer).map_err(|r| ended_by(r, told))?;
            told.bytes += n as u64;
            let mut piece = &buffer[..n];
            loop {
                let step = reader.read(&mut piece, n == 0).map_err(|fault| {
                    told.ended = "refused: a fault of its text";
                    refused(fault.to_string())
                })?;
                match step {
                    CsvStep::More => break,
                    CsvStep::End => {
                        told.ended = "read to its end";
                        return Ok(());
                    }
                    CsvStep::Record => {}
                }
                let record = reader.record();
                told.records += 1;
                if options.headers && headers.is_none() {
                    let of = CsvHeaders::of(record).map_err(|fault| {
                        told.ended = "refused: a fault of its text";
                        refused(fault.to_string())
                    })?;
                    header_fields = record.len();
                    told.same_headers = (header_fields - of.len()) as u64;
                    headers = Some(of);
                    continue;
                }
                let left_out = if headers.is_some() { record.len().saturating_sub(header_fields) } else { 0 };
                if left_out > 0 {
                    if told.left_out == 0 {
                        told.left_out_first = record.line();
                    }
                    told.left_out += 1;
                }
                // CHARGED BEFORE IT IS MADE: its text, its keys' text, and a
                // place for each of its fields.
                let (places, keys) = headers.as_ref().map_or((record.len(), 0), |h| (h.len(), h.text_bytes()));
                let place = std::mem::size_of::<(String, Value)>() * 2;
                let own = if self.wants_row { record.text_bytes() + keys + places * place } else { 0 }
                    + if self.wants_file { url.len() } else { 0 };
                let of_this = of_row + (own + place * self.bindings.len()) as u64;
                self.bytes = self.bytes.saturating_add(of_this);
                self.held.set(self.bytes.saturating_add(reader.held() as u64 + PIECE as u64))?;
                held_check(self.graph, &mut crate::stmt_memory::Charge::none(), self.rows.len() + 1, || 0)?;
                let mut r = row.clone();
                for b in self.bindings {
                    let value = match b.field.as_str() {
                        "row" => headers.as_ref().map_or_else(|| record.as_list(), |h| h.as_map(record)),
                        "line" => Value::Int(i64::try_from(told.records).unwrap_or(i64::MAX)),
                        // As it was written: where it lies on the server is not told.
                        "file" => Value::Str(url.to_string()),
                        "leftOut" => Value::Int(i64::try_from(left_out).unwrap_or(i64::MAX)),
                        _ => Value::Null,
                    };
                    r.insert(b.alias.clone(), value);
                }
                if let Some(w) = self.where_ {
                    if eval_expr(self.graph, w, &r, self.params)?.truth() != Some(Truth::True) {
                        self.bytes -= of_this;
                        continue;
                    }
                }
                self.rows.push(r);
            }
        }
    }
}

/// The statement's error for what a source refused, and its record's words.
fn ended_by(r: CsvRefusal, told: &mut ImportRecord) -> RunError {
    told.ended = match r {
        CsvRefusal::NotAName => "refused: no name of a file",
        CsvRefusal::NoFile => "refused: no such file to read",
        CsvRefusal::CutShort => "refused: cut short while it was read",
        CsvRefusal::Busy => "refused: too many files read at once",
    };
    match r {
        // The one a driver runs again.
        CsvRefusal::Busy => RunError::Eval(EvalError::Unavailable { name: "LOAD CSV".into(), detail: r.to_string() }),
        r => refused(r.to_string()),
    }
}
