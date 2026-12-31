//! `linenumber()` and `file()`: the record LOAD CSV read last for the row they stand in, and its file.
//!
//! A row carries both under names no statement can write, which the LOAD CSV gives where one of the two is asked for
//! after it, and each WITH passes on. They are gone where rows are: a WITH that gathers, or is DISTINCT, makes rows of
//! its own, which no record is behind. One asked for there is refused, and says to name it before. Where no LOAD CSV
//! stands before it, each is null, as in Neo4j.
//!
//! `file()` is the file's name as the statement wrote it. Where the file lies on the server is not told.

use super::LOAD_CSV;
use super::gql::aggregate_in;
use crate::ast::Expr;
use crate::parser::{ParseError, Parser};
use crate::stmt::{Clause, ProjItem, SingleQuery};

/// What `linenumber()` and `file()` stand for where the parser is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CsvPlace {
    /// No LOAD CSV stands before it.
    #[default]
    None,
    /// The record of the LOAD CSV of this number.
    Of(u32),
    /// The same, in the body of an EXISTS, a COUNT or a COLLECT, whose first
    /// WITH passes nothing on of the row around it.
    Around(u32),
    /// Rows no record is behind any more, or a CALL's body, which has none of its own.
    Lost,
}

/// The field of `engram.load.csv` each function reads.
const FIELDS: [(&str, &str); 2] = [("linenumber", "line"), ("file", "file")];

/// Whether `name`, in lower case, is one of the two.
pub(crate) fn is_of_the_csv_record(name: &str) -> bool {
    FIELDS.iter().any(|(f, _)| *f == name)
}

fn carried(field: &str, n: u32) -> String {
    format!("\u{0}csv {field} {n}")
}

fn is_carried(name: &str) -> bool {
    name.starts_with("\u{0}csv ")
}

/// `told`, a plan's words, with what a row carries for the two shown as the functions they were written as.
#[must_use]
pub fn csv_functions_as_written(told: String) -> String {
    if !told.contains("\u{0}csv ") {
        return told;
    }
    let mut out = String::with_capacity(told.len());
    let mut rest = told.as_str();
    while let Some(at) = rest.find("\u{0}csv ") {
        out.push_str(&rest[..at]);
        rest = &rest[at + "\u{0}csv ".len()..];
        let Some((name, field)) = FIELDS.iter().find(|(_, f)| rest.starts_with(f)) else {
            continue;
        };
        out.push_str(name);
        out.push_str("()");
        rest = rest[field.len()..].trim_start_matches(' ').trim_start_matches(|c: char| c.is_ascii_digit());
    }
    out.push_str(rest);
    out
}

/// Whether rows after `c` are no longer those before it.
fn makes_rows_of_its_own(c: &Clause) -> bool {
    match c {
        Clause::With { proj, .. } => proj.distinct || proj.items.iter().any(|it| aggregate_in(&it.expr).is_some()),
        _ => false,
    }
}

impl Parser<'_> {
    /// `name()` as the value the row carries, where it is one of the two.
    pub(crate) fn of_the_csv_record(&mut self, name: &str) -> Result<Option<Expr>, ParseError> {
        let Some((_, field)) = FIELDS.iter().find(|(f, _)| *f == name) else {
            return Ok(None);
        };
        match self.csv_place {
            CsvPlace::None => Ok(Some(Expr::Null)),
            CsvPlace::Of(n) | CsvPlace::Around(n) => {
                let var = carried(field, n);
                self.csv_asked.insert(var.clone());
                Ok(Some(Expr::Var(var)))
            }
            CsvPlace::Lost => self.refuse(
                "linenumber() and file() where a row is still one LOAD CSV read (after a WITH that gathers or is \
                 DISTINCT, and in a CALL's body, it is not): name them before, WITH row, linenumber() AS line",
            ),
        }
    }

    /// The names a LOAD CSV gives the two under, past its row.
    pub(super) fn csv_yields(&mut self) -> Vec<(String, Option<String>)> {
        self.csv_read += 1;
        self.csv_place = CsvPlace::Of(self.csv_read);
        FIELDS.iter().map(|(_, field)| (field.to_string(), Some(carried(field, self.csv_read)))).collect()
    }

    /// What the two stand for after `clause`.
    pub(super) fn csv_after(&mut self, clause: &Clause) {
        self.csv_place = match self.csv_place {
            CsvPlace::Of(_) if makes_rows_of_its_own(clause) => CsvPlace::Lost,
            CsvPlace::Around(_) if matches!(clause, Clause::With { .. }) => CsvPlace::Lost,
            place => place,
        };
    }

    /// `q`, read to its end: what was asked for of a record is carried by every WITH after it, and what was not is not
    /// read at all.
    pub(super) fn carry_the_csv_record(&self, q: &mut SingleQuery) {
        let mut carries: Vec<String> = Vec::new();
        for c in &mut q.clauses {
            let ends = makes_rows_of_its_own(c);
            match c {
                Clause::CallProcedure { name, yields, .. } if name == LOAD_CSV => {
                    yields.retain(|(_, alias)| match alias {
                        Some(a) if is_carried(a) => self.csv_asked.contains(a),
                        _ => true,
                    });
                    carries.extend(yields.iter().filter_map(|(_, a)| a.clone()).filter(|a| is_carried(a)));
                }
                Clause::With { .. } if ends => carries.clear(),
                Clause::With { proj, .. } => {
                    let carried = |v: &String| ProjItem { expr: Expr::Var(v.clone()), alias: Some(v.clone()), text: None };
                    proj.items.extend(carries.iter().map(carried));
                }
                _ => {}
            }
        }
    }
}
