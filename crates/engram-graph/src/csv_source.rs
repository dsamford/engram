//! Where `LOAD CSV` gets a file's bytes: a seam, as a file export's is
//! ([`crate::export::ExportSink`]). The engine opens no file. The server
//! installs a source over the folder its configuration names, an embedding
//! program may install its own, and an engine nobody gave one has none.

use std::sync::Arc;

use engram_key::{Namespace, Realm};

use crate::Graph;

/// Which file was opened, and as it was then: what tells whether a statement
/// that runs again finds the one it read before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvIdentity {
    /// The volume it is on.
    pub volume: u64,
    /// Its number there.
    pub index: u64,
    /// Its length in bytes.
    pub bytes: u64,
    /// When it was last changed, in nanoseconds since 1970.
    pub changed: i128,
}

/// Why a file is not opened or not read on. What a client is told: no path of
/// the server, and not which of several reasons it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvRefusal {
    /// What the statement names is no `file:///NAME` and no plain name.
    NotAName,
    /// There is no such file, or none that may be read.
    NoFile,
    /// It was cut short while it was read.
    CutShort,
    /// As many files are being read as the server reads at once.
    Busy,
}

impl std::fmt::Display for CsvRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CsvRefusal::NotAName => {
                "LOAD CSV reads 'file:///NAME', a file of this graph's CSV folder by its name alone: letters, digits, \
                 `.`, `-` and `_`, no folder and no other kind of URL"
            }
            CsvRefusal::NoFile => "there is no readable file of that name in this graph's CSV folder",
            CsvRefusal::CutShort => "the CSV file became shorter while it was read",
            CsvRefusal::Busy => "the server reads as many CSV files as it does at once: try again",
        })
    }
}

/// An open file, read from its start to the end it had as it was opened.
pub trait CsvFile {
    /// Which file it is.
    fn identity(&self) -> CsvIdentity;
    /// The next bytes of it, into `into`; how many, and 0 at its end.
    ///
    /// # Errors
    ///
    /// It can't be read on, or ends before the end it had.
    fn read(&mut self, into: &mut [u8]) -> Result<usize, CsvRefusal>;
}

/// Where the files are.
pub trait CsvSource: Send + Sync {
    /// Open the file `url` names for the graph of `realm` and `ns`, which are
    /// the statement's and never its text's.
    ///
    /// # Errors
    ///
    /// Nothing is opened.
    fn open(&self, realm: Realm, ns: Namespace, url: &str) -> Result<Box<dyn CsvFile>, CsvRefusal>;
}

/// Lines of the log a client could ask for as often as it likes: a line for each
/// kind in ten seconds, which says how many before it had none.
#[derive(Debug, Default)]
pub struct HeldLines(std::sync::Mutex<Vec<(&'static str, u64, u64)>>);

impl HeldLines {
    /// The milliseconds a kind has one line in.
    pub const EVERY_MS: u64 = 10_000;

    /// None said yet.
    #[must_use]
    pub const fn new() -> HeldLines {
        HeldLines(std::sync::Mutex::new(Vec::new()))
    }

    /// Whether one of `kind` has a line at `now_ms`: how many since the last
    /// had none. `now_ms` is by one clock at every call.
    pub fn has_a_line(&self, kind: &'static str, now_ms: u64) -> Option<u64> {
        let mut held = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match held.iter_mut().find(|(k, ..)| *k == kind) {
            None => {
                held.push((kind, now_ms, 0));
                Some(0)
            }
            Some((_, last, silent)) if now_ms.saturating_sub(*last) < Self::EVERY_MS => {
                *silent += 1;
                None
            }
            Some((_, last, silent)) => {
                *last = now_ms;
                Some(std::mem::take(silent))
            }
        }
    }
}

/// The name in `url`, which is `file:///NAME` or `NAME`; `None` for any other.
/// Nothing is decoded: a `%` is in no name.
#[must_use]
pub fn plain_name(url: &str) -> Option<&str> {
    const SCHEME: &str = "file:///";
    let name = match url.get(..SCHEME.len()) {
        Some(s) if s.eq_ignore_ascii_case(SCHEME) => &url[SCHEME.len()..],
        _ => url,
    };
    crate::export::is_plain_file_name(name).then_some(name)
}

impl Graph {
    /// Install (or, with `None`, remove) where this graph's `LOAD CSV` reads.
    pub fn set_csv_source(&self, source: Option<Arc<dyn CsvSource>>) {
        *self.csv_source.borrow_mut() = source;
    }

    pub(crate) fn csv_source(&self) -> Option<Arc<dyn CsvSource>> {
        self.csv_source.borrow().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::HeldLines;

    /// A kind has a line in ten seconds, and the next says how many had none.
    #[test]
    fn a_kind_has_a_line_in_ten_seconds() {
        let held = HeldLines::new();
        assert_eq!(held.has_a_line("a", 0), Some(0));
        for s in 0..10 {
            assert_eq!(held.has_a_line("a", s * 1_000), None, "a second line after {s} s");
        }
        assert_eq!(held.has_a_line("b", 5_000), Some(0), "one kind silenced another");
        assert_eq!(held.has_a_line("a", 10_000), Some(10));
        assert_eq!(held.has_a_line("a", 20_000), Some(0));
    }
}
