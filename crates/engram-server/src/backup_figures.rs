//! What a paged backup's manifest says of it: `engram-server verify-backup DIR.. --figures`.
//!
//! THE MANIFEST ALONE IS READ, and no key: not a segment, not the log, not the manifest's own
//! MAC. So it answers for many backups at once, however large, and proves nothing of any of
//! them: whoever can write a manifest can have written this one. Each line says so.
//! [`crate::paged_backup::verify_paged_backup`] is what verifies one.
//!
//! What it does tell is whether the log is all there by the manifest's own figures. A backup
//! holds every record from its log's first up to the head it was cut at; where the records it
//! counts end before that head, the difference is missing from it.

use std::fmt;
use std::io::Write;
use std::path::Path;

use crate::paged_backup::{INCOMPLETE, MANIFEST, read_manifest};

/// The exit code where every backup asked about is there and its log whole up to its head.
pub const WHOLE: i32 = 0;
/// One at least has no figures: stopped before its end, or no paged backup.
pub const NO_FIGURES: i32 = 1;
/// One at least lacks records below its head, whatever the others say.
pub const RECORDS_MISSING: i32 = 3;

/// A paged backup's figures, as its manifest gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figures {
    /// When the manifest's file was last written, in Unix milliseconds: as the backup ended,
    /// or as it was copied by what keeps no dates.
    pub dated_ms: Option<u64>,
    /// The segment files.
    pub segments: usize,
    /// What they hold together, in bytes.
    pub segment_bytes: u64,
    /// The sequence the log starts at.
    pub wal_first_seq: u64,
    /// The records it holds.
    pub wal_entries: u64,
    /// The head the backup was cut at: every record below it belongs to it.
    pub head_seq: u64,
    /// The newest commit it holds everything up to.
    pub whole_to: u64,
    /// The records below the head that it doesn't hold.
    pub missing: u64,
}

/// The figures of the paged backup in `backup`, or why there are none.
pub fn figures_of(backup: &Path) -> Result<Figures, String> {
    if !backup.is_dir() {
        return Err("no directory is there, and a paged backup is one".to_string());
    }
    if backup.join(INCOMPLETE).exists() {
        return Err(format!("it holds {INCOMPLETE}: it was stopped before its end, or is being written now"));
    }
    let at = backup.join(MANIFEST);
    if !at.exists() {
        return Err(format!("it holds no {MANIFEST}: it is no paged backup"));
    }
    let m = read_manifest(backup).map_err(|e| e.to_string())?;
    let ends = m.wal_first_seq.checked_add(m.wal_entries).filter(|ends| *ends <= m.head_seq);
    let last = m.wal_entries.checked_sub(1).and_then(|n| m.wal_first_seq.checked_add(n));
    let Some(ends) = ends.filter(|_| last == m.wal_last_seq) else {
        return Err(format!("the figures of its {MANIFEST} do not agree with each other"));
    };
    let newest_segment = m.segments.iter().map(|s| s.newest_commit).max().unwrap_or(0);
    let dated = std::fs::metadata(&at).and_then(|f| f.modified()).ok();
    Ok(Figures {
        dated_ms: dated
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|since| u64::try_from(since.as_millis()).ok()),
        segments: m.segments.len(),
        segment_bytes: m.segments.iter().fold(0, |sum, s| s.bytes.saturating_add(sum)),
        wal_first_seq: m.wal_first_seq,
        wal_entries: m.wal_entries,
        head_seq: m.head_seq,
        whole_to: m.wal_last_commit_ts.unwrap_or(0).max(newest_segment),
        missing: m.head_seq - ends,
    })
}

impl fmt::Display for Figures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.dated_ms {
            Some(ms) => write!(f, "manifest dated {}", engram_audit::rfc3339(ms))?,
            None => f.write_str("manifest without a date")?,
        }
        write!(
            f,
            ", {} segment(s) of {} bytes, wal_first_seq {}, wal_entries {}, head_seq {}, last whole commit {}: ",
            self.segments, self.segment_bytes, self.wal_first_seq, self.wal_entries, self.head_seq, self.whole_to
        )?;
        match self.missing {
            0 => f.write_str("the log is whole up to the head"),
            n => write!(f, "{n} record(s) are missing below the head"),
        }
    }
}

/// Says to `out` what the manifest of each backup in `dirs` gives, a line each and in their
/// order, and at the end what was not looked at. The exit code: [`WHOLE`], or the greatest of
/// the others that one of them asks for.
pub fn tell(dirs: &[String], out: &mut dyn Write) -> std::io::Result<i32> {
    let mut code = WHOLE;
    for dir in dirs {
        let (said, asks) = match figures_of(Path::new(dir)) {
            Ok(f) => (format!("{f}. NOT VERIFIED"), if f.missing == 0 { WHOLE } else { RECORDS_MISSING }),
            Err(why) => (format!("NO FIGURES: {why}"), NO_FIGURES),
        };
        code = code.max(asks);
        writeln!(out, "{dir}: {said}")?;
    }
    writeln!(
        out,
        "[engram-server] These are the manifests' own figures: no MAC was checked, and nothing of a segment or a log \
         was read. `engram-server verify-backup DIR` verifies a backup"
    )?;
    out.flush()?;
    Ok(code)
}
