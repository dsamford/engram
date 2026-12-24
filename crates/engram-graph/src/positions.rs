//! The positions the engine hands a client and takes back: a pinned
//! snapshot's point ([`crate::Graph::snapshot_pin`]), the point a
//! point-in-time read is taken at ([`crate::Graph::view_at_point`]), a change
//! feed's cursor.
//!
//! None of them is a raw store timestamp. The store's clock is every
//! tenant's — each commit anywhere moves it — so a position that carried it
//! would let one tenant count another's commits (the security review's §2.14
//! and H4). A position names a point of the statement's OWN graph instead:
//! its commit point, which only its own commits move. And the adapter seals
//! it: an authenticated Bolt session under the server's bookmark key, for
//! its realm — a cursor for its namespace too — exactly as its bookmarks
//! are. With nothing installed (an unauthenticated session, a program that
//! embeds the engine), the clear forms are used, `eg:<ts>` and
//! `eg:<ts>.<seq>`, as such a session's bookmarks already are. A raw integer
//! is never taken as a position.

use std::cell::RefCell;
use std::sync::Arc;

/// Seals and opens the positions a statement hands out, for the session it
/// runs in. Installed per statement by the adapter ([`with_positions`]).
pub trait Positions: Send + Sync {
    /// The client's token for commit point `ts` of the statement's graph.
    /// `Err` — why none can be made now (the key cannot be produced).
    fn seal_point(&self, ts: u64) -> Result<String, String>;

    /// The commit point `token` names, if this session may open it, or why
    /// it did not open ([`Unopened`]).
    fn open_point(&self, token: &str) -> Result<u64, Unopened>;

    /// The change feed's cursor for namespace `namespace`: after `seq` of
    /// the node and relationship records of the transaction committed at
    /// `ts` (`seq` counts in its low 36 bits, from 1; 0 is "before the
    /// transaction's first"; an event's id carries above them the mark of the
    /// view of the graph its session read with, and in its top bit whether
    /// the record is the last change of the transaction that view saw;
    /// `u64::MAX` is past all of it). Opaque to the adapter, which seals what
    /// it is given.
    fn seal_cursor(&self, namespace: u32, ts: u64, seq: u64) -> Result<String, String>;

    /// The `(ts, seq)` a cursor names, if it was issued for `namespace` to
    /// this session's realm, or why it did not open ([`Unopened`]).
    fn open_cursor(&self, namespace: u32, token: &str) -> Result<(u64, u64), Unopened>;
}

/// Why a position handed back did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unopened {
    /// Not one this session may open: malformed, of another realm or
    /// namespace, or never issued. Refused as not this server's for this
    /// graph.
    NotIssued,
    /// It may well be this server's: the key generation it names is live,
    /// and cannot be produced right now. Refused as transient, so a client
    /// retries it rather than dropping it — and, with a change feed's cursor,
    /// its place in the feed. The text is the key ring's answer: the
    /// operator's, never the client's.
    Unavailable(String),
}

/// The clear positions of a session with no sealing installed: `eg:<ts>` for
/// a point and `eg:<ts>.<seq>` for a cursor, in decimal with no sign, no
/// padding and no other spelling.
pub struct ClearPositions;

/// A decimal `u64` with no sign and no leading zero (but `0` itself): one
/// spelling per value, so a token names one position.
fn decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

impl Positions for ClearPositions {
    fn seal_point(&self, ts: u64) -> Result<String, String> {
        Ok(format!("eg:{ts}"))
    }

    fn open_point(&self, token: &str) -> Result<u64, Unopened> {
        token.strip_prefix("eg:").and_then(decimal).ok_or(Unopened::NotIssued)
    }

    fn seal_cursor(&self, _namespace: u32, ts: u64, seq: u64) -> Result<String, String> {
        Ok(format!("eg:{ts}.{seq}"))
    }

    fn open_cursor(&self, _namespace: u32, token: &str) -> Result<(u64, u64), Unopened> {
        let (ts, seq) = token
            .strip_prefix("eg:")
            .and_then(|t| t.split_once('.'))
            .ok_or(Unopened::NotIssued)?;
        Ok((decimal(ts).ok_or(Unopened::NotIssued)?, decimal(seq).ok_or(Unopened::NotIssued)?))
    }
}

thread_local! {
    static POSITIONS: RefCell<Option<Arc<dyn Positions>>> = const { RefCell::new(None) };
}

/// Run `f` with `positions` sealing the statement's positions; `None` — the
/// clear forms. The previous installation is restored however `f` ends.
pub fn with_positions<R>(positions: Option<Arc<dyn Positions>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Option<Arc<dyn Positions>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                POSITIONS.with(|c| *c.borrow_mut() = prev);
            }
        }
    }
    let _restore = Restore(Some(POSITIONS.with(|c| c.replace(positions))));
    f()
}

/// The running statement's positions: the installed ones, or the clear forms.
pub(crate) fn current() -> Arc<dyn Positions> {
    POSITIONS.with(|c| c.borrow().clone()).unwrap_or_else(|| Arc::new(ClearPositions))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clear_position_has_one_spelling() {
        let p = ClearPositions;
        assert_eq!(p.seal_point(42).as_deref(), Ok("eg:42"));
        assert_eq!(p.open_point("eg:42"), Ok(42));
        assert_eq!(p.open_point("eg:0"), Ok(0));
        for bad in ["42", "eg:", "eg:+42", "eg:042", "eg:4 2", "eg:42.1", "eg3:42", "EG:42"] {
            assert_eq!(p.open_point(bad), Err(Unopened::NotIssued), "{bad}");
        }
        assert_eq!(p.seal_cursor(7, 42, 3).as_deref(), Ok("eg:42.3"));
        assert_eq!(p.open_cursor(7, "eg:42.3"), Ok((42, 3)));
        for bad in ["eg:42", "eg:42.", "eg:.3", "eg:42.03", "eg:42.3.1"] {
            assert_eq!(p.open_cursor(7, bad), Err(Unopened::NotIssued), "{bad}");
        }
    }

    #[test]
    fn the_installed_positions_are_used_and_restored() {
        struct Upper;
        impl Positions for Upper {
            fn seal_point(&self, ts: u64) -> Result<String, String> {
                Ok(format!("UP:{ts}"))
            }
            fn open_point(&self, _: &str) -> Result<u64, Unopened> {
                Err(Unopened::NotIssued)
            }
            fn seal_cursor(&self, _: u32, _: u64, _: u64) -> Result<String, String> {
                Err("none".into())
            }
            fn open_cursor(&self, _: u32, _: &str) -> Result<(u64, u64), Unopened> {
                Err(Unopened::NotIssued)
            }
        }
        assert_eq!(current().seal_point(1).as_deref(), Ok("eg:1"));
        with_positions(Some(Arc::new(Upper)), || {
            assert_eq!(current().seal_point(1).as_deref(), Ok("UP:1"));
        });
        assert_eq!(current().seal_point(1).as_deref(), Ok("eg:1"), "restored");
    }
}
