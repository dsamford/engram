//! The protocol an in-process session speaks to the engine: Bolt's, over a
//! channel instead of a socket.
//!
//! # Why a session speaks a wire protocol to something in its own process
//!
//! Because the alternative is a second implementation of what a statement
//! IS. Whether a statement may run, what it may see, what it is charged,
//! what is written to the audit trail, how a lost race is retried, when its
//! answer may be told — all of that is decided by one state machine,
//! `engram_bolt::BoltServer`, on one worker loop. A typed entry point beside
//! it would have to make every one of those decisions again, and stay in
//! step with it for ever.
//!
//! So a session's REQUESTS are the wire's own messages, built here and fed
//! to the same machine a socket's bytes are fed to. Only its RESULTS skip
//! the wire: the rows a statement produced are taken out of the machine as
//! the engine's own values (`BoltServer::take_result`) instead of being
//! encoded onto a wire that is not there and decoded off it again.
//!
//! A request is a few hundred bytes to build and to parse. A result can be
//! a million rows. The first is the cost of the guarantees being the same
//! guarantees; the second is the cost that was worth removing.

use std::collections::BTreeMap;

use engram_bolt::packstream::{Decoder, Pack, encode_struct};
use engram_cypher::Value as Engine;

use crate::error::{Error, ErrorCode};

pub(crate) const MSG_HELLO: u8 = 0x01;
pub(crate) const MSG_RESET: u8 = 0x0F;
pub(crate) const MSG_RUN: u8 = 0x10;
pub(crate) const MSG_BEGIN: u8 = 0x11;
pub(crate) const MSG_COMMIT: u8 = 0x12;
pub(crate) const MSG_ROLLBACK: u8 = 0x13;
pub(crate) const MSG_LOGON: u8 = 0x6A;
const MSG_SUCCESS: u8 = 0x70;
const MSG_IGNORED: u8 = 0x7E;
const MSG_FAILURE: u8 = 0x7F;

/// The handshake: the magic, then one version proposal — 5.8, and down
/// through 5.0 — and three empty ones.
pub(crate) const HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x08, 0x08, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// What a typed call answers with: one byte no protocol message starts
/// with, so its reply is never mistaken for one.
pub(crate) const MARK: u8 = 0xE9;

/// One protocol message, framed as the wire frames it.
pub(crate) fn frame(tag: u8, fields: &[Pack]) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    encode_struct(tag, fields, &mut payload).map_err(|e| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("a value could not be sent: {e}"),
        )
    })?;
    let mut framed = Vec::with_capacity(payload.len() + 8);
    for chunk in payload.chunks(0xFFFF) {
        framed.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        framed.extend_from_slice(chunk);
    }
    framed.extend_from_slice(&[0, 0]);
    Ok(framed)
}

/// How many bytes of message a frame of `framed` bytes carries: the frame
/// less its chunk headers and its end marker. What the engine holds to
/// `max_message_bytes`.
pub(crate) fn payload_len(framed: usize) -> usize {
    let body = framed.saturating_sub(2);
    // Each chunk is a two-byte length and up to 0xFFFF bytes.
    body - 2 * body.div_ceil(0xFFFF + 2)
}

pub(crate) fn map(pairs: impl IntoIterator<Item = (&'static str, Engine)>) -> Pack {
    Pack::Value(Engine::Map(
        pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
    ))
}

pub(crate) fn text(s: &str) -> Engine {
    Engine::Str(s.to_string())
}

/// What the engine answered a request with.
#[derive(Debug)]
pub(crate) enum Reply {
    /// It was done; the map is what the engine said about it.
    Success(BTreeMap<String, Engine>),
    /// It was refused.
    Failure(Error),
    /// It was not looked at: an earlier request of the session had failed.
    Ignored,
}

fn protocol(what: &str) -> Error {
    Error::new(
        ErrorCode::Protocol,
        format!("the engine's answer was not one: {what}"),
    )
}

/// The first message in `bytes`: the answer to the one request that was
/// sent for it.
pub(crate) fn reply(bytes: &[u8]) -> Result<Reply, Error> {
    let mut payload = Vec::new();
    let mut at = 0usize;
    loop {
        let Some(len) = bytes.get(at..at + 2) else {
            return Err(protocol("a message was cut short"));
        };
        let n = u16::from_be_bytes([len[0], len[1]]) as usize;
        at += 2;
        if n == 0 {
            if payload.is_empty() {
                // A keep-alive chunk between messages.
                continue;
            }
            break;
        }
        let Some(chunk) = bytes.get(at..at + n) else {
            return Err(protocol("a chunk was cut short"));
        };
        payload.extend_from_slice(chunk);
        at += n;
    }
    // On the caller's thread, whose stack is not ours to say. What is deep in a
    // reply is a plan, in the end of a stream, and a session pulls none.
    let (tag, fields) = match Decoder::new(&payload).decode() {
        Ok(Pack::Struct { tag, fields }) => (tag, fields),
        Ok(_) => return Err(protocol("a bare value where a message belongs")),
        Err(e) => return Err(protocol(&format!("{e:?}"))),
    };
    let meta = || -> BTreeMap<String, Engine> {
        match fields.into_iter().next().map(Pack::into_value) {
            Some(Ok(Engine::Map(m))) => m,
            _ => BTreeMap::new(),
        }
    };
    match tag {
        MSG_SUCCESS => Ok(Reply::Success(meta())),
        MSG_IGNORED => Ok(Reply::Ignored),
        MSG_FAILURE => {
            let m = meta();
            let get = |k: &str| match m.get(k) {
                Some(Engine::Str(s)) => Some(s.as_str()),
                _ => None,
            };
            // Bolt 5.7 and later carry the Neo4j status as `neo4j_code`
            // beside a GQL status; earlier ones as `code`.
            let status = get("neo4j_code").or_else(|| get("code")).unwrap_or("");
            let message = get("message").unwrap_or("the statement was refused");
            let retry = match m.get("retry_after_ms") {
                Some(Engine::Int(ms)) => u64::try_from(*ms).ok(),
                _ => None,
            };
            Ok(Reply::Failure(Error::from_status(status, message, retry)))
        }
        other => Err(protocol(&format!("message 0x{other:02X}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_frames_and_unframes_as_itself() {
        let framed = frame(
            MSG_SUCCESS,
            &[map([("server", text("engram")), ("n", Engine::Int(3))])],
        )
        .expect("frames");
        match reply(&framed).expect("a reply") {
            Reply::Success(m) => {
                assert_eq!(m.get("server"), Some(&text("engram")));
                assert_eq!(m.get("n"), Some(&Engine::Int(3)));
            }
            other => panic!("expected SUCCESS, got {other:?}"),
        }
    }

    #[test]
    fn a_failure_is_classified_by_the_status_a_driver_would_have_been_sent() {
        let framed = frame(
            MSG_FAILURE,
            &[map([
                ("code", text("Neo.TransientError.General.RateLimitExceeded")),
                ("message", text("too many statements")),
                ("retry_after_ms", Engine::Int(250)),
            ])],
        )
        .expect("frames");
        match reply(&framed).expect("a reply") {
            Reply::Failure(e) => {
                assert_eq!(e.code(), ErrorCode::RateLimited);
                assert_eq!(e.message(), "too many statements");
                assert_eq!(e.retry_after(), Some(std::time::Duration::from_millis(250)));
                assert!(e.is_retryable());
            }
            other => panic!("expected FAILURE, got {other:?}"),
        }
    }

    #[test]
    fn a_cut_message_is_a_protocol_error_not_a_panic() {
        let framed = frame(MSG_SUCCESS, &[map([("n", Engine::Int(3))])]).expect("frames");
        for cut in 0..framed.len() {
            let e = reply(&framed[..cut]).expect_err("cut short");
            assert_eq!(e.code(), ErrorCode::Protocol, "cut at {cut}");
        }
    }
}
