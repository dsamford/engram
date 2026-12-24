//! Serving a database over Bolt, and stopping.
//!
//! The listener is the library's: the same database the caller's sessions
//! use, reached by a driver. A server handle is thread-safe, like a
//! database's, and freeing it does NOT stop the listener — a server does not
//! stop because the program let go of a number. `engram_server_shutdown`
//! stops it, and so does closing its database.
//!
//! # An open port has to be asked for
//!
//! A database that authenticates nobody is not served unless the caller's
//! flags say it means to, and not off loopback unless they say that too. The
//! flags are passed to the library, which decides: nothing about what may be
//! served is re-decided here.

use std::time::Duration;

use engram::server::{ServeOptions, Server};
use engram::{Error, ErrorCode};
use engram_cypher::Value;

use super::consts;
use super::errors::{nul_terminated, text_of};
use super::handles::{self, Kind};
use super::objects::Object;
use super::results;

/// A listener, and the address it was bound to — kept as text, with its
/// NUL, and never changed, so its pointer lives as long as the handle.
pub(crate) struct ServerObject {
    server: Server,
    address: Vec<u8>,
}

/// Serve `db` on `address`. Returns once the listener is bound.
pub(crate) fn serve(db: u64, address: &str, flags: u32) -> Result<u64, Error> {
    let known = consts::ENGRAM_SERVE_ALLOW_UNAUTHENTICATED | consts::ENGRAM_SERVE_ALLOW_OFF_LOOPBACK;
    if flags & !known != 0 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("engram_database_serve was given flags 0x{flags:X}, and knows only 0x{known:X}"),
        ));
    }
    let mut options = ServeOptions::new();
    if flags & consts::ENGRAM_SERVE_ALLOW_UNAUTHENTICATED != 0 {
        options = options.allow_unauthenticated();
    }
    if flags & consts::ENGRAM_SERVE_ALLOW_OFF_LOOPBACK != 0 {
        options = options.allow_off_loopback();
    }
    let entry = handles::get(db, &[Kind::Database])?;
    let server = entry.object().database()?.db().serve(address, &options)?;
    let address = nul_terminated(&server.local_addr().to_string());
    handles::insert(Kind::Server, Object::Server(ServerObject { server, address }))
}

fn with<R>(server: u64, f: impl FnOnce(&ServerObject) -> R) -> Result<R, Error> {
    let entry = handles::get(server, &[Kind::Server])?;
    Ok(f(entry.object().server()?))
}

/// The address the listener is bound to — `127.0.0.1:7687` — handed to
/// `put`.
pub(crate) fn address(server: u64, put: impl FnOnce(&[u8])) -> Result<(), Error> {
    with(server, |s| put(text_of(&s.address)))
}

/// Whether the listener is still accepting.
pub(crate) fn accepting(server: u64) -> Result<bool, Error> {
    with(server, |s| s.server.accepting())
}

/// What serving at the listener's address weakens beyond the open's report,
/// as the library names it: a result of one column, `text`, a row a line.
pub(crate) fn weakened(server: u64) -> Result<u64, Error> {
    let rows = with(server, |s| {
        s.server
            .weakened()
            .iter()
            .map(|line| vec![Value::Str(line.clone())])
            .collect::<Vec<_>>()
    })?;
    results::of_rows(&["text"], rows)
}

/// Stop the listener, waiting up to `within_ms`. Whether it had stopped.
pub(crate) fn shutdown(server: u64, within_ms: u64) -> Result<bool, Error> {
    with(server, |s| s.server.shutdown(Duration::from_millis(within_ms)))
}

/// Free the handle. The listener goes on.
pub(crate) fn free(server: u64) -> Result<(), Error> {
    handles::remove(server, &[Kind::Server]).map(drop)
}
