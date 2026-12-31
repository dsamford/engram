//! Serving the database over Bolt, from the program that embeds it.
//!
//! [`Database::serve`] starts a Bolt listener over the same database the
//! program's own sessions use: one store, one set of graphs, one audit
//! trail. A driver that connects to it and a session opened in-process see
//! each other's writes, are authorized by the same catalogue, and are held
//! to the same limits.
//!
//! The returned [`Server`] stops it again. A database may have several —
//! a loopback listener for an operator's tools beside a public one, say —
//! and stopping one leaves the others, and the database, running.
//!
//! # An open port is refused unless it is asked for
//!
//! A database opened with [`Security::Off`](crate::Security::Off)
//! authenticates nobody. Serving it is serving every statement to anyone
//! who can reach the port, and that is never something a program should do
//! by leaving an argument at its default: [`ServeOptions`] has to say
//! [`ServeOptions::allow_unauthenticated`] — and
//! [`ServeOptions::allow_off_loopback`] as well, to listen anywhere but
//! this machine. Such a listener serves plaintext, since nothing gives it a
//! certificate, and off loopback it is a weakened default, logged and named
//! by [`Server::weakened`] before it accepts anything.
//!
//! A database opened with security on is held to its configuration, as the
//! server binary is: a plaintext listener off loopback is refused unless
//! the configuration allows it.

use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::time::Duration;

use engram_server::host::ServerHandle;

use crate::database::Database;
use crate::error::{Error, ErrorCode};

/// What a program accepts by serving a database.
#[derive(Debug, Clone, Copy, Default)]
pub struct ServeOptions {
    unauthenticated: bool,
    off_loopback: bool,
}

impl ServeOptions {
    /// Nothing accepted: a database that does not authenticate is not
    /// served.
    pub fn new() -> ServeOptions {
        ServeOptions::default()
    }

    /// Serve a database that authenticates nobody. Anyone who can reach
    /// the port can read and write everything.
    pub fn allow_unauthenticated(mut self) -> ServeOptions {
        self.unauthenticated = true;
        self
    }

    /// Serve it on an address other machines can reach.
    pub fn allow_off_loopback(mut self) -> ServeOptions {
        self.off_loopback = true;
        self
    }
}

/// A Bolt listener over a [`Database`].
///
/// Dropping it does NOT stop the listener — a server does not stop because
/// a value went out of scope. [`Server::shutdown`] stops it, and so does
/// closing its database.
#[derive(Debug, Clone)]
pub struct Server {
    handle: ServerHandle,
}

impl Database {
    /// Serve this database over Bolt on `addr`. Port 0 asks the system for
    /// a free port; [`Server::local_addr`] says which it gave.
    ///
    /// Returns once the listener is bound and accepting.
    pub fn serve(&self, addr: impl ToSocketAddrs, options: &ServeOptions) -> Result<Server, Error> {
        // What can be refused is refused before the port is taken: a bind
        // that is then given up has still listened, for a moment, on an
        // address the program was not allowed to serve.
        let addrs: Vec<SocketAddr> = addr
            .to_socket_addrs()
            .map_err(|e| Error::new(ErrorCode::InvalidArgument, format!("not an address to serve on: {e}")))?
            .collect();
        self.admit_listener()?;
        for a in &addrs {
            // Port 0 is the system's choice of port; the address is the
            // program's, and that is what the checks read.
            self.may_serve(*a, options)?;
        }
        let listener = TcpListener::bind(&addrs[..]).map_err(|e| {
            Error::new(
                ErrorCode::Io,
                format!("the listener could not be bound: {e}"),
            )
        })?;
        self.serve_on(listener, options)
    }

    /// Serve this database on a listener the program bound itself — one a
    /// supervisor handed it, or one on a privileged port.
    pub fn serve_on(&self, listener: TcpListener, options: &ServeOptions) -> Result<Server, Error> {
        let addr = listener
            .local_addr()
            .map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
        self.admit_listener()?;
        self.may_serve(addr, options)?;
        let handle = self.inner.host.serve(listener).map_err(|e| {
            // A refusal of the configuration's (a plaintext listener off
            // loopback it does not allow) carries its own error; one of the
            // system's (a thread that could not be started) does not.
            let code = if e.get_ref().is_some() {
                ErrorCode::NotOffered
            } else {
                ErrorCode::Io
            };
            Error::new(code, e.to_string())
        })?;
        Ok(Server { handle })
    }

    /// A closed or a poisoned database serves nothing, and says which it is.
    fn admit_listener(&self) -> Result<(), Error> {
        match self.health() {
            crate::Health::Ready => Ok(()),
            crate::Health::Poisoned => Err(Error::new(
                ErrorCode::Poisoned,
                format!(
                    "the database is poisoned by a durability failure: {}",
                    self.inner.host.poisoned().unwrap_or_default()
                ),
            )),
            _ => Err(Error::new(ErrorCode::Closed, "the database is closed")),
        }
    }

    /// Whether this database may be served on `addr` at all. What decides
    /// is whether its sessions AUTHENTICATE — not whether it was opened
    /// with a security configuration, which can itself turn authentication
    /// off.
    fn may_serve(&self, addr: SocketAddr, options: &ServeOptions) -> Result<(), Error> {
        if self.inner.host.authenticates() {
            return Ok(());
        }
        if !options.unauthenticated {
            return Err(Error::new(
                ErrorCode::NotOffered,
                "this database authenticates nobody, so serving it serves every statement to anyone \
                 who can reach the port: open it with a security configuration that requires \
                 authentication, or say ServeOptions::allow_unauthenticated()",
            ));
        }
        if !addr.ip().is_loopback() && !options.off_loopback {
            return Err(Error::new(
                ErrorCode::NotOffered,
                format!(
                    "{addr} is reachable from other machines and this database authenticates \
                     nobody: say ServeOptions::allow_off_loopback() as well, or bind a loopback \
                     address"
                ),
            ));
        }
        Ok(())
    }
}

impl Server {
    /// The address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    /// The URL a driver connects to: `bolt://…`, or `bolt+s://…` when the
    /// database's configuration gives it a certificate.
    pub fn url(&self) -> String {
        let scheme = if self.handle.tls() { "bolt+s" } else { "bolt" };
        format!("{scheme}://{}", self.handle.local_addr())
    }

    /// Whether the listener is still accepting.
    pub fn accepting(&self) -> bool {
        self.handle.accepting()
    }

    /// What serving here weakens beyond the open's report
    /// ([`OpenReport::weakened`](crate::OpenReport::weakened)), which names
    /// what the database weakens as one served nowhere: plaintext, or no
    /// authentication, reached at this address. Each line was written to the
    /// log, and recorded on the audit trail where the database keeps one,
    /// before the listener accepted a connection. For a database opened with
    /// [`Security::Off`](crate::Security::Off), empty on loopback; off it,
    /// the one line that says every statement is served there in plaintext,
    /// unauthenticated, to anyone who reaches it.
    pub fn weakened(&self) -> &[String] {
        self.handle.weakened()
    }

    /// The connections open on this listener: each one's id and its peer's
    /// address.
    pub fn connections(&self) -> Vec<(u64, Option<SocketAddr>)> {
        self.handle.connections()
    }

    /// Close one of this listener's connections, by the id
    /// [`Server::connections`] lists it under. Its client is disconnected,
    /// and nothing it sends after this returns is run. A statement it had
    /// sent before is stopped, unless it finishes first:
    /// a write it was not told about was not acknowledged. `false` when
    /// this listener has no such connection.
    pub fn close_connection(&self, id: u64) -> bool {
        self.handle.close_connection(id)
    }

    /// Stop accepting and close this listener's connections. Its port is
    /// released; the database, its in-process sessions and its other
    /// listeners go on. `false` if the listener had not stopped within
    /// `within`.
    pub fn shutdown(&self, within: Duration) -> bool {
        self.handle.shutdown(within)
    }

    /// Block until the listener stops accepting.
    pub fn wait(&self) {
        self.handle.wait();
    }
}
