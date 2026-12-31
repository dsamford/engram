//! Where a client of this process may be sent: one rule for the key manager's,
//! the identity providers' and the embedding services' clients.
//!
//! An address is judged by its host, taken out of it whole, and never by what
//! it begins with:
//!
//! * It is `https`, or `http` to THIS MACHINE: `localhost`, `127.0.0.0/8` or
//!   `[::1]`, each in that very form. Whatever else a resolver might take there
//!   (`127.1`, `localhost.`, `LOCALHOST`, `[::ffff:127.0.0.1]`) is another
//!   machine here.
//! * It names no user and no password. What stands before an `@` can look like
//!   the host, and a credential has a setting of its own.
//! * Its host is a name of letters, digits, `.`, `-` and `_`, or an IP address;
//!   its port, where it has one, a number. Nothing in it is decoded: every
//!   reader of the address reads the same host, or it is refused.
//!
//! What a client does with the answer is the client's: one that asks this
//! machine goes by no proxy ([`Address::is_this_machine`]), and none follows a
//! redirect. `localhost` over plain `http` is asked at this machine's own
//! addresses, whatever a resolver would say of the name ([`send_to`]).

/// An address a client may be sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address<'a> {
    host: &'a str,
    https: bool,
    here: bool,
}

impl<'a> Address<'a> {
    /// The host, with its port where one is given.
    pub fn host(&self) -> &'a str {
        self.host
    }

    /// Whether it is asked over `https`.
    pub fn is_https(&self) -> bool {
        self.https
    }

    /// Whether its host is this machine. A proxy stands on another, and may see
    /// what it carries: what is asked here is asked directly.
    pub fn is_this_machine(&self) -> bool {
        self.here
    }
}

/// Why an address is none a client may be sent to. Its `Display` ends the
/// sentence "the address is ..." and repeats nothing of the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAddress {
    /// It names a user or a password.
    User,
    /// Its host or its port is of no form this rule takes.
    Host,
    /// It is `http` to another machine, or neither `http` nor `https`.
    Clear,
}

impl std::fmt::Display for NoAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NoAddress::User => {
                "one that names a user or a password, and none may: give the host alone, and a credential by its own \
                 setting"
            }
            NoAddress::Host => "one whose host is neither a plain name nor an IP address, or whose port is no number",
            NoAddress::Clear => "neither https nor a loopback http address",
        })
    }
}

/// `url` as an address a client may be sent to, or why it is none.
pub fn address_of(url: &str) -> Result<Address<'_>, NoAddress> {
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return Err(NoAddress::Clear),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(NoAddress::User);
    }
    let here = names_this_machine(authority)?;
    if !https && !here {
        return Err(NoAddress::Clear);
    }
    Ok(Address { host: authority, https, here })
}

/// Sends a request to `url` by `send`, which is told the address to send it to
/// and, where that differs from the one the address was given by, the host to
/// say it is for (its `Host` header).
///
/// Plain `http` to `localhost` goes to 127.0.0.1, and where `nobody` says of the
/// failure that nobody listens there, so that nothing was sent, once more to
/// `[::1]`. No resolver is asked: a name server, or a line in a file, may say
/// that `localhost` is another machine, and the request would reach it in clear.
/// Every other address is handed on as it is; over `https` the certificate says
/// who answers.
pub fn send_to<T, E>(
    url: &str,
    nobody: impl Fn(&E) -> bool,
    mut send: impl FnMut(&str, Option<&str>) -> Result<T, E>,
) -> Result<T, E> {
    let named = address_of(url).ok().filter(|at| !at.https && at.host.split(':').next() == Some("localhost"));
    let Some((at, rest)) = named.zip(url.strip_prefix("http://localhost")) else {
        return send(url, None);
    };
    match send(&format!("http://127.0.0.1{rest}"), Some(at.host)) {
        Err(e) if nobody(&e) => send(&format!("http://[::1]{rest}"), Some(at.host)),
        done => done,
    }
}

/// Whether `authority`, a host and perhaps a port, is this machine; refused
/// where it is neither a name nor an address.
fn names_this_machine(authority: &str) -> Result<bool, NoAddress> {
    let (host, port, v6) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (host, after) = rest.split_once(']').ok_or(NoAddress::Host)?;
            let port = match after.strip_prefix(':') {
                Some(port) => Some(port),
                None if after.is_empty() => None,
                None => return Err(NoAddress::Host),
            };
            (host, port, true)
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port), false),
            None => (authority, None, false),
        },
    };
    let number = |port: &str| port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok();
    if port.is_some_and(|port| !number(port)) {
        return Err(NoAddress::Host);
    }
    if v6 {
        return host.parse::<std::net::Ipv6Addr>().map(|ip| ip.is_loopback()).map_err(|_| NoAddress::Host);
    }
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
        return Err(NoAddress::Host);
    }
    Ok(host == "localhost" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_taken_to_this_machine_alone_by_its_very_name() {
        for (url, host) in [
            ("http://localhost", "localhost"),
            ("http://localhost:8200/v1", "localhost:8200"),
            ("http://127.0.0.1:8200/", "127.0.0.1:8200"),
            ("http://127.0.0.2?a=b", "127.0.0.2"),
            ("http://[::1]:8200/a/@b", "[::1]:8200"),
            ("http://[0:0:0:0:0:0:0:1]", "[0:0:0:0:0:0:0:1]"),
        ] {
            assert_eq!(address_of(url), Ok(Address { host, https: false, here: true }), "{url}");
        }
        for url in [
            "http://10.0.0.1:8200",
            "http://localhost.example",
            "http://localhost-of.example:80",
            "http://127.0.0.1.example",
            "http://127.1",
            "http://2130706433",
            "http://0.0.0.0",
            "http://localhost.",
            "http://127.0.0.1.",
            "http://LOCALHOST",
            "http://[::ffff:127.0.0.1]",
            "http://[::]",
            "HTTP://localhost",
            "ftp://localhost",
            "localhost",
            "",
        ] {
            assert_eq!(address_of(url), Err(NoAddress::Clear), "taken for this machine: {url}");
        }
    }

    /// Where a request was sent, and for which host.
    type Sent = Vec<(String, Option<String>)>;

    /// What was sent where, and for which host, by a client that fails as `fails` says.
    fn sent(url: &str, fails: &[&'static str]) -> (Sent, Result<(), &'static str>) {
        let (mut sent, mut fails) = (Vec::new(), fails.iter());
        let done = send_to(url, |e: &&'static str| *e == "nobody listens", |to, host| {
            sent.push((to.to_string(), host.map(str::to_string)));
            fails.next().map_or(Ok(()), |e| Err(*e))
        });
        (sent, done)
    }

    #[test]
    fn localhost_is_asked_at_this_machines_own_addresses() {
        for (url, first, second, host) in [
            ("http://localhost:8200/v1/a", "http://127.0.0.1:8200/v1/a", "http://[::1]:8200/v1/a", "localhost:8200"),
            ("http://localhost", "http://127.0.0.1", "http://[::1]", "localhost"),
            ("http://localhost?a=http://localhost", "http://127.0.0.1?a=http://localhost", "http://[::1]?a=http://localhost", "localhost"),
        ] {
            let told = |to: &str| (to.to_string(), Some(host.to_string()));
            assert_eq!(sent(url, &[]), (vec![told(first)], Ok(())), "a resolver is asked where localhost is: {url}");
            let both = vec![told(first), told(second)];
            let twice = sent(url, &["nobody listens"]);
            assert_eq!(twice, (both.clone(), Ok(())), "a service at the other address isn't reached: {url}");
            assert_eq!(sent(url, &["nobody listens"; 2]), (both, Err("nobody listens")), "{url}");
            assert_eq!(sent(url, &["it broke off"]), (vec![told(first)], Err("it broke off")), "what may have been sent was sent again");
        }
    }

    #[test]
    fn every_other_address_is_asked_as_it_is_and_once() {
        for url in [
            "https://localhost:8200/a",
            "http://127.0.0.1:8200/a",
            "http://[::1]:8200/a",
            "https://host.example/a",
            "http://localhost.example/a",
            "http://localhost:80@host.example/a",
            "http://localhost:x/a",
        ] {
            let as_it_is = vec![(url.to_string(), None)];
            assert_eq!(sent(url, &["nobody listens"]), (as_it_is, Err("nobody listens")), "{url}");
        }
    }

    #[test]
    fn an_address_that_names_a_user_is_none_whatever_its_host() {
        for url in [
            "http://localhost@host.example/",
            "http://localhost:80@host.example/",
            "http://[::1]@host.example/",
            "http://a:b@localhost/",
            "http://localhost\\@host.example/",
            "https://a@host.example/",
            "https://a:b@host.example/",
            "https://@host.example/",
        ] {
            assert_eq!(address_of(url), Err(NoAddress::User), "a user's name was let through: {url}");
        }
    }

    #[test]
    fn a_host_another_reader_might_read_otherwise_is_refused() {
        for url in [
            "http://127.0.0.1%2ehost.example",
            "https://host%40other.example",
            "https://host.example\\other",
            "https://host .example",
            "https://host.example\t",
            "https://h\u{f6}st.example",
            "https://",
            "https:///path",
            "https://:443",
            "https://host.example:",
            "https://host.example:+80",
            "https://host.example:80:90",
            "https://host.example:65536",
            "https://[::1",
            "https://[::1]host.example",
            "https://[fe80::1%25eth0]",
            "https://[host.example]",
            "https://::1",
        ] {
            assert_eq!(address_of(url), Err(NoAddress::Host), "a host of two readings was taken: {url}");
        }
    }

    #[test]
    fn an_ordinary_https_address_is_taken_as_it_is() {
        for (url, host, here) in [
            ("https://host.example", "host.example", false),
            ("https://Host.Example.:8443/v1/", "Host.Example.:8443", false),
            ("https://my_service.ns.svc:8200", "my_service.ns.svc:8200", false),
            ("https://192.0.2.7/", "192.0.2.7", false),
            ("https://[2001:db8::7]:8200", "[2001:db8::7]:8200", false),
            ("https://127.0.0.1:8200", "127.0.0.1:8200", true),
        ] {
            assert_eq!(address_of(url), Ok(Address { host, https: true, here }), "{url}");
        }
    }

    #[test]
    fn a_refusal_repeats_nothing() {
        for (url, says) in [
            ("https://a:hunter2@host.example", "a user or a password"),
            ("https://hunter2%.example", "neither a plain name"),
            ("http://hunter2.example", "neither https nor a loopback http address"),
        ] {
            let said = address_of(url).expect_err("refused").to_string();
            assert!(said.contains(says) && !said.contains("hunter2"), "{said}");
        }
    }
}
