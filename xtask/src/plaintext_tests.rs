//! `cargo xtask hygiene`'s rule that tests reach a server over TLS.
//!
//! Production serves Bolt over TLS, with no development profile and no
//! plaintext allowance. A suite whose servers ran in the clear tested a
//! transport no deployment runs, and a TLS regression failed nothing. So
//! every test that talks to a server connects through the shared harness,
//! `crates/engram-test-tls`, which completes and verifies a handshake before
//! it hands a session back, and the server it starts is configured as
//! production's is. The scan reads every test source for what would reach a
//! server another way:
//!
//! 1. **client**: a Bolt `Client` connected over a socket of its own
//!    (`Client::connect`, `connect_as`, `connect_with_credentials`, under any
//!    name a `use … Client as X` gives it), or handed one (`Client::over`,
//!    `over_in`), which a scan cannot tell from a plaintext socket;
//! 2. **raw-socket**: `TcpStream::connect` or `connect_timeout`, and a
//!    `socket2` socket's `connect`;
//! 3. **development**: `Profile::Development`, a string that is exactly
//!    `development` or sets `profile = "development"`, and the loopback
//!    administration switch (`set_loopback_administers`,
//!    `loopback_administers`);
//! 4. **allow-plaintext**: `allow_plaintext`, as a name or in a string;
//! 5. **plaintext-only**: `run_server` and `run_server_with_workers`, which
//!    take no security configuration and so cannot serve TLS, an in-memory
//!    session told any transport but the literal `true`
//!    (`set_transport(false`, or a variable a scan cannot read), and a
//!    benchmark arm or server written `tls: false` or `ArmSpec::PLAINTEXT`;
//! 6. **no-harness**: a Bolt listener whose function does not configure the
//!    harness's `[tls]`. The listeners are `run_server_with_config`, a
//!    host's or a library database's `.serve`/`.serve_on` (but in a file
//!    with a `serve(&self, …)` method of its own, which `.serve` then
//!    names), `serve_until_stopped`, `engram_database_serve`, and, in a file
//!    that runs the server binary, a listen address on port 0 or a format
//!    placeholder that is not the metrics listener's. A function configures
//!    the `[tls]` when it names `tls_section`, `unauthenticated_config` or
//!    `write_server_files`, calls or reads an item of its file that does,
//!    calls a function of its crate's test modules (`tests/common/…`) that
//!    does, or is called only by functions that do, which hand it its
//!    configuration. A `ServerConfig` with no security configuration (no
//!    `security` field over the default, `security: None`, or
//!    `ServerConfig::default()`) in a function that serves, or that calls
//!    one that does, is a site whatever else the function names. The
//!    benchmark's `Arm::boot`/`Server::boot` are configured by their spec,
//!    which rule 5 reads, and are a site in a file that never names
//!    `engram_test_tls`. In a C or Python source, a call of
//!    `engram_database_serve` with no `security.file` or `security.toml`
//!    option;
//! 7. **verifier**: anything that replaces webpki's verification of the
//!    server's certificate (`dangerous()`, `ServerCertVerifier`, `danger::`,
//!    `with_custom_certificate_verifier`, `set_certificate_verifier`,
//!    `NoCertificateVerification`). This one can never be listed.
//!
//! A server or session a helper makes is what its caller tests, so a call
//! of a function of the same file that holds a plaintext-only or
//! development site is a site of that rule in the caller, and so on up.
//!
//! It reads every `.rs` under `crates/*/tests` and `crates/*/examples`,
//! every test item under `crates/*/src` and `xtask/src` — `#[cfg(test)]`,
//! a `cfg(any(test, …))` or `cfg(all(test, …))`, and the whole file of a
//! test module declared out of line (`#[cfg(test)] mod name;`) and of every
//! module it declares — and the C and Python sources the C ABI's tests
//! compile or run. The harness itself holds the one socket connect and
//! `Client::over`, so rules 1, 2 and 6 do not read it; rule 7 does. Rule 7
//! also reads the benchmark's source (`crates/engram-bench/src`) whole, not
//! its test items alone: every TLS session its tests' arms make is begun
//! there, through the harness.
//!
//! The deliberate exceptions — the tests of the plaintext policy itself — are
//! listed in `xtask/plaintext-tests.txt`, one `path::fn | rule[,rule] | why`
//! line each: a site is attributed to its innermost enclosing function, so an
//! exception covers one function and the rules it names, never a file. A list
//! entry nothing matches is refused, as is one naming the verifier rule. So
//! is a line naming a whole file (`path | * | …`), and a `## pending
//! conversion` header, which would open a section of files left to convert:
//! every test is converted, so a test that reaches its server in the clear
//! either tests the plaintext policy and is listed by function, or fails the
//! gate.
//!
//! The scan proves itself on a fixture of every rule first.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::hygiene::{RustToken, matching, rust_tokens};

/// The allow-list, from the repository root.
pub(crate) const LIST: &str = "xtask/plaintext-tests.txt";

/// The shared TLS harness, which holds the one socket connect and
/// `Client::over` a test reaches a server through.
const HARNESS: &str = "crates/engram-test-tls/";

/// The benchmark's library and binaries: a crate's `src`, whose TLS
/// sessions are its tests' (`floor::Target` begins each through the
/// harness), so rule 7 reads it whole.
const BENCH: &str = "crates/engram-bench/src/";

/// The C ABI's sources that its tests compile or run, by directory and
/// extension.
const FOREIGN: &[(&str, &str)] = &[
    ("crates/engram-capi/tests/c", "c"),
    ("crates/engram-capi/tests/py", "py"),
    ("crates/engram-capi/examples/c", "c"),
];

/// The header of a section of whole files left to convert, which the list
/// may not hold: it is matched without regard to case and refused.
const PENDING: &str = "## pending conversion";

/// One rule of the scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    Client,
    RawSocket,
    Development,
    AllowPlaintext,
    PlaintextOnly,
    NoHarness,
    Verifier,
}

impl Rule {
    const ALL: [Rule; 7] = [
        Rule::Client,
        Rule::RawSocket,
        Rule::Development,
        Rule::AllowPlaintext,
        Rule::PlaintextOnly,
        Rule::NoHarness,
        Rule::Verifier,
    ];

    fn name(self) -> &'static str {
        match self {
            Rule::Client => "client",
            Rule::RawSocket => "raw-socket",
            Rule::Development => "development",
            Rule::AllowPlaintext => "allow-plaintext",
            Rule::PlaintextOnly => "plaintext-only",
            Rule::NoHarness => "no-harness",
            Rule::Verifier => "verifier",
        }
    }

    fn parse(s: &str) -> Option<Rule> {
        Rule::ALL.into_iter().find(|r| r.name() == s)
    }

    /// What a site of this rule is, and what to do instead.
    fn why(self) -> &'static str {
        match self {
            Rule::Client => {
                "a plaintext Bolt connection: connect through engram_test_tls (connect, connect_as, \
                 connect_with_credentials, connect_in, connect_with), which completes and verifies a TLS \
                 handshake first"
            }
            Rule::RawSocket => {
                "a raw socket to a server: open it with engram_test_tls::stream, stream_with, stream_from or \
                 handshake, or check a released port with nothing_listens_at"
            }
            Rule::Development => {
                "the development profile, which is what lets a session log on or administer over plaintext: \
                 configure the server as production is, with the harness's [tls]"
            }
            Rule::AllowPlaintext => "allow_plaintext, which serves plaintext off loopback: give the server the harness's [tls]",
            Rule::PlaintextOnly => {
                "a server or session that cannot be TLS: give the server a security configuration with the \
                 harness's [tls] (engram_test_tls::pki().unauthenticated_config(), say)"
            }
            Rule::NoHarness => {
                "a Bolt listener whose function does not configure the harness's [tls], or whose configuration \
                 has no security at all: configure its server with the harness's [tls] (engram_test_tls::pki()\
                 .tls_section() or .unauthenticated_config()) and reach it through the harness"
            }
            Rule::Verifier => {
                "a certificate verifier that is not webpki's. A test that accepts a certificate it did not \
                 verify tests nothing of TLS, and this rule can never be listed"
            }
        }
    }
}

/// One thing the scan found: where, in which function, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    line: usize,
    func: String,
    rule: Rule,
    what: String,
}

// ─── The fixture ────────────────────────────────────────────────────────────

/// One site of every rule on a known line, and beside them what must not
/// match: the same calls in a comment, the harness's own connections, prose
/// that names a profile, and a longer identifier.
const FIXTURE: &str = concat!(
    "use engram_bolt::Client as Bolt;\n",                                       // 1
    "fn fixture(a: SocketAddr, s: Stream, l: TcpListener, cfg: Builder) {\n",   // 2
    "    let _ = Client::connect(a);\n",                                        // 3 client
    "    let _ = std::net::TcpStream::connect(a);\n",                           // 4 raw-socket
    "    let _ = engram_bolt::client::Client::connect_with_credentials(a, \"u\", \"p\");\n", // 5 client
    "    let _ = Bolt::connect(a);\n",                                          // 6 client
    "    let _ = Client::over(s, Logon::None);\n",                              // 7 client
    "    let _ = \"profile = \\\"development\\\"\\n\";\n",                      // 8 development
    "    let _ = \"[transport]\\nallow_plaintext = true\\n\";\n",               // 9 allow-plaintext
    "    let _ = run_server(l, f);\n",                                          // 10 plaintext-only
    "    s.set_transport(false, true);\n",                                      // 11 plaintext-only
    "    s.set_loopback_administers(true);\n",                                  // 12 development
    "    let _ = ArmSpec { tls: false, ..ArmSpec::SECURED };\n",                // 13 plaintext-only
    "    let _ = cfg.dangerous();\n",                                           // 14 verifier
    "    // Client::connect(a); TcpStream::connect(a); run_server(l, f); \"profile = \\\"development\\\"\"\n",
    "    /* cfg.dangerous(); allow_plaintext */\n",
    "    let _ = engram_test_tls::connect(a);\n",
    "    let _ = engram_test_tls::stream(a);\n",
    "    let _ = \"the profile the refusal names\";\n",
    "    let allowplaintext = r#\"profile = \"development\"\"#;\n",              // 20 development (raw)
    "    let _ = Profile::Development;\n",                                      // 21 development
    "    s.set_transport(tls, true);\n",                                        // 22 plaintext-only
    "    s.set_transport(true, false);\n",
    "    let _ = Arm::boot(ArmSpec::PLAINTEXT, 3);\n",                          // 24 plaintext-only
    "}\n",
);

/// The `(line, rule)` sites [`FIXTURE`] holds, in order.
const FIXTURE_SITES: &[(usize, Rule)] = &[
    (3, Rule::Client),
    (4, Rule::RawSocket),
    (5, Rule::Client),
    (6, Rule::Client),
    (7, Rule::Client),
    (8, Rule::Development),
    (9, Rule::AllowPlaintext),
    (10, Rule::PlaintextOnly),
    (11, Rule::PlaintextOnly),
    (12, Rule::Development),
    (13, Rule::PlaintextOnly),
    (14, Rule::Verifier),
    (20, Rule::Development),
    (21, Rule::Development),
    (22, Rule::PlaintextOnly),
    (24, Rule::PlaintextOnly),
];

/// Listeners, a function each. Configured with the harness's `[tls]` in
/// their function, through a helper it calls, and by a helper's only
/// caller, they are not sites; served without it although the function
/// connects through the harness, with a configuration that has no security
/// although the function names the `[tls]`, and by the server binary on an
/// address no `[tls]` goes with, each is.
const LISTENER_FIXTURE: &str = concat!(
    "fn tls_here(l: TcpListener) {\n",                                                  // 1
    "    let cfg = config(&engram_test_tls::pki().unauthenticated_config());\n",        // 2
    "    let _ = run_server_with_config(l, make, cfg);\n",                              // 3
    "}\n",                                                                              // 4
    "fn tls_config() -> String { pki().tls_section() }\n",                              // 5
    "fn tls_by_helper(l: TcpListener) {\n",                                             // 6
    "    let _ = run_server_with_config(l, make, config(&tls_config()));\n",            // 7
    "}\n",                                                                              // 8
    "fn serve(l: TcpListener, cfg: ServerConfig) {\n",                                  // 9
    "    let _ = run_server_with_config(l, make, cfg);\n",                              // 10
    "}\n",                                                                              // 11
    "fn tls_by_caller(l: TcpListener) {\n",                                             // 12
    "    serve(l, config(&tls_config()));\n",                                           // 13
    "}\n",                                                                              // 14
    "fn plaintext(l: TcpListener) {\n",                                                 // 15
    "    let _ = run_server_with_config(l, make, config(\"[auth]\\nmode = \\\"off\\\"\\n\"));\n", // 16 no-harness
    "    let _ = engram_test_tls::connect(l.local_addr().unwrap());\n",                 // 17
    "}\n",                                                                              // 18
    "fn unsecured(l: TcpListener) {\n",                                                 // 19
    "    let _ = tls_config();\n",                                                      // 20
    "    let cfg = ServerConfig { workers: 1, ..ServerConfig::default() };\n",          // 21 no-harness
    "    let _ = run_server_with_config(l, make, cfg);\n",                              // 22
    "}\n",                                                                              // 23
    "fn boots() {\n",                                                                   // 24
    "    let _ = env!(\"CARGO_BIN_EXE_engram-server\");\n",                            // 25
    "    let _ = boot(\"0.0.0.0:0\", \"[auth]\\nmode = \\\"off\\\"\\n\");\n",              // 26 no-harness
    "}\n",                                                                              // 27
    "fn boots_over_tls() {\n",                                                          // 28
    "    let _ = boot(\"127.0.0.1:0\", &pki().tls_section());\n",                        // 29
    "}\n",                                                                              // 30
);

/// The `(line, function)` no-harness sites [`LISTENER_FIXTURE`] holds.
const LISTENER_SITES: &[(usize, &str)] = &[(16, "plaintext"), (21, "unsecured"), (26, "boots")];

/// A benchmark arm, configured by its spec, in a file that never names the
/// harness, and in one that does.
const SPEC_FIXTURE: &str = "fn arm() {\n    let _ = Arm::boot(ArmSpec::SECURED, 3);\n}\n";
const SPEC_WITH_HARNESS_FIXTURE: &str =
    "use engram_test_tls::pki;\nfn arm() {\n    let _ = Arm::boot(ArmSpec::SECURED, 3);\n}\n";

/// A plaintext session made by a helper: the helper holds the site, and so
/// does the function that calls it; the TLS session's caller does not.
const HELPER_FIXTURE: &str = concat!(
    "impl Rig {\n",                                                                     // 1
    "    fn session(&self, loopback: bool) -> BoltServer {\n",                          // 2
    "        let mut s = self.bare();\n",                                               // 3
    "        s.set_transport(true, loopback);\n",                                       // 4
    "        s\n",                                                                      // 5
    "    }\n",                                                                          // 6
    "    fn plaintext_session(&self, loopback: bool) -> BoltServer {\n",                // 7
    "        let mut s = self.session(loopback);\n",                                    // 8
    "        s.set_transport(false, loopback);\n",                                      // 9 plaintext-only
    "        s\n",                                                                      // 10
    "    }\n",                                                                          // 11
    "}\n",                                                                              // 12
    "fn over_tls(rig: &Rig) {\n    let _ = rig.session(true);\n}\n",                    // 13-15
    "fn over_plaintext(rig: &Rig) {\n    let _ = rig.plaintext_session(true);\n}\n",    // 16-18: 17 plaintext-only
);

/// The `(line, function)` plaintext-only sites [`HELPER_FIXTURE`] holds.
const HELPER_SITES: &[(usize, &str)] = &[(9, "plaintext_session"), (17, "over_plaintext")];

/// A crate's `src` with test code where an inline `#[cfg(test)]` scan does
/// not look: a test module in a file of its own, which declares a module of
/// its own, and an item compiled for tests among other builds. Only the
/// test code is read: not a `cfg(not(test))` item, nor a module every build
/// compiles. The benchmark's `src`, which begins its tests' TLS sessions,
/// is read whole for a replaced verifier, and for nothing else.
const TEST_MODULE_FIXTURE: &[(&str, &str)] = &[
    (
        "crates/a/src/lib.rs",
        concat!(
            "#[cfg(test)]\n",                                                           // 1
            "mod probe;\n",                                                             // 2
            "mod serving;\n",                                                           // 3
            "#[cfg(not(test))]\n",                                                      // 4
            "mod not_tests;\n",                                                         // 5
            "#[cfg(any(test, feature = \"x\"))]\n",                                    // 6
            "fn hook(a: SocketAddr) {\n    let _ = Client::connect(a);\n}\n",           // 7-9: 8 client
            "#[cfg(not(test))]\n",                                                      // 10
            "fn serves(a: SocketAddr) {\n    let _ = Client::connect(a);\n}\n",         // 11-13
        ),
    ),
    ("crates/a/src/probe.rs", "mod inner;\nfn probe(a: SocketAddr) {\n    let _ = Client::connect(a);\n}\n"),
    ("crates/a/src/probe/inner.rs", "fn inner(a: SocketAddr) {\n    let _ = TcpStream::connect(a);\n}\n"),
    ("crates/a/src/serving.rs", "fn serves(a: SocketAddr) {\n    let _ = Client::connect(a);\n}\n"),
    ("crates/a/src/not_tests.rs", "fn serves(a: SocketAddr) {\n    let _ = Client::connect(a);\n}\n"),
    (
        "crates/engram-bench/src/floor.rs",
        "fn open(a: SocketAddr, cfg: Builder) {\n    let _ = cfg.dangerous();\n    let _ = Client::connect(a);\n}\n",
    ),
];

/// The `(file, line, rule)` sites [`TEST_MODULE_FIXTURE`] holds.
const TEST_MODULE_SITES: &[(&str, usize, Rule)] = &[
    ("crates/a/src/lib.rs", 8, Rule::Client),
    ("crates/a/src/probe.rs", 3, Rule::Client),
    ("crates/a/src/probe/inner.rs", 2, Rule::RawSocket),
    ("crates/engram-bench/src/floor.rs", 2, Rule::Verifier),
];

/// A shared test module's helper that serves the configuration it is
/// handed, called by two test files: one hands it the `[tls]` another of
/// the module's helpers configures, and is no site; the other hands it a
/// configuration without, and is the site, not the module.
const SHARED_FIXTURE: &[(&str, &str)] = &[
    (
        "crates/a/tests/common/mod.rs",
        concat!(
            "pub fn tls() -> String {\n    pki().tls_section()\n}\n",
            "pub fn serve(cfg: ServerConfig) {\n    let _ = run_server_with_config(listener(), make, cfg);\n}\n",
        ),
    ),
    (
        "crates/a/tests/over_tls.rs",
        "mod common;\nuse common::{serve, tls};\nfn over_tls() {\n    serve(config(&tls()));\n}\n",
    ),
    (
        "crates/a/tests/in_the_clear.rs",
        "mod common;\nuse common::serve;\nfn in_the_clear() {\n    serve(config(\"[auth]\\nmode = \\\"off\\\"\\n\"));\n}\n",
    ),
];

/// The `(file, line, rule)` sites [`SHARED_FIXTURE`] holds.
const SHARED_SITES: &[(&str, usize, Rule)] = &[("crates/a/tests/in_the_clear.rs", 4, Rule::NoHarness)];

/// An allow-list against the sites of [`allow_list_fixture_sites`]: one
/// entry that matches, one nothing matches, one naming the verifier rule, the
/// header of a section of files left to convert, and a line naming a whole
/// file, which covers none of the file's sites.
const ALLOW_FIXTURE: &str = concat!(
    "# a header\n",
    "tests/a.rs::refused | raw-socket | a plaintext probe on a TLS port\n",
    "tests/a.rs::gone | client | a function that is no longer there\n",
    "tests/a.rs::refused | verifier | never\n",
    "## Pending conversion\n",
    "tests/b.rs | * | batch B2\n",
);

// ─── The gate ───────────────────────────────────────────────────────────────

/// The rule, over the tree: the fixture first, then every test source
/// against [`LIST`].
pub(crate) fn tests_over_tls(root: &Path, findings: &mut Vec<String>) -> String {
    let fixture_ok = self_test(findings);

    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for (rel, path) in scanned_files(root) {
        match fs::read_to_string(&path) {
            Ok(text) => {
                texts.insert(rel, text);
            }
            Err(_) => findings.push(format!("{rel} could not be read: the TLS-tests rule did not scan it")),
        }
    }
    let scanned = texts.len();
    let sites = scan_tree(&texts, findings);
    if scanned < 100 {
        findings.push(format!(
            "the TLS-tests rule scanned {scanned} file(s): the walk of crates/*/tests is broken, so it is checking \
             nothing"
        ));
    }

    let list = match fs::read_to_string(root.join(LIST)) {
        Ok(text) => text,
        Err(e) => {
            findings.push(format!("{LIST} could not be read ({e}): every plaintext test site is unlisted"));
            String::new()
        }
    };
    let checked = check(&list, &sites, findings);
    format!(
        "tests over TLS: {scanned} test files scanned, {} deliberate plaintext site(s) listed, {} unlisted ({})",
        checked.listed,
        checked.unlisted,
        if fixture_ok { "fixture found" } else { "FIXTURE FAILED" }
    )
}

/// The sites of every file in `texts` (path from the root, text), by file:
/// with the test modules declared out of line read whole, and what each
/// crate's shared test modules hand the files that call them known to
/// those files.
fn scan_tree(texts: &BTreeMap<String, String>, findings: &mut Vec<String>) -> BTreeMap<String, Vec<Site>> {
    let whole = whole_test_modules(texts, findings);
    let shared = shared_helpers(texts);
    let none = Shared::default();
    let mut sites = BTreeMap::new();
    for (rel, text) in texts {
        let found = sites_of(rel, text, whole.contains(rel), shared.get(test_crate(rel).unwrap_or("")).unwrap_or(&none));
        if !found.is_empty() {
            sites.insert(rel.clone(), found);
        }
    }
    sites
}

/// The fixtures: the scan finds exactly each fixture's sites, and the
/// allow-list check accepts, refuses and reports what it must. `false` when
/// any of them did not.
fn self_test(findings: &mut Vec<String>) -> bool {
    let before = findings.len();
    let found: Vec<(usize, Rule)> = rust_sites(FIXTURE, false).into_iter().map(|s| (s.line, s.rule)).collect();
    if found != FIXTURE_SITES {
        findings.push(format!(
            "the plaintext-tests rule found {found:?} in its fixture, where its sites are {FIXTURE_SITES:?}: it \
             would certify nothing"
        ));
    }
    let of_rule = |text: &str, rule: Rule| -> Vec<(usize, String)> {
        rust_sites(text, false).into_iter().filter(|s| s.rule == rule).map(|s| (s.line, s.func)).collect()
    };
    let named = |sites: &[(usize, &str)]| -> Vec<(usize, String)> {
        sites.iter().map(|&(l, f)| (l, f.to_string())).collect()
    };
    let listeners = of_rule(LISTENER_FIXTURE, Rule::NoHarness);
    if listeners != named(LISTENER_SITES) {
        findings.push(format!(
            "the plaintext-tests rule found the no-harness sites {listeners:?} among its fixture's listeners, \
             where they are {LISTENER_SITES:?}: it would certify nothing"
        ));
    }
    let without: Vec<Rule> = rust_sites(SPEC_FIXTURE, false).into_iter().map(|s| s.rule).collect();
    let with: Vec<Rule> = rust_sites(SPEC_WITH_HARNESS_FIXTURE, false).into_iter().map(|s| s.rule).collect();
    if without != [Rule::NoHarness] || !with.is_empty() {
        findings.push(format!(
            "the plaintext-tests rule found {without:?} in a file that boots a benchmark arm and never names the \
             harness, and {with:?} once it does, where it must find one no-harness site and then none: it would \
             certify nothing"
        ));
    }
    let helpers = of_rule(HELPER_FIXTURE, Rule::PlaintextOnly);
    if helpers != named(HELPER_SITES) {
        findings.push(format!(
            "the plaintext-tests rule found the plaintext-only sites {helpers:?} in its fixture of a plaintext \
             session's helper, where they are {HELPER_SITES:?}, the helper's and its caller's: it would certify \
             nothing"
        ));
    }
    // A fixture tree: its sites, by file and line, and what the scan said.
    let tree = |files: &[(&str, &str)]| {
        let texts: BTreeMap<String, String> =
            files.iter().map(|&(rel, text)| (rel.to_string(), text.to_string())).collect();
        let mut said = Vec::new();
        let sites: Vec<(String, usize, Rule)> = scan_tree(&texts, &mut said)
            .into_iter()
            .flat_map(|(rel, sites)| sites.into_iter().map(move |s| (rel.clone(), s.line, s.rule)))
            .collect();
        (sites, said)
    };
    let want = |sites: &[(&str, usize, Rule)]| -> Vec<(String, usize, Rule)> {
        sites.iter().map(|&(rel, line, rule)| (rel.to_string(), line, rule)).collect()
    };
    let (modules, module_findings) = tree(TEST_MODULE_FIXTURE);
    if modules != want(TEST_MODULE_SITES) || !module_findings.is_empty() {
        findings.push(format!(
            "the plaintext-tests rule found {modules:?} (and said {module_findings:?}) in its fixture of a crate's \
             test modules, where the sites are {TEST_MODULE_SITES:?}: a test module declared out of line, the \
             module it declares, an item compiled for tests among other builds, and a verifier replaced in the \
             benchmark's source, which begins its tests' sessions, and nothing else the serving build compiles: \
             it would certify nothing"
        ));
    }
    let (shared, shared_findings) = tree(SHARED_FIXTURE);
    if shared != want(SHARED_SITES) || !shared_findings.is_empty() {
        findings.push(format!(
            "the plaintext-tests rule found {shared:?} (and said {shared_findings:?}) in its fixture of a shared \
             test module's serving helper, where the one site is {SHARED_SITES:?}, the caller that hands it no \
             [tls]: it would certify nothing"
        ));
    }
    let mut fixture_findings = Vec::new();
    let checked = check(ALLOW_FIXTURE, &allow_list_fixture_sites(), &mut fixture_findings);
    let said = |needle: &str| fixture_findings.iter().any(|f| f.contains(needle));
    let accepted = !said("tests/a.rs:7");
    if !accepted
        || !said("tests/a.rs::gone")
        || !said("can never be listed")
        || !said(":5: `## Pending conversion`")
        || !said("`tests/b.rs | *` names a whole file")
        || !said("tests/b.rs:3")
        || checked.unlisted != 1
    {
        findings.push(format!(
            "the plaintext-tests rule's allow-list check said {fixture_findings:?} of its fixture, which must \
             accept the entry that matches, report the one nothing matches, refuse the verifier entry, refuse the \
             pending section's header and the line naming a whole file, and report the site that line would \
             have covered: it would certify nothing"
        ));
    }
    findings.len() == before
}

/// The sites [`ALLOW_FIXTURE`] is checked against.
fn allow_list_fixture_sites() -> BTreeMap<String, Vec<Site>> {
    let site = |line: usize, func: &str, rule: Rule| Site {
        line,
        func: func.to_string(),
        rule,
        what: "fixture".to_string(),
    };
    BTreeMap::from([
        ("tests/a.rs".to_string(), vec![site(7, "refused", Rule::RawSocket)]),
        ("tests/b.rs".to_string(), vec![site(3, "boots", Rule::NoHarness)]),
    ])
}

/// Every file the rule reads, `(path from the root, path)`.
fn scanned_files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut rust = Vec::new();
    if let Ok(crates) = fs::read_dir(root.join("crates")) {
        for krate in crates.flatten() {
            for dir in ["tests", "examples", "src"] {
                crate::rust_files(&krate.path().join(dir), &mut rust);
            }
        }
    }
    crate::rust_files(&root.join("xtask").join("src"), &mut rust);
    for path in rust {
        out.push((rel(root, &path), path));
    }
    for (dir, ext) in FOREIGN {
        let Ok(entries) = fs::read_dir(root.join(dir)) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().and_then(|s| s.to_str()) == Some(*ext) {
                out.push((rel(root, &path), path));
            }
        }
    }
    out.sort();
    out
}

fn rel(root: &Path, f: &Path) -> String {
    f.strip_prefix(root).unwrap_or(f).display().to_string().replace('\\', "/")
}

/// Whether `rel` is a crate's `src` or `xtask/src`: code that serves, where
/// only test code is read. The harness's is test code throughout.
fn serving_source(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let in_src = parts.len() > 2 && parts[0] == "crates" && parts[2] == "src";
    (in_src || rel.starts_with("xtask/")) && !rel.starts_with(HARNESS)
}

/// The crate whose `tests` directory holds `rel`, if one does.
fn test_crate(rel: &str) -> Option<&str> {
    let mut parts = rel.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("crates"), Some(krate), Some("tests")) => Some(krate),
        _ => None,
    }
}

/// The files of `texts` that are test code throughout: each module a
/// serving source declares out of line under a test cfg, and every module
/// such a file declares in turn. A declared module whose file is not among
/// `texts` is said, since its code went unread.
fn whole_test_modules(texts: &BTreeMap<String, String>, findings: &mut Vec<String>) -> BTreeSet<String> {
    let mut whole = BTreeSet::new();
    let mut work: Vec<(String, String, Option<String>)> = Vec::new();
    for (rel, text) in texts {
        if rel.ends_with(".rs") && serving_source(rel) {
            for (name, path) in test_items(&rust_tokens(text)).modules {
                work.push((rel.clone(), name, path));
            }
        }
    }
    while let Some((decl, name, path)) = work.pop() {
        let candidates = module_files(&decl, &name, path.as_deref());
        let Some(file) = candidates.iter().find(|c| texts.contains_key(*c)) else {
            findings.push(format!(
                "{decl} declares the test module `{name}`, and none of {candidates:?} is a file the TLS-tests rule \
                 read: its code went unscanned"
            ));
            continue;
        };
        if whole.insert(file.clone()) {
            // Every module a test module declares is test code too.
            for (inner, inner_path) in declared_modules(&rust_tokens(&texts[file])) {
                work.push((file.clone(), inner, inner_path));
            }
        }
    }
    whole
}

/// The files a module `name` declared out of line in `decl` (a path from the
/// root) may be: where its `#[path]` says, from `decl`'s directory, a `..`
/// in it followed; else
/// beside `decl` when it is a `lib.rs`, `main.rs` or `mod.rs`, and in the
/// directory named after it when it is not, as `name.rs` or `name/mod.rs`.
fn module_files(decl: &str, name: &str, path: Option<&str>) -> Vec<String> {
    let (dir, file) = decl.rsplit_once('/').unwrap_or(("", decl));
    if let Some(p) = path {
        let mut parts: Vec<&str> = dir.split('/').filter(|d| !d.is_empty()).collect();
        for part in p.split(['/', '\\']) {
            match part {
                "." | "" => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        return vec![parts.join("/")];
    }
    let base = if matches!(file, "lib.rs" | "main.rs" | "mod.rs") {
        dir.to_string()
    } else {
        format!("{dir}/{}", file.trim_end_matches(".rs"))
    };
    vec![format!("{base}/{name}.rs"), format!("{base}/{name}/mod.rs")]
}

/// Whether `rel` is one of a crate's shared test modules: a file in a
/// directory under its `tests`, such as `tests/common/mod.rs`, which the
/// test files that declare it compile in.
fn shared_module(rel: &str) -> bool {
    rel.ends_with(".rs") && test_crate(rel).is_some() && rel.split('/').count() > 4
}

/// For each crate, what its shared test modules hand the files that call
/// them: the functions that configure the harness's `[tls]` — what a test
/// that calls `common::over_tls()` configures its server with — and those
/// that serve whatever configuration they are handed, whose callers are
/// held to the rule.
fn shared_helpers(texts: &BTreeMap<String, String>) -> BTreeMap<String, Shared> {
    let modules: Vec<(&str, &str)> =
        texts.iter().filter(|(rel, _)| shared_module(rel)).map(|(rel, text)| (rel.as_str(), text.as_str())).collect();
    let mut out: BTreeMap<String, Shared> = BTreeMap::new();
    // To a fixed point: one module's helper may call another's.
    loop {
        let mut grew = false;
        for &(rel, text) in &modules {
            let krate = test_crate(rel).unwrap_or("").to_string();
            let known = out.get(&krate).cloned().unwrap_or_default();
            let found = rust_scan(text, false, true, &known).shared;
            let entry = out.entry(krate).or_default();
            for (into, names) in
                [(&mut entry.configures, found.configures), (&mut entry.serving, found.serving), (&mut entry.raw, found.raw)]
            {
                for name in names {
                    grew |= into.insert(name);
                }
            }
        }
        if !grew {
            return out;
        }
    }
}

/// The sites of one file, by what kind of source it is. `whole` when it is
/// a test module declared out of line, read throughout although it is in a
/// crate's `src`; `shared` what its crate's shared test modules hand it.
fn sites_of(rel: &str, text: &str, whole: bool, shared: &Shared) -> Vec<Site> {
    if rel.ends_with(".c") {
        return foreign_sites(text, false);
    }
    if rel.ends_with(".py") {
        return foreign_sites(text, true);
    }
    // A crate's `src` serves, so only its test code is read.
    let test_items_only = serving_source(rel) && !whole;
    let mut sites = rust_scan(text, test_items_only, shared_module(rel), shared).sites;
    if rel.starts_with(HARNESS) {
        sites.retain(|s| !matches!(s.rule, Rule::Client | Rule::RawSocket | Rule::NoHarness));
    }
    // The benchmark's source begins every TLS session its tests' arms make
    // (`floor::Target`), so a verifier replaced anywhere in it is a site.
    if test_items_only && rel.starts_with(BENCH) {
        sites.extend(rust_sites(text, false).into_iter().filter(|s| s.rule == Rule::Verifier));
        sites.sort_by(|a, b| (a.line, a.rule, &a.what).cmp(&(b.line, b.rule, &b.what)));
        sites.dedup();
    }
    sites
}

// ─── Rust ───────────────────────────────────────────────────────────────────

/// The names that put the harness's `[tls]` in a server's configuration: a
/// function that names one configures its server as production does.
const TLS_CONFIG: &[&str] = &["tls_section", "unauthenticated_config", "write_server_files"];

/// What decides whether a Bolt listener serves TLS, for rule 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// The function that starts it, or the functions that hand it its
    /// configuration: `run_server_with_config`, `serve_until_stopped`,
    /// `engram_database_serve`, a host's or a library database's
    /// `.serve`/`.serve_on`, the server binary run on a listen address, and
    /// a call of a shared test module's helper that serves what it is handed.
    ByItsFunction,
    /// Its spec: the benchmark's `Arm::boot` and `Server::boot`, whose specs
    /// rule 5 reads.
    BySpec,
}

/// What a crate's shared test modules (`tests/common/…`, `tests/support/…`)
/// hand the files that use them: the functions that configure the
/// harness's `[tls]`, and those that serve whatever configuration their
/// caller hands them.
#[derive(Debug, Clone, Default)]
struct Shared {
    configures: BTreeSet<String>,
    serving: BTreeSet<String>,
    /// Those that serve a configuration without securing it.
    raw: BTreeSet<String>,
}

/// What one scan of a Rust source found: its sites, and what it hands the
/// files of its crate when it is a shared test module.
struct Scan {
    sites: Vec<Site>,
    shared: Shared,
}

/// Every site in `text`, or in its test items alone when `test_items_only`
/// (a crate's `src`, where the rest is what serves).
fn rust_sites(text: &str, test_items_only: bool) -> Vec<Site> {
    rust_scan(text, test_items_only, false, &Shared::default()).sites
}

/// [`rust_sites`], with `shared` what its crate's shared test modules hand
/// it, and `module` when it is one of them: then a helper that serves the
/// configuration its caller hands it is no site of its own, but its
/// callers', in whichever file calls it.
fn rust_scan(text: &str, test_items_only: bool, module: bool, shared: &Shared) -> Scan {
    let t = rust_tokens(text);
    let mut scope = vec![!test_items_only; t.len()];
    if test_items_only {
        for (a, b) in test_items(&t).ranges {
            for s in scope.iter_mut().take(b).skip(a) {
                *s = true;
            }
        }
    }
    let in_scope = |i: usize| scope.get(i).copied().unwrap_or(false);
    let id = |i: usize| match t.get(i) {
        Some((RustToken::Ident(s), _)) => Some(s.as_str()),
        _ => None,
    };
    let punct = |i: usize, c: char| matches!(t.get(i), Some((RustToken::Punct(p), _)) if *p == c);
    // `X :: name (` at `i` (the `X`): a path segment, then a call.
    let path_call = |i: usize, names: &[&str]| {
        punct(i + 1, ':') && punct(i + 2, ':') && id(i + 3).is_some_and(|n| names.contains(&n)) && punct(i + 4, '(')
    };
    let after_fn = |i: usize| i > 0 && id(i - 1) == Some("fn");

    // The names `Client` and `TcpStream` go by here.
    let (mut clients, mut tcp) = (BTreeSet::from(["Client".to_string()]), BTreeSet::from(["TcpStream".to_string()]));
    let mut k = 0;
    while k < t.len() {
        if id(k) == Some("use") {
            let mut j = k + 1;
            while j < t.len() && !punct(j, ';') {
                if id(j + 1) == Some("as") {
                    if let (Some(from), Some(to)) = (id(j), id(j + 2)) {
                        if from == "Client" {
                            clients.insert(to.to_string());
                        } else if from == "TcpStream" {
                            tcp.insert(to.to_string());
                        }
                    }
                }
                j += 1;
            }
            k = j;
        }
        k += 1;
    }
    let names_socket2 = t.iter().any(|(tok, _)| matches!(tok, RustToken::Ident(s) if s == "socket2"));
    // A file with a `serve(&self, …)` method of its own calls that, not a
    // host's or a database's, when it writes `.serve(`.
    let own_serve = (0..t.len()).any(|i| {
        id(i) == Some("fn") && id(i + 1) == Some("serve") && punct(i + 2, '(') && punct(i + 3, '&') && id(i + 4) == Some("self")
    });

    let mut found: Vec<(usize, Rule, String)> = Vec::new();
    let mut listeners: Vec<(usize, String, Start)> = Vec::new();
    let mut configs: Vec<(usize, Config)> = Vec::new();
    let mut tls_text: Vec<usize> = Vec::new();
    let mut names_harness = false;
    // The server binary, by cargo's name for it or by its file name.
    let runs_the_binary = t.iter().any(
        |(tok, _)| matches!(tok, RustToken::Str(s) if s == "CARGO_BIN_EXE_engram-server" || s.starts_with("engram-server{")),
    );
    for i in 0..t.len() {
        if !in_scope(i) {
            continue;
        }
        match &t[i].0 {
            RustToken::Ident(word) => {
                let w = word.as_str();
                if w == "engram_test_tls" {
                    names_harness = true;
                }
                // 1. A client over a socket of its own, or over one it was handed.
                if clients.contains(w)
                    && path_call(i, &["connect", "connect_as", "connect_with_credentials", "over", "over_in"])
                {
                    let call = id(i + 3).unwrap_or_default();
                    found.push((i, Rule::Client, format!("{w}::{call}")));
                }
                // 2. A raw socket.
                if tcp.contains(w) && path_call(i, &["connect", "connect_timeout"]) {
                    found.push((i, Rule::RawSocket, format!("{w}::{}", id(i + 3).unwrap_or_default())));
                }
                if names_socket2
                    && matches!(w, "connect" | "connect_timeout")
                    && i > 0
                    && punct(i - 1, '.')
                    && punct(i + 1, '(')
                    && !punct(i + 2, ')')
                {
                    found.push((i, Rule::RawSocket, format!("a socket2 socket's {w}")));
                }
                // 3. The development profile.
                if w == "Profile" && punct(i + 1, ':') && punct(i + 2, ':') && id(i + 3) == Some("Development") {
                    found.push((i, Rule::Development, "Profile::Development".into()));
                }
                if matches!(w, "set_loopback_administers" | "loopback_administers") && punct(i + 1, '(') && !after_fn(i)
                {
                    found.push((i, Rule::Development, format!("{w}(")));
                }
                // 4. The plaintext allowance.
                if w == "allow_plaintext" {
                    found.push((i, Rule::AllowPlaintext, "allow_plaintext".into()));
                }
                // 5. What cannot serve TLS.
                if matches!(w, "run_server" | "run_server_with_workers") && punct(i + 1, '(') && !after_fn(i) {
                    found.push((i, Rule::PlaintextOnly, format!("{w}(")));
                }
                // Any transport but the literal `true`: a variable is a
                // plaintext session whenever it is false, which a scan cannot
                // read.
                if w == "set_transport"
                    && punct(i + 1, '(')
                    && !after_fn(i)
                    && !(id(i + 2) == Some("true") && punct(i + 3, ','))
                {
                    let what = if id(i + 2) == Some("false") {
                        "set_transport(false"
                    } else {
                        "set_transport( a transport that is not the literal true"
                    };
                    found.push((i, Rule::PlaintextOnly, what.into()));
                }
                if w == "ArmSpec" && punct(i + 1, ':') && punct(i + 2, ':') && id(i + 3) == Some("PLAINTEXT") {
                    found.push((i, Rule::PlaintextOnly, "ArmSpec::PLAINTEXT".into()));
                }
                if matches!(w, "ArmSpec" | "ServerSpec") && punct(i + 1, '{') {
                    let end = matching(&t, i + 1);
                    let mut depth = 0i64;
                    for (j, (tok, _)) in t.iter().enumerate().take(end).skip(i + 1) {
                        match tok {
                            RustToken::Punct('(' | '[' | '{') => depth += 1,
                            RustToken::Punct(')' | ']' | '}') => depth -= 1,
                            RustToken::Ident(f)
                                if f == "tls"
                                    && depth == 1
                                    && punct(j + 1, ':')
                                    && !punct(j + 2, ':')
                                    && id(j + 2) == Some("false") =>
                            {
                                found.push((j, Rule::PlaintextOnly, format!("{w} {{ tls: false }}")));
                            }
                            _ => {}
                        }
                    }
                }
                // 6. Where a Bolt listener starts.
                let by_function = (matches!(w, "run_server_with_config" | "serve_until_stopped" | "engram_database_serve")
                    && punct(i + 1, '(')
                    && !after_fn(i))
                    || ((w == "serve_on" || (w == "serve" && !own_serve))
                        && i > 0
                        && punct(i - 1, '.')
                        && punct(i + 1, '(')
                        && !punct(i + 2, ')'));
                if by_function {
                    listeners.push((i, format!("{w}("), Start::ByItsFunction));
                }
                if matches!(w, "Arm" | "Server") && path_call(i, &["boot"]) {
                    listeners.push((i, format!("{w}::boot("), Start::BySpec));
                }
                // A server configuration, and whether it has security.
                if let Some(c) = server_config(&t, i) {
                    configs.push((i, c));
                }
                // 7. A verifier that is not webpki's.
                let verifier = (w == "dangerous" && punct(i + 1, '('))
                    || (w == "danger" && punct(i + 1, ':') && punct(i + 2, ':'))
                    || matches!(
                        w,
                        "ServerCertVerifier"
                            | "with_custom_certificate_verifier"
                            | "set_certificate_verifier"
                            | "NoCertificateVerification"
                    );
                if verifier {
                    found.push((i, Rule::Verifier, w.to_string()));
                }
            }
            RustToken::Str(s) => {
                if development_text(s) {
                    found.push((i, Rule::Development, "a string setting the development profile".into()));
                }
                if s.contains("allow_plaintext") {
                    found.push((i, Rule::AllowPlaintext, "a string setting allow_plaintext".into()));
                }
                if tls_section_text(s) {
                    tls_text.push(i);
                }
                let in_bind = i >= 2 && punct(i - 1, '(') && id(i - 2) == Some("bind");
                if runs_the_binary && listen_address(s) && !in_bind && !metrics_address(&t, i) {
                    listeners.push((i, format!("the server binary run on \"{s}\""), Start::ByItsFunction));
                }
            }
            RustToken::Punct(_) => {}
        }
    }

    let items = functions(&t);
    let owner = owners(&items, t.len());
    let graph = Graph::of(&t, &items, &owner, &scope, shared);
    let mut names_tls = graph.names_tls.clone();
    for &i in &tls_text {
        if let Some(k) = owner[i] {
            names_tls[k] = true;
        }
    }
    let mut secures = graph.secures.clone();
    for &(i, c) in &configs {
        if let (Some(k), Config::Secured { rebased: true }) = (owner[i], c) {
            secures[k] = true;
        }
    }
    let configures = graph.closure(&names_tls);
    // 6. A listener no function on its way configures the harness's [tls]
    // for, its site where the configuration it serves was given — or, in a
    // shared test module, where its helper is called.
    let mut serving: BTreeSet<usize> = BTreeSet::new();
    let mut direct = vec![false; items.len()];
    for &(i, _, start) in &listeners {
        if let (Start::ByItsFunction, Some(k)) = (start, owner[i]) {
            direct[k] = true;
        }
    }
    for &(i, _) in &graph.shared_raw {
        if let Some(k) = owner[i] {
            direct[k] = true;
        }
    }
    let shared_calls = graph.shared_serving.iter().map(|&(i, ref name)| {
        (i, format!("{name}(, a shared test helper that serves the configuration it is handed"), Start::ByItsFunction)
    });
    for (i, what, start) in listeners.into_iter().chain(shared_calls) {
        match start {
            Start::BySpec => {
                if !names_harness {
                    found.push((i, Rule::NoHarness, what));
                }
            }
            Start::ByItsFunction => {
                let mut visited = BTreeSet::new();
                for (at, what) in graph.unconfigured(&items, &configures, owner[i], i, what, module, &mut visited) {
                    found.push((at, Rule::NoHarness, what));
                }
                serving.extend(visited);
            }
        }
    }
    // A configuration with no security, served by its own function or by
    // one it calls that does not secure it.
    let raw = graph.serves_raw(&items, &direct, &secures);
    for (i, c) in configs {
        if let (Config::Unsecured(what), Some(k)) = (c, owner[i]) {
            if raw[k] {
                found.push((i, Rule::NoHarness, what.to_string()));
            }
        }
    }
    // A server or session a helper makes is its caller's.
    graph.propagate(&items, &owner, &mut found);

    let mut out: Vec<Site> = found
        .into_iter()
        .map(|(i, rule, what)| Site {
            line: t[i].1,
            func: owner[i].map_or_else(|| "(top level)".to_string(), |k| items[k].name.clone()),
            rule,
            what,
        })
        .collect();
    out.sort_by(|a, b| (a.line, a.rule, &a.what).cmp(&(b.line, b.rule, &b.what)));
    out.dedup();
    let names = |keep: &dyn Fn(usize) -> bool| -> BTreeSet<String> {
        items.iter().enumerate().filter(|&(k, it)| it.func && keep(k)).map(|(_, it)| it.name.clone()).collect()
    };
    Scan {
        sites: out,
        shared: Shared {
            configures: names(&|k| configures[k]),
            serving: if module { names(&|k| serving.contains(&k) && !configures[k]) } else { BTreeSet::new() },
            raw: if module { names(&|k| raw[k]) } else { BTreeSet::new() },
        },
    }
}

/// Whether a string holds a configuration's `[tls]` section: the header,
/// then a line break, escaped or not. A needle that names the section in an
/// assertion is no configuration.
fn tls_section_text(s: &str) -> bool {
    s.match_indices("[tls]").any(|(at, _)| {
        let after = &s[at + "[tls]".len()..];
        after.starts_with("\\n") || after.starts_with('\n') || after.starts_with("\r\n")
    })
}

/// A server configuration a scan can read, and whether it has security.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Config {
    /// A `ServerConfig` literal with a security configuration, or one over
    /// a base that may have one. `rebased` when it sets the security over
    /// a configuration it was handed (`security: …, ..cfg`): it secures
    /// that configuration.
    Secured { rebased: bool },
    /// One with none: what it is.
    Unsecured(&'static str),
}

/// The server configuration that begins at token `i`, if one does: a
/// `ServerConfig { … }` literal, or `ServerConfig::default()` as a value of
/// its own. A literal has no security when it writes `security: None`, or
/// has no `security` field over the default (`..ServerConfig::default()`,
/// `..Default::default()`, or no base). `ServerConfig::default()` as a
/// literal's base, or with a field read off it, is none of these.
fn server_config(t: &[(RustToken, usize)], i: usize) -> Option<Config> {
    let id = |k: usize| match t.get(k) {
        Some((RustToken::Ident(s), _)) => Some(s.as_str()),
        _ => None,
    };
    let punct = |k: usize, c: char| matches!(t.get(k), Some((RustToken::Punct(p), _)) if *p == c);
    if id(i) != Some("ServerConfig") {
        return None;
    }
    // Where the path naming it begins: `engram_server::ServerConfig`.
    let mut head = i;
    while head >= 3 && punct(head - 1, ':') && punct(head - 2, ':') && id(head - 3).is_some() {
        head -= 3;
    }
    if punct(i + 1, ':') && punct(i + 2, ':') && id(i + 3) == Some("default") && punct(i + 4, '(') {
        let spread = head >= 2 && punct(head - 1, '.') && punct(head - 2, '.');
        let read = punct(i + 6, '.');
        return (!spread && !read).then_some(Config::Unsecured("ServerConfig::default(), which has no security configuration"));
    }
    // A type, not a literal: `-> ServerConfig {` opens a body, and `impl …
    // for ServerConfig {`, `struct ServerConfig {` are no configuration.
    let typed = head >= 2 && punct(head - 1, '>') && punct(head - 2, '-');
    if !punct(i + 1, '{') || typed || matches!(id(head.wrapping_sub(1)), Some("for" | "struct" | "impl" | "enum")) {
        return None;
    }
    let end = matching(t, i + 1);
    let mut depth = 0i64;
    let mut security: Option<bool> = None;
    let mut base_secured = false;
    let mut j = i + 1;
    while j < end {
        match &t[j].0 {
            RustToken::Punct('(' | '[' | '{') => depth += 1,
            RustToken::Punct(')' | ']' | '}') => depth -= 1,
            RustToken::Ident(f) if f == "security" && depth == 1 && (punct(j - 1, '{') || punct(j - 1, ',')) => {
                // `security: None`, `security: Some(…)` or a variable, or the
                // shorthand `security,`.
                security = Some(!(punct(j + 1, ':') && !punct(j + 2, ':') && id(j + 2) == Some("None")));
            }
            RustToken::Punct('.') if depth == 1 && punct(j + 1, '.') && (punct(j - 1, ',') || punct(j - 1, '{')) => {
                // The base the rest comes from: the default has no security,
                // any other configuration may.
                let mut last = j + 2;
                while id(last).is_some() && punct(last + 1, ':') && punct(last + 2, ':') {
                    last += 3;
                }
                let default_base = id(last) == Some("default")
                    && punct(last + 1, '(')
                    && last >= j + 5
                    && matches!(id(last - 3), Some("ServerConfig" | "Default"));
                base_secured = !default_base;
                j += 1;
            }
            _ => {}
        }
        j += 1;
    }
    match security {
        Some(false) => Some(Config::Unsecured("a ServerConfig written security: None")),
        Some(true) => Some(Config::Secured { rebased: base_secured }),
        None if base_secured => Some(Config::Secured { rebased: false }),
        None => Some(Config::Unsecured("a ServerConfig with no security field, over the default, which has none")),
    }
}

/// For each token, the item it is attributed to: the innermost function
/// holding it, and outside every function, the `const` or `static` holding
/// it.
fn owners(items: &[Item], len: usize) -> Vec<Option<usize>> {
    let mut out = vec![None; len];
    // Consts and statics first, then functions, each outermost first: the
    // innermost function is the last written.
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&k| (items[k].func, items[k].from));
    for k in order {
        for slot in out.iter_mut().take(items[k].to.saturating_add(1)).skip(items[k].from) {
            *slot = Some(k);
        }
    }
    out
}

/// For each item, the type of the `impl` (or `trait`) whose body holds it:
/// a method's, so `Type::name(` and `Self::name(` reach it and a bare
/// `name(` does not.
fn impl_types(t: &[(RustToken, usize)], items: &[Item]) -> Vec<Option<String>> {
    let id = |k: usize| match t.get(k) {
        Some((RustToken::Ident(s), _)) => Some(s.as_str()),
        _ => None,
    };
    let punct = |k: usize, c: char| matches!(t.get(k), Some((RustToken::Punct(p), _)) if *p == c);
    let mut bodies: Vec<(usize, usize, String)> = Vec::new();
    for p in 0..t.len() {
        if !matches!(id(p), Some("impl" | "trait")) {
            continue;
        }
        // The body: the first `{` at depth 0; the type: the last name before
        // it that is not in generic arguments or a `where` clause, after
        // `for` when there is one.
        let mut angle = 0i64;
        let mut name: Option<&str> = None;
        let mut j = p + 1;
        while j < t.len() {
            if punct(j, '{') && angle == 0 {
                break;
            }
            if punct(j, ';') && angle == 0 {
                name = None;
                break;
            }
            if punct(j, '<') {
                angle += 1;
            } else if punct(j, '>') && !punct(j - 1, '-') {
                angle -= 1;
            } else if id(j) == Some("for") && angle == 0 {
                name = None;
            } else if id(j) == Some("where") && angle == 0 {
                // Past the type: skip to the body.
                while j < t.len() && !punct(j, '{') {
                    j += 1;
                }
                break;
            } else if angle == 0 {
                if let Some(n) = id(j) {
                    if !matches!(n, "dyn" | "mut" | "unsafe") {
                        name = Some(n);
                    }
                }
            }
            j += 1;
        }
        if let (Some(n), true) = (name, punct(j, '{')) {
            bodies.push((j, matching(t, j), n.to_string()));
        }
    }
    items
        .iter()
        .map(|it| {
            bodies
                .iter()
                .filter(|(a, b, _)| *a < it.from && it.from <= *b)
                .max_by_key(|(a, _, _)| *a)
                .map(|(_, _, n)| n.clone())
        })
        .collect()
}

/// What each item of a file names of the others: the calls between its
/// functions and the `const`s and `static`s they read, and which of them
/// name the harness's `[tls]` themselves or secure a configuration.
struct Graph {
    /// For each item, the items it calls or reads.
    refs: Vec<BTreeSet<usize>>,
    /// Every call or read of one item by another: `(token, user, used)`.
    uses: Vec<(usize, usize, usize)>,
    /// Whether an item names the harness's `[tls]` itself, or calls a shared
    /// test module's function that does.
    names_tls: Vec<bool>,
    /// Whether a function sets a configuration's security (`cfg.security =`).
    secures: Vec<bool>,
    /// Each call of a shared test module's helper that serves what it is
    /// handed: `(token, name)`.
    shared_serving: Vec<(usize, String)>,
    /// Each call of one that serves it without securing it.
    shared_raw: Vec<(usize, String)>,
}

impl Graph {
    fn of(t: &[(RustToken, usize)], items: &[Item], owner: &[Option<usize>], scope: &[bool], shared: &Shared) -> Graph {
        let id = |k: usize| match t.get(k) {
            Some((RustToken::Ident(s), _)) => Some(s.as_str()),
            _ => None,
        };
        let punct = |k: usize, c: char| matches!(t.get(k), Some((RustToken::Punct(p), _)) if *p == c);
        let n = items.len();
        let impl_of = impl_types(t, items);
        let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (k, it) in items.iter().enumerate() {
            by_name.entry(it.name.as_str()).or_default().push(k);
        }
        // The file's own types, whose paths reach their methods; its
        // modules, whose paths reach free functions (here or shared); and in
        // each function, the closures a `let` binds, which a bare call of
        // that name then calls instead.
        let mut types: BTreeSet<&str> = BTreeSet::new();
        let mut modules: BTreeSet<&str> = BTreeSet::from(["crate", "super", "self"]);
        let mut bound: BTreeSet<(usize, &str)> = BTreeSet::new();
        for i in 0..t.len() {
            match (id(i), id(i + 1)) {
                (Some("struct" | "enum" | "trait" | "type"), Some(name)) => {
                    types.insert(name);
                }
                (Some("mod"), Some(name)) => {
                    modules.insert(name);
                }
                (Some("let"), Some(name)) => {
                    let (name, at) = if name == "mut" { (id(i + 2).unwrap_or(name), i + 3) } else { (name, i + 2) };
                    let value = if punct(at, '=') { at + 1 } else { at };
                    let value = if id(value) == Some("move") { value + 1 } else { value };
                    if let (true, Some(Some(k))) = (punct(value, '|'), owner.get(i)) {
                        bound.insert((*k, name));
                    }
                }
                _ => {}
            }
        }
        for name in impl_of.iter().flatten() {
            types.insert(name.as_str());
        }
        let mut g = Graph {
            refs: vec![BTreeSet::new(); n],
            uses: Vec::new(),
            names_tls: vec![false; n],
            secures: vec![false; n],
            shared_serving: Vec::new(),
            shared_raw: Vec::new(),
        };
        for (i, (tok, _)) in t.iter().enumerate() {
            let (Some(true), Some(Some(k)), RustToken::Ident(w)) = (scope.get(i), owner.get(i), tok) else {
                continue;
            };
            let (k, w) = (*k, w.as_str());
            if TLS_CONFIG.contains(&w) {
                g.names_tls[k] = true;
                continue;
            }
            // `cfg.security = …`: the configuration handed in is secured here.
            if w == "security" && i > 0 && punct(i - 1, '.') && punct(i + 1, '=') && !punct(i + 2, '=') {
                g.secures[k] = true;
            }
            let defines = i > 0
                && matches!(id(i - 1), Some("fn" | "const" | "static" | "struct" | "enum" | "mod" | "trait" | "type" | "let" | "mut"));
            if defines {
                continue;
            }
            let called = punct(i + 1, '(');
            let method = i > 0 && punct(i - 1, '.');
            // `seg::name`: `None` inside when what precedes the `::` is no
            // name (`Vec::<u8>::new`), which is another crate's.
            let path = (i >= 2 && punct(i - 1, ':') && punct(i - 2, ':')).then(|| id(i.wrapping_sub(3)));
            let local = by_name.get(w).map(Vec::as_slice).unwrap_or_default();
            // The items this name can reach from where it is written.
            let reached: Vec<usize> = if !called {
                // A `const` or `static` read.
                local.iter().copied().filter(|&c| !items[c].func).collect()
            } else if method {
                local.iter().copied().filter(|&c| items[c].func && impl_of[c].is_some()).collect()
            } else if let Some(seg) = path {
                let Some(seg) = seg else { continue };
                let ty = if seg == "Self" { impl_of[k].as_deref() } else { Some(seg) };
                if ty.is_some_and(|ty| types.contains(ty)) {
                    local.iter().copied().filter(|&c| items[c].func && impl_of[c].as_deref() == ty).collect()
                } else if modules.contains(seg) {
                    local.iter().copied().filter(|&c| items[c].func && impl_of[c].is_none()).collect()
                } else {
                    // Another crate's, or a type of another file's.
                    continue;
                }
            } else if bound.contains(&(k, w)) {
                // A closure or a function value this function bound.
                continue;
            } else {
                local.iter().copied().filter(|&c| items[c].func && impl_of[c].is_none()).collect()
            };
            if called && reached.is_empty() && !method && path.is_none_or(|seg| seg.is_some_and(|s| modules.contains(s))) {
                if shared.configures.contains(w) {
                    g.names_tls[k] = true;
                }
                if shared.serving.contains(w) && items[k].func {
                    g.shared_serving.push((i, w.to_string()));
                }
                if shared.raw.contains(w) && items[k].func {
                    g.shared_raw.push((i, w.to_string()));
                }
            }
            for c in reached {
                if c != k {
                    g.refs[k].insert(c);
                    g.uses.push((i, k, c));
                }
            }
        }
        g
    }

    /// Which items configure the harness's `[tls]`: those `names` says
    /// name it, and those that call or read one that does.
    fn closure(&self, names: &[bool]) -> Vec<bool> {
        let mut on = names.to_vec();
        loop {
            let mut changed = false;
            for k in 0..on.len() {
                if !on[k] && self.refs[k].iter().any(|&c| on[c]) {
                    on[k] = true;
                    changed = true;
                }
            }
            if !changed {
                return on;
            }
        }
    }

    /// Where a listener at token `i`, in item `k`, serves a configuration no
    /// function configured the harness's `[tls]` for: nowhere when `k`
    /// configures it; else where `k` is called or read, each call followed
    /// up to a function that configures it or to one nothing calls, whose
    /// call is the site. In a shared test module (`module`) a function
    /// nothing in its file calls is called from another file, where its
    /// calls are held to the rule, so it is no site here. `visited` collects
    /// the functions passed through, which serve what they are handed.
    #[allow(clippy::too_many_arguments)]
    fn unconfigured(
        &self,
        items: &[Item],
        configures: &[bool],
        k: Option<usize>,
        i: usize,
        what: String,
        module: bool,
        visited: &mut BTreeSet<usize>,
    ) -> Vec<(usize, String)> {
        let Some(k) = k else {
            return vec![(i, what)];
        };
        if configures[k] || !visited.insert(k) {
            return Vec::new();
        }
        let users: Vec<(usize, usize)> = self.uses.iter().filter(|u| u.2 == k).map(|u| (u.0, u.1)).collect();
        if users.is_empty() {
            return if module && items[k].func { Vec::new() } else { vec![(i, what)] };
        }
        let mut out = Vec::new();
        for (at, user) in users {
            let called = format!("{}(, which serves the configuration it is handed", items[k].name);
            out.extend(self.unconfigured(items, configures, Some(user), at, called, module, visited));
        }
        out
    }

    /// Which items serve a configuration they do not secure: those holding
    /// a listener (`direct`), and those that call one, unless they set the
    /// configuration's security themselves (`secures`).
    fn serves_raw(&self, items: &[Item], direct: &[bool], secures: &[bool]) -> Vec<bool> {
        let mut on: Vec<bool> = (0..items.len()).map(|k| direct[k] && !secures[k]).collect();
        loop {
            let mut changed = false;
            for k in 0..on.len() {
                if !on[k] && !secures[k] && items[k].func && self.refs[k].iter().any(|&c| on[c]) {
                    on[k] = true;
                    changed = true;
                }
            }
            if !changed {
                return on;
            }
        }
    }

    /// A call of a function holding a plaintext-only or development site is
    /// a site of that rule in its caller, and so on up: the server or
    /// session the helper makes is what the caller tests.
    fn propagate(&self, items: &[Item], owner: &[Option<usize>], found: &mut Vec<(usize, Rule, String)>) {
        const MADE_BY_HELPERS: [Rule; 2] = [Rule::PlaintextOnly, Rule::Development];
        let mut holds: BTreeSet<(usize, Rule)> = found
            .iter()
            .filter(|(_, rule, _)| MADE_BY_HELPERS.contains(rule))
            .filter_map(|&(i, rule, _)| owner[i].filter(|&k| items[k].func).map(|k| (k, rule)))
            .collect();
        let calls: Vec<(usize, usize, usize)> =
            self.uses.iter().copied().filter(|&(_, user, used)| items[user].func && items[used].func).collect();
        loop {
            let before = holds.len();
            for &(_, caller, callee) in &calls {
                for rule in MADE_BY_HELPERS {
                    if holds.contains(&(callee, rule)) {
                        holds.insert((caller, rule));
                    }
                }
            }
            if holds.len() == before {
                break;
            }
        }
        for &(i, _, callee) in &calls {
            for rule in MADE_BY_HELPERS {
                if holds.contains(&(callee, rule)) {
                    found.push((i, rule, format!("{}(, which makes a {} server or session", items[callee].name, rule.name())));
                }
            }
        }
    }
}

/// Whether a string's text sets the development profile: exactly
/// `development`, or `profile = "development"`, its quotes escaped or raw.
fn development_text(s: &str) -> bool {
    if s == "development" {
        return true;
    }
    let mut rest = s;
    while let Some(at) = rest.find("profile") {
        let after = rest[at + "profile".len()..].trim_start_matches([' ', '\t']);
        if let Some(value) = after.strip_prefix('=') {
            let value = value.trim_start_matches([' ', '\t']);
            let value = value.strip_prefix('\\').unwrap_or(value);
            if let Some(v) = value.strip_prefix(['"', '\'']) {
                if v.starts_with("development") {
                    return true;
                }
            }
        }
        rest = &rest[at + "profile".len()..];
    }
    false
}

/// Whether a string is an address a test's server listens on: an IPv4
/// address or a bracketed IPv6 one, then port 0 or a format placeholder — a
/// test's listener takes whatever port is free.
fn listen_address(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let port_ok = port == "0" || (port.starts_with('{') && port.ends_with('}'));
    let v4 = host.split('.').count() == 4 && host.split('.').all(|o| !o.is_empty() && o.len() <= 3 && o.bytes().all(|b| b.is_ascii_digit()));
    let v6 = host.starts_with('[') && host.ends_with(']');
    port_ok && (v4 || v6)
}

/// Whether the address string at `i` is the metrics listener's rather than
/// Bolt's: the value after `--metrics-addr`, a `metrics_addr` setting, or
/// the argument of a `…_weakened` check, which serves nothing.
fn metrics_address(t: &[(RustToken, usize)], i: usize) -> bool {
    let at = |k: usize| t.get(k).map(|(tok, _)| tok);
    if i >= 2
        && matches!(at(i - 1), Some(RustToken::Punct(',')))
        && matches!(at(i - 2), Some(RustToken::Str(s)) if s == "--metrics-addr")
    {
        return true;
    }
    if (i.saturating_sub(6)..i).any(|k| matches!(at(k), Some(RustToken::Ident(s)) if s == "metrics_addr")) {
        return true;
    }
    // The call the string is an argument of.
    let mut depth = 0i64;
    for k in (i.saturating_sub(64)..i).rev() {
        match at(k) {
            Some(RustToken::Punct(')' | ']' | '}')) => depth += 1,
            Some(RustToken::Punct('(' | '[' | '{')) if depth > 0 => depth -= 1,
            Some(RustToken::Punct('(')) => {
                return k > 0 && matches!(at(k - 1), Some(RustToken::Ident(f)) if f.ends_with("_weakened"));
            }
            Some(RustToken::Punct('[' | '{')) => return false,
            _ => {}
        }
    }
    false
}

/// The test items of a crate's `src` file: token ranges, and the modules
/// declared out of line among them, each `(name, its #[path] if it has
/// one)`.
struct TestItems {
    ranges: Vec<(usize, usize)>,
    modules: Vec<(String, Option<String>)>,
}

/// Whether the attribute at `i` compiles its item for tests: `#[cfg(test)]`,
/// or a `cfg(any(…))` or `cfg(all(…))` with `test` among its own arguments
/// (not under a `not(…)`). The token after it when it does.
fn test_cfg_at(t: &[(RustToken, usize)], i: usize) -> Option<usize> {
    use RustToken::{Ident, Punct};
    let is = |k: usize, want: &RustToken| t.get(k).is_some_and(|(x, _)| x == want);
    if !(is(i, &Punct('#')) && is(i + 1, &Punct('[')) && is(i + 2, &Ident("cfg".into())) && is(i + 3, &Punct('(')))
    {
        return None;
    }
    let close = matching(t, i + 3);
    if !is(close + 1, &Punct(']')) {
        return None;
    }
    let test = if close == i + 5 {
        is(i + 4, &Ident("test".into()))
    } else if matches!(t.get(i + 4), Some((Ident(f), _)) if f == "any" || f == "all") && is(i + 5, &Punct('(')) {
        let mut depth = 0i64;
        let mut named = false;
        for (tok, _) in t.iter().take(matching(t, i + 5)).skip(i + 6) {
            match tok {
                Punct('(' | '[' | '{') => depth += 1,
                Punct(')' | ']' | '}') => depth -= 1,
                Ident(s) if s == "test" && depth == 0 => named = true,
                _ => {}
            }
        }
        named
    } else {
        false
    };
    test.then_some(close + 2)
}

/// The test items among `t`: what hygiene's non-test scans leave out.
fn test_items(t: &[(RustToken, usize)]) -> TestItems {
    use RustToken::Punct;
    let mut out = TestItems {
        ranges: Vec::new(),
        modules: Vec::new(),
    };
    let mut i = 0;
    while i < t.len() {
        let Some(after) = test_cfg_at(t, i) else {
            i += 1;
            continue;
        };
        let start = i;
        if let Some(module) = out_of_line_module(t, after) {
            out.modules.push(module);
        }
        i = after;
        let mut depth = 0i64;
        while i < t.len() {
            match t[i].0 {
                Punct('(') | Punct('[') => depth += 1,
                Punct(')') | Punct(']') => depth -= 1,
                Punct(';') if depth == 0 => {
                    i += 1;
                    break;
                }
                Punct('{') if depth == 0 => {
                    i = matching(t, i) + 1;
                    break;
                }
                Punct('{') => depth += 1,
                Punct('}') => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        out.ranges.push((start, i));
    }
    out
}

/// The module declared out of line at `i`, past its other attributes and
/// its visibility: `(name, its #[path])`, or `None` when the item there is
/// not `mod name;`.
fn out_of_line_module(t: &[(RustToken, usize)], mut i: usize) -> Option<(String, Option<String>)> {
    use RustToken::{Ident, Punct, Str};
    let mut path = None;
    while matches!(t.get(i), Some((Punct('#'), _))) && matches!(t.get(i + 1), Some((Punct('['), _))) {
        let close = matching(t, i + 1);
        if let (Some((Ident(a), _)), Some((Punct('='), _)), Some((Str(p), _))) = (t.get(i + 2), t.get(i + 3), t.get(i + 4)) {
            if a == "path" {
                path = Some(p.clone());
            }
        }
        i = close + 1;
    }
    if matches!(t.get(i), Some((Ident(v), _)) if v == "pub") {
        i += 1;
        if matches!(t.get(i), Some((Punct('('), _))) {
            i = matching(t, i) + 1;
        }
    }
    match (t.get(i), t.get(i + 1), t.get(i + 2)) {
        (Some((Ident(m), _)), Some((Ident(name), _)), Some((Punct(';'), _))) if m == "mod" => Some((name.clone(), path)),
        _ => None,
    }
}

/// Every module `t` declares out of line, whatever its attributes: in a
/// test module's file, each is test code too.
fn declared_modules(t: &[(RustToken, usize)]) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        // The start of an item: the file's, or after one ends.
        let item_start = i == 0 || matches!(t[i - 1].0, RustToken::Punct(';' | '}' | ']'));
        if item_start {
            if let Some(m) = out_of_line_module(t, i) {
                out.push(m);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// An item a site can be attributed to: its name, its tokens, and whether it
/// is a function (rather than a `const` or `static`).
struct Item {
    name: String,
    from: usize,
    to: usize,
    func: bool,
}

/// Every function body in `t`, and every `const` and `static` item.
fn functions(t: &[(RustToken, usize)]) -> Vec<Item> {
    let id = |i: usize| match t.get(i) {
        Some((RustToken::Ident(s), _)) => Some(s.as_str()),
        _ => None,
    };
    let mut out = Vec::new();
    for i in 0..t.len() {
        let kind = id(i);
        let Some(name) = id(i + 1) else { continue };
        if kind == Some("fn") {
            // The body: the first `{` at depth 0 before any `;` at depth 0.
            let mut depth = 0i64;
            let mut j = i + 2;
            while j < t.len() {
                match t[j].0 {
                    RustToken::Punct('(' | '[') => depth += 1,
                    RustToken::Punct(')' | ']') => depth -= 1,
                    RustToken::Punct(';') if depth == 0 => break,
                    RustToken::Punct('{') if depth == 0 => {
                        out.push(Item {
                            name: name.to_string(),
                            from: j,
                            to: matching(t, j),
                            func: true,
                        });
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        } else if matches!(kind, Some("const" | "static")) && name != "fn" {
            let mut j = i + 2;
            let mut depth = 0i64;
            while j < t.len() {
                match t[j].0 {
                    RustToken::Punct('(' | '[' | '{') => depth += 1,
                    RustToken::Punct(')' | ']' | '}') => depth -= 1,
                    RustToken::Punct(';') if depth == 0 => break,
                    _ => {}
                }
                j += 1;
            }
            out.push(Item {
                name: name.to_string(),
                from: i,
                to: j,
                func: false,
            });
        }
    }
    out
}

// ─── C and Python ───────────────────────────────────────────────────────────

/// A token of a C or Python source: comments dropped, a string's contents
/// kept.
#[derive(Debug, Clone, PartialEq)]
enum Foreign {
    Ident(String),
    Str(String),
    Punct(char),
}

/// The sites of a C source, or of a Python one when `python`: the strings
/// rules 3 and 4 read, a socket connected (rule 2), and a database served
/// with no security option (rule 6).
fn foreign_sites(text: &str, python: bool) -> Vec<Site> {
    let t = foreign_tokens(text, python);
    let funcs = foreign_functions(text, &t, python);
    let id = |i: usize| match t.get(i) {
        Some((Foreign::Ident(s), _)) => Some(s.as_str()),
        _ => None,
    };
    let punct = |i: usize, c: char| matches!(t.get(i), Some((Foreign::Punct(p), _)) if *p == c);
    let secured = t
        .iter()
        .any(|(k, _)| matches!(k, Foreign::Str(s) if s.contains("security.file") || s.contains("security.toml")));
    let mut out = Vec::new();
    let mut push = |i: usize, rule: Rule, what: &str| {
        let line = t[i].1;
        out.push(Site {
            line,
            func: funcs.get(&line).cloned().unwrap_or_else(|| "(top level)".into()),
            rule,
            what: what.to_string(),
        });
    };
    for (i, (tok, _)) in t.iter().enumerate() {
        match tok {
            Foreign::Str(s) => {
                if development_text(s) {
                    push(i, Rule::Development, "a string setting the development profile");
                }
                if s.contains("allow_plaintext") {
                    push(i, Rule::AllowPlaintext, "a string setting allow_plaintext");
                }
            }
            Foreign::Ident(w) => {
                let called = punct(i + 1, '(');
                let method = i > 0 && punct(i - 1, '.');
                let arrow = i > 1 && punct(i - 1, '>') && punct(i - 2, '-');
                if w == "allow_plaintext" {
                    push(i, Rule::AllowPlaintext, "allow_plaintext");
                }
                let socket = if python {
                    called && (w == "create_connection" || (w == "connect" && method))
                } else {
                    called && w == "connect" && !method && !arrow
                };
                if socket {
                    push(i, Rule::RawSocket, "a socket connected");
                }
                if w == "engram_database_serve" && called && !secured && id(i.wrapping_sub(1)) != Some("def") {
                    push(i, Rule::NoHarness, "engram_database_serve with no security.file or security.toml option");
                }
            }
            Foreign::Punct(_) => {}
        }
    }
    out.sort_by_key(|s| (s.line, s.rule));
    out
}

fn foreign_tokens(text: &str, python: bool) -> Vec<(Foreign, usize)> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    while i < c.len() {
        let ch = c[i];
        let at = line;
        if ch == '\n' {
            line += 1;
            i += 1;
        } else if ch.is_whitespace() {
            i += 1;
        } else if (python && ch == '#') || (!python && ch == '/' && c.get(i + 1) == Some(&'/')) {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if !python && ch == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                if c[i] == '\n' {
                    line += 1;
                }
                i += 1;
            }
            i += 2;
        } else if ch == '"' || (python && ch == '\'') {
            let triple = python && c.get(i + 1) == Some(&ch) && c.get(i + 2) == Some(&ch);
            let quote_len = if triple { 3 } else { 1 };
            i += quote_len;
            let mut s = String::new();
            while i < c.len() {
                if c[i] == '\\' && i + 1 < c.len() {
                    s.push(c[i]);
                    s.push(c[i + 1]);
                    i += 2;
                    continue;
                }
                let closes = if triple {
                    c[i] == ch && c.get(i + 1) == Some(&ch) && c.get(i + 2) == Some(&ch)
                } else {
                    c[i] == ch || (!python && c[i] == '\n')
                };
                if closes {
                    break;
                }
                if c[i] == '\n' {
                    line += 1;
                }
                s.push(c[i]);
                i += 1;
            }
            i += quote_len;
            out.push((Foreign::Str(s), at));
        } else if !python && ch == '\'' {
            // A character literal.
            i += if c.get(i + 1) == Some(&'\\') { 4 } else { 3 };
        } else if ch.is_alphanumeric() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push((Foreign::Ident(c[start..i].iter().collect()), at));
        } else {
            out.push((Foreign::Punct(ch), at));
            i += 1;
        }
    }
    out
}

/// For each line inside a function, the function's name: in C, a body
/// opened at depth 0 after a parameter list; in Python, a `def` and the
/// lines indented under it.
fn foreign_functions(text: &str, t: &[(Foreign, usize)], python: bool) -> BTreeMap<usize, String> {
    let mut out = BTreeMap::new();
    if python {
        let mut open: Vec<(usize, String)> = Vec::new();
        for (n, l) in text.lines().enumerate() {
            let indent = l.len() - l.trim_start().len();
            if l.trim().is_empty() {
                continue;
            }
            while open.last().is_some_and(|(at, _)| indent <= *at) {
                open.pop();
            }
            if let Some(rest) = l.trim_start().strip_prefix("def ") {
                let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                open.push((indent, name));
            }
            if let Some((_, name)) = open.last() {
                out.insert(n + 1, name.clone());
            }
        }
        return out;
    }
    let mut depth = 0i64;
    let mut last_call: Option<String> = None;
    let mut current: Option<(String, usize)> = None;
    for (k, (tok, line)) in t.iter().enumerate() {
        match tok {
            Foreign::Punct('{') => {
                if depth == 0 && k > 0 && t[k - 1].0 == Foreign::Punct(')') {
                    current = last_call.clone().map(|n| (n, *line));
                }
                depth += 1;
            }
            Foreign::Punct('}') => {
                depth -= 1;
                if depth == 0 {
                    if let Some((name, from)) = current.take() {
                        for l in from..=*line {
                            out.insert(l, name.clone());
                        }
                    }
                }
            }
            Foreign::Ident(w) if depth == 0 && matches!(t.get(k + 1), Some((Foreign::Punct('('), _))) => {
                last_call = Some(w.clone());
            }
            _ => {}
        }
    }
    out
}

// ─── The allow-list ─────────────────────────────────────────────────────────

/// What [`check`] counted.
struct Checked {
    listed: usize,
    unlisted: usize,
}

/// Hold `sites` to `list`: every site listed by its function and rule, and
/// every line of the list well formed and used. A whole file is never
/// listed: neither a line naming one nor a section of files left to convert.
fn check(list: &str, sites: &BTreeMap<String, Vec<Site>>, findings: &mut Vec<String>) -> Checked {
    let mut entries: BTreeMap<(String, String, Rule), usize> = BTreeMap::new();
    for (n, raw) in list.lines().enumerate() {
        let line_no = n + 1;
        let l = raw.trim();
        if l.to_ascii_lowercase().starts_with(PENDING) {
            findings.push(format!(
                "{LIST}:{line_no}: `{l}` opens a section of whole files left to convert, and every test is converted: \
                 a test that reaches its server in the clear is moved onto the harness, or, if it tests the plaintext \
                 policy itself, listed by function with why"
            ));
            continue;
        }
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = l.splitn(3, " | ").map(str::trim).collect();
        let [target, rules, why] = parts.as_slice() else {
            findings.push(format!("{LIST}:{line_no}: `{l}` is not `path::fn | rule[,rule] | why`"));
            continue;
        };
        if why.is_empty() {
            findings.push(format!("{LIST}:{line_no}: {target} gives no reason: an exception says why it is one"));
        }
        if *rules == "*" {
            findings.push(format!(
                "{LIST}:{line_no}: `{target} | *` names a whole file, and covers none of its sites: an exception names \
                 one function and the rules it breaks"
            ));
            continue;
        }
        let Some((file, func)) = target.split_once("::") else {
            findings.push(format!(
                "{LIST}:{line_no}: `{target}` names no function: an exception is `path::fn`, never a file"
            ));
            continue;
        };
        for name in rules.split(',').map(str::trim) {
            match Rule::parse(name) {
                None => findings.push(format!(
                    "{LIST}:{line_no}: `{name}` is not a rule (the rules are {})",
                    Rule::ALL.map(Rule::name).join(", ")
                )),
                Some(Rule::Verifier) => findings.push(format!(
                    "{LIST}:{line_no}: {target} lists the verifier rule, which can never be listed: a test that \
                     accepts a certificate it did not verify tests nothing of TLS"
                )),
                Some(rule) => {
                    if entries.insert((file.to_string(), func.to_string(), rule), line_no).is_some() {
                        findings.push(format!("{LIST}:{line_no}: {target} | {name} is listed twice"));
                    }
                }
            }
        }
    }

    let mut unlisted = 0usize;
    let mut used: BTreeSet<(String, String, Rule)> = BTreeSet::new();
    for (file, found) in sites {
        for s in found {
            let key = (file.clone(), s.func.clone(), s.rule);
            if s.rule == Rule::Verifier {
                unlisted += 1;
                findings.push(format!("{file}:{}, in {}: {} ({}).", s.line, s.func, s.rule.why(), s.what));
                continue;
            }
            if entries.contains_key(&key) {
                used.insert(key);
                continue;
            }
            unlisted += 1;
            findings.push(format!(
                "{file}:{}, in {}: {} ({}). If it tests the plaintext policy itself, list `{file}::{} | {}` in {LIST} \
                 with why.",
                s.line,
                s.func,
                s.rule.why(),
                s.what,
                s.func,
                s.rule.name()
            ));
        }
    }
    for ((file, func, rule), line_no) in &entries {
        if used.contains(&(file.clone(), func.clone(), *rule)) {
            continue;
        }
        let gone = !sites.get(file).is_some_and(|f| f.iter().any(|s| &s.func == func));
        findings.push(format!(
            "{LIST}:{line_no}: {file}::{func} | {} {}: a list of exceptions nobody uses is a list nobody reads",
            rule.name(),
            if gone { "names a function with no plaintext site" } else { "is listed, and the function has no site of that rule" }
        ));
    }
    Checked {
        listed: entries.len(),
        unlisted,
    }
}
