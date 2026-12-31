//! The documentation gate — "the book still describes this engine".
//!
//! # Why a gate rather than a review
//!
//! Documentation rots in a way code does not, because nothing dereferences it.
//! A renamed flag breaks a caller; a renamed flag described in prose breaks
//! nobody, and the prose stays wrong until a reader is confused enough to
//! report it. That is the failure mode this gate exists for.
//!
//! It checks eight things, and each is a promise the book makes that the tree
//! can contradict:
//!
//! | check | the promise |
//! |---|---|
//! | orphans | every page is reachable from `SUMMARY.md` |
//! | links | every intra-book link resolves to a page that exists |
//! | reference | the CLI reference names every flag the CLI parses |
//! | usage | `--help` names exactly the flags the CLI parses |
//! | taken | the binary's tables of the flags it takes, outside which it refuses every argument, hold exactly the flags its code reads |
//! | verification | a release is verified against one exact signing identity |
//! | surfaces | every capability the book names is reached from a statement, a configuration key, a subcommand, a command-like flag or a procedure, and tested through it |
//! | quotes | every message a page quotes the server, the library or the engine saying is one a string of the source says |
//!
//! # The surface check holds the book to a register
//!
//! A capability the book describes and nothing in the server reaches is a
//! promise the server breaks, and no reader can tell it from one it keeps.
//! `xtask/surfaces.txt` has a row for every administrative statement,
//! configuration key, `engram-server` subcommand and command-like flag the
//! book's using and reference chapters name, and every procedure a `CALL`
//! reaches, with the surface that reaches it and the test that drives it
//! there (remediation plan G7), or a reason listed in place of the test,
//! held to an allowance (`UNTESTED_ROWS`). The check runs four ways: from
//! the book (a capability a page names has a row), from the grammar (every
//! statement form a variant of `AdminCmd` writes in its doc has a row that
//! matches it, and a `cypher` line the grammar cannot begin is refused
//! whatever word it opens with), from the procedure catalogue (every
//! procedure it declares has a row: the book names the algorithms as a
//! grid), and from the register (a key is a field of the table its section
//! is read into, a subcommand is matched by the server, a flag is parsed by
//! the CLI, a procedure is declared by the catalogue, and a row's test
//! exists, is built and run, is the server's or the library's
//! ([`END_TO_END_CRATES`]), reaches the server or the library itself
//! ([`END_TO_END_ENTRIES`]) unless it is one of the in-process rows listed as
//! debt ([`IN_PROCESS_ROWS`]), and itself sends or writes the surface). It
//! proves itself on a canary on every run: a row with no surface, one naming
//! a test that does not exist, one naming an engine crate's test, one naming
//! a server's test that drives the engine directly, and a statement the
//! grammar lacks must each be refused, and a whole row taken.
//!
//! What it reads of a page is mechanical: the lines of its `cypher` blocks
//! and its code spans for statements, its key tables and `toml` blocks for
//! keys, `engram-server WORD` and the CLI reference's `command` rows for
//! subcommands, a table row that says its flag does its work and exits for
//! command-like flags, and `CALL name` and a code span naming a procedure
//! for procedures. A capability described only in prose is not seen, a row
//! holds a statement's form and words rather than each variant the parser
//! takes (engram-cypher's own test parses every concrete statement the book
//! shows), and a test that reaches its surface is not thereby shown to
//! pass: `cargo test` runs it. Keys whose tests reach only the parsed
//! configuration are marked as such, counted, and held to an allowance.
//!
//! The verification check covers both of a release's proofs: its signature,
//! checked with `cosign verify-blob`, and its build-provenance attestation,
//! checked with the GitHub CLI. Where a workflow signs the release, a workflow
//! must attest it, and the book's security page must give the reader both
//! commands.
//!
//! # The verification check refuses a pattern, anywhere
//!
//! A keyless signature is only as specific as the identity it is checked
//! against. The command this project once published matched the release
//! workflow's PATH with a regular expression — and a workflow of that name in
//! any repository on GitHub gets a certificate that matches it, so anyone could
//! sign an asset that passed. The workflow's own verification step pinned the
//! repository correctly; the instructions people follow did not. So no page of
//! the book, no `SECURITY.md`, and no workflow (the release workflow runs the
//! reader's command on every asset before publishing) may name cosign's
//! pattern flags at all.
//!
//! The attestation's command is held to the same standard. Every
//! `gh attestation verify` given with arguments, or `gh at verify` by the
//! CLI's alias, must name the repository (`--repo`) and the exact signer
//! (`--cert-identity`, the release workflow at the release's tag), and give
//! no flag but those [`ATTESTATION_ALLOWED_FLAGS`] lists, each of which
//! narrows the check or shapes what it prints. Every other is refused by
//! name, those known to widen the trust with their reason: a regular
//! expression, `--signer-workflow` (which the CLI matches as a prefix, so the
//! same workflow at any ref passes), `--signer-repo`, `--owner`, or
//! `--custom-trusted-root` (a root handed to the reader certifies whatever
//! identity its holder mints). The command named without arguments, in
//! prose, is a mention and is not held to it.
//!
//! And the two pages a reader copies the commands from, `SECURITY.md` and the
//! book's security page, name the one repository releases are built, signed
//! and tagged in, [`RELEASE_REPOSITORY`], exactly, in every verification
//! command they give: a placeholder or any other repository is refused.
//!
//! # The flag check is bidirectional on purpose
//!
//! A one-way check — "every documented flag exists" — passes a reference that
//! documents three of forty flags. Only the other direction finds the state
//! this repository was actually in: eight flags parsed by `main.rs` and absent
//! from its own `USAGE` string, so `--help` was wrong about the very program
//! printing it.
//!
//! So is the check that the binary takes the flags it reads. It refuses
//! every argument outside its flag tables (ledger L-1685): a flag a table
//! holds and its command never reads would be taken and ignored, and one a
//! command reads that its own table does not hold would be refused. Each
//! table is held to its own command's code, not to the whole file's, or a
//! flag one command takes and only another reads passes. The audit trail's
//! commands, which the library runs as the binary does
//! (`engram::tools::audit`), and `open-export` hold their command lines to
//! tables in their own modules ([`CLI_COMMAND_SOURCES`], ledger L-1779):
//! each is held to its command's code the same way, a module with none is a
//! finding, and what they take is parsed as `main.rs`'s flags are, so
//! `--help` and the reference name it, and a finding names the file that
//! takes the flag ([`cli_flag_findings`]).
//!
//! # What this gate deliberately does NOT check
//!
//! That the prose is true. No gate can. It checks the mechanical claims — the
//! ones with a right answer in the tree — so a human reading the book spends
//! their attention on the sentences rather than on the tables.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub struct Report {
    pub passed: bool,
    pub scanned: String,
    pub findings: Vec<String>,
}

/// Where the book lives, relative to the repository root.
const BOOK_SRC: &str = "docs/book/src";
/// The CLI whose flags the reference must agree with.
const CLI_SOURCE: &str = "crates/engram-server/src/main.rs";
/// The modules of the binary's commands that hold their command lines to
/// flag tables of their own, as `main.rs`'s commands do (ledger L-1779):
/// `audit verify|quarantine`, which the library runs as the binary does
/// (`engram::tools::audit`), and `open-export`. Each is read as
/// [`CLI_SOURCE`] is, its test modules left out ([`without_test_modules`]).
const CLI_COMMAND_SOURCES: [&str; 2] = ["crates/engram-server/src/audit.rs", "crates/engram-server/src/export.rs"];
/// The page that must name every flag.
const CLI_REFERENCE: &str = "docs/book/src/reference/cli.md";
/// The security policy, which carries the release-verification command beside
/// the book's copy of it.
const SECURITY_POLICY: &str = "SECURITY.md";
/// Where the release workflow, which runs the verification command on every
/// asset before it publishes them, lives.
const WORKFLOWS: &str = ".github/workflows";
/// cosign's flags that take a regular expression where the signing identity
/// belongs. Either one widens "this repository's release workflow at this tag"
/// to whatever else the pattern happens to match.
const IDENTITY_PATTERN_FLAGS: &[&str] =
    &["certificate-identity-regexp", "certificate-oidc-issuer-regexp"];
/// The docs-to-surface register (remediation plan G7): a row for every
/// capability the book names, the surface that reaches it, and the test that
/// drives it there.
const SURFACES: &str = "xtask/surfaces.txt";
/// The administrative grammar, whose statement forms decide which lines of
/// the book are administrative statements.
const ADMIN_GRAMMAR: &str = "crates/engram-cypher/src/admin.rs";
/// The configuration file's parser: every key the book names is a field of it.
const CONFIG_SOURCE: &str = "crates/engram-server/src/config.rs";
/// The server's source, where its subcommands are matched.
const SERVER_SOURCE: &str = "crates/engram-server/src";
/// The chapters whose capabilities the register holds: what an operator runs,
/// and what the reference promises.
const CAPABILITY_CHAPTERS: [&str; 2] = ["using/", "reference/"];
/// Words a line of a `cypher` block opens with that belong to the query
/// language, its schema commands, or a clause carried over from the line
/// before. Any other capitalised word opening such a line opens a statement,
/// and it must be one the administrative grammar has. A new clause in the
/// book's examples fails here by name, and its word belongs in this list.
const QUERY_WORDS: &[&str] = &[
    "AND", "AS", "CALL", "CASE", "CREATE", "CYPHER", "DELETE", "DETACH", "DROP", "ELSE", "END", "EXPLAIN",
    "FILTER", "FOR", "FOREACH", "INSERT", "LET", "LIMIT", "LOAD", "MATCH", "MERGE", "NOT", "ON", "OPTIONAL", "OPTIONS", "OR",
    "ORDER", "PROFILE", "REMOVE", "RETURN", "SEARCH", "SET", "SHOW", "SKIP", "TERMINATE", "THEN", "UNION",
    "UNWIND", "USE", "VECTOR", "WHEN", "WHERE", "WITH", "XOR", "YIELD",
];
/// The two words a line of a `cypher` block opens with that belong to the
/// query language: its schema commands and its two-word clauses. A line
/// opening with two capitalised words is held to the grammar whatever its
/// first word, so `SET LEGAL HOLD` and `SHOW LEGAL HOLDS` are refused where
/// the grammar has neither although `SET` and `SHOW` open clauses as well.
/// A new two-word clause in the book's examples fails here by name, and its
/// pair belongs in this list.
const QUERY_HEADS: &[&str] = &[
    "CREATE CONSTRAINT", "CREATE FULLTEXT", "CREATE INDEX", "CREATE POINT", "CREATE RANGE", "CREATE SPARSE", "CREATE TRIGRAM",
    "CREATE VECTOR", "DETACH DELETE", "DROP CONSTRAINT", "DROP INDEX", "LOAD CSV", "MATCH REPEATABLE",
    "OPTIONAL CALL", "OPTIONAL MATCH", "ORDER BY", "RETURN DISTINCT", "SHOW CONSTRAINTS", "SHOW FUNCTIONS", "SHOW INDEXES",
    "SHOW PROCEDURES", "SHOW TRANSACTIONS", "SHOW VECTOR", "TERMINATE TRANSACTIONS", "USE NAMESPACE", "VECTOR INDEX",
];
/// The struct the configuration file's top level is read into, from which
/// every section's table is found by the field it is read into.
const CONFIG_ROOT: &str = "FileRoot";
/// Configuration rows the register holds at the parse level only
/// (`configuration-parse`): keys whose test reads them back from the parsed
/// configuration, or from what the boot reports, and that no test yet shows
/// the server acting on. The register holds exactly this many: a new one
/// fails the gate unless this is raised beside it, in the open, and a row
/// moved onto a test that serves from a file setting its key fails it until
/// this is lowered.
const PARSE_LEVEL_ROWS: usize = 0;
/// Rows the register holds with a listed reason in place of an end-to-end
/// test (`untested: why`): exactly this many, so a new one fails the gate
/// unless this is raised beside it, in the open, and a row given a test
/// lowers it.
const UNTESTED_ROWS: usize = 0;
/// Rows of what the tree holds and nothing serves yet, each with what it
/// waits for (`unserved: why`): no page names it and no test drives it
/// through its surface, for there is no way there. Exactly this many, as
/// [`UNTESTED_ROWS`]: a new one is raised beside it, in the open. A page that
/// names one fails the gate, so the row is given its test with the page.
const UNSERVED_ROWS: usize = 0;
/// The crates whose tests reach a capability as a client or a program does:
/// the server, over Bolt or by running its binary, and the embedded library.
/// A row's test is one of theirs. An engine crate's test calls the engine's
/// own API, with no session, no principal and no grant between it and what
/// it drives, so it holds no row however well it drives one.
const END_TO_END_CRATES: [&str; 2] = ["crates/engram-server/", "crates/engram/"];
/// How a row's test reaches the server or the library, as a client or a
/// program does: a connection of the shared TLS harness, as a driver opens a
/// session over Bolt; the `engram-server` binary cargo built; or the embedded
/// library's `Database`. A test of [`END_TO_END_CRATES`] that names none of
/// these in itself or in a helper it calls there drives something else: the
/// engine's own API, most often, a `Graph` and `run_stmt` with no server,
/// session or library between them (ledger L-1619).
const END_TO_END_ENTRIES: Entries<'static> = Entries {
    names: &[
        ("engram_test_tls", "connect"),
        ("engram_test_tls", "connect_as"),
        ("engram_test_tls", "connect_checked"),
        ("engram_test_tls", "connect_in"),
        ("engram_test_tls", "connect_with"),
        ("engram_test_tls", "connect_with_credentials"),
        ("engram_test_tls", "handshake"),
        ("engram_test_tls", "stream"),
        ("engram_test_tls", "stream_from"),
        ("engram_test_tls", "stream_from_with"),
        ("engram_test_tls", "stream_over"),
        ("engram_test_tls", "stream_with"),
        // The test's own helper that finds the binary beside its own.
        ("", "server_bin"),
        ("engram", "Database"),
    ],
    strings: &["CARGO_BIN_EXE_engram-server"],
};
/// The engine's own statement API: a row's test that reaches neither the
/// server nor the library and calls one of these drove the engine directly,
/// and the finding says so.
const ENGINE_ENTRY_POINTS: [&str; 2] = ["run_stmt", "run_query"];
/// Rows whose test drives the server crate's own subsystems in-process, with
/// no server booted — the audit trail started from the parsed configuration
/// (`engram_server::audit::start`), the key ring opened from it, a data
/// directory prepared and its store opened — each debt the reach rule above
/// holds exactly: a row not listed must reach the server or the library, and
/// a listed row whose test comes to reach one is a finding until it is taken
/// off. One is listed; the twelve that were (the audit trail's settings,
/// `[keys] max_resident_keys` and `[encryption] at_rest`) are each held by a
/// test of a server booted and reached over TLS, or of the shipped binary
/// (ledger L-1722). A row added here is debt again, said by name: the longest
/// pin is asked over a connection to a host started in the test's own process.
const IN_PROCESS_ROWS: &[&str] = &["[limits] snapshot_pin_max_secs"];
/// The procedure catalogue: every procedure a `CALL` reaches, by the name
/// the book writes.
const PROCEDURE_CATALOGUE: &str = "crates/engram-proc/src/lib.rs";
/// The pages that tell a reader how to verify a release, relative to the
/// root: the book's security page and the security policy. Where a workflow
/// signs the release, each must give the attestation's command beside the
/// signature's.
const VERIFICATION_PAGES: &[&str] = &["docs/book/src/using/security.md", SECURITY_POLICY];
/// The GitHub CLI's command that checks a release asset's build-provenance
/// attestation.
const ATTESTATION_CHECK: &str = "gh attestation verify";
/// The same command by the CLI's alias for `attestation`, which runs it all
/// the same.
const ATTESTATION_CHECK_ALIAS: &str = "gh at verify";
/// The GitHub CLI's flags that check an attestation against something wider
/// than one repository's release workflow at one ref, and how much wider.
const ATTESTATION_LOOSE_FLAGS: &[(&str, &str)] = &[
    ("--cert-identity-regex", "takes a regular expression where the signing identity belongs"),
    ("-i", "takes a regular expression where the signing identity belongs"),
    (
        "--signer-workflow",
        "names a workflow the CLI matches as a prefix, so that workflow at any ref, a branch \
         included, passes, and so does any workflow whose path begins with it",
    ),
    ("--signer-repo", "accepts any workflow of that repository"),
    ("--owner", "accepts any repository of that owner"),
    ("-o", "accepts any repository of that owner"),
    (
        "--custom-trusted-root",
        "trusts whatever root it is handed, so any identity can be minted, the exact one included",
    ),
];
/// The GitHub CLI's flags the release check may give (the owner's decision,
/// 2026-10-17, item 44): each narrows the check or shapes what it prints, and
/// none widens which repository, workflow, ref or root it trusts. Any other
/// flag is refused by name, with [`ATTESTATION_LOOSE_FLAGS`]'s reason where it
/// has one: a deny-list passes every flag it does not know, the ones the CLI
/// adds later among them, and `--hostname` (which trust domain is asked) or
/// `--cert-oidc-issuer` could widen the trust behind an exact
/// `--cert-identity`.
const ATTESTATION_ALLOWED_FLAGS: &[&str] = &[
    "--repo",
    "-R",
    "--cert-identity",
    "--bundle",
    "-b",
    "--deny-self-hosted-runners",
    "--predicate-type",
    "--source-ref",
    "--source-digest",
    "--signer-digest",
    "--digest-alg",
    "-d",
    "--format",
    "--jq",
    "--template",
    "--limit",
    "-L",
    "--no-public-good",
];

pub fn run(root: &Path) -> Report {
    let src = root.join(BOOK_SRC);
    if !src.is_dir() {
        return Report {
            passed: false,
            scanned: format!("{BOOK_SRC} does not exist"),
            findings: vec![format!(
                "the book source directory `{BOOK_SRC}` is absent — this gate cannot \
                 report a clean book it never found"
            )],
        };
    }

    let mut findings = Vec::new();

    // ── Every markdown file under the book, on disk ────────────────────────
    let mut on_disk: BTreeSet<String> = BTreeSet::new();
    collect_markdown(&src, &src, &mut on_disk);

    // ── Every page SUMMARY.md links to ─────────────────────────────────────
    //
    // A tree can carry the CLI reference WITHOUT the rest of the book — the
    // ship tree is exactly that, `docs/book/src/reference/cli.md` and nothing
    // else — and refusing to run there is how this gate came to be absent
    // from every shipped revision while the CLI reference drifted four flags
    // out of date. So a missing SUMMARY.md skips the two chapter checks and
    // runs the flag check regardless.
    //
    // It is skipped LOUDLY. `scanned` says on every run whether the chapter
    // half was checked, because a gate that quietly narrows what it examines
    // and still prints PASS is the exact failure this gate exists to catch:
    // the reader sees the verdict, not the scope.
    let summary = fs::read_to_string(src.join("SUMMARY.md")).ok();
    if let Some(summary) = &summary {
        let listed: BTreeSet<String> = links_in(summary)
            .into_iter()
            .filter(|l| l.ends_with(".md"))
            .map(|l| normalise(&l))
            .collect();

        // ── Orphans: on disk, unreachable from SUMMARY ─────────────────────
        for f in on_disk.difference(&listed) {
            if f == "SUMMARY.md" {
                continue;
            }
            findings.push(format!(
                "{f} — a page no chapter links to; unreachable in the built book. Add it to \
                 SUMMARY.md or delete it"
            ));
        }

        // ── Listed but absent ──────────────────────────────────────────────
        for f in listed.difference(&on_disk) {
            findings.push(format!("SUMMARY.md links to {f}, which does not exist"));
        }
    }

    // ── Intra-book links from every page ───────────────────────────────────
    //
    // Also gated on the book being present, and for the same reason as the
    // chapter checks: on a tree carrying ONE page of the book, a link to a
    // sibling chapter is not dead, the sibling is simply not in this tree.
    // Reporting those as broken would make the gate unrunnable exactly where
    // it is most needed, and a gate people cannot run is a gate people delete.
    let mut links_checked = 0usize;
    let mut anchors_checked = 0usize;
    // Every page's anchors, read once: a link to `page.md#section` is dead
    // when the page has no such section, and a heading that was reworded is
    // how that happens — the page is still there, so a check of the page
    // alone passes.
    let mut anchors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for page in on_disk.iter().filter(|_| summary.is_some()) {
        if let Ok(text) = fs::read_to_string(src.join(page)) {
            anchors.insert(page.clone(), anchors_in(&text));
        }
    }
    for page in on_disk.iter().filter(|_| summary.is_some()) {
        let Ok(text) = fs::read_to_string(src.join(page)) else {
            findings.push(format!("{page} — unreadable"));
            continue;
        };
        let dir = Path::new(page)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        for link in links_in(&text) {
            // External URLs and the generated rustdoc under ../api are out
            // of scope: the first is not ours to resolve, the second does
            // not exist until `cargo doc` has run.
            if link.starts_with("http://")
                || link.starts_with("https://")
                || link.starts_with("mailto:")
                || link.contains("/api/")
            {
                continue;
            }
            let (target, anchor) = match link.split_once('#') {
                Some((t, a)) => (t, Some(a)),
                None => (link.as_str(), None),
            };
            // `#section` alone is a section of the page it is written on.
            let resolved = if target.is_empty() {
                page.clone()
            } else if target.ends_with(".md") {
                links_checked += 1;
                let resolved = normalise(&dir.join(target).to_string_lossy());
                if !on_disk.contains(&resolved) {
                    findings.push(format!("{page} links to `{link}`, which does not exist"));
                    continue;
                }
                resolved
            } else {
                continue;
            };
            if let Some(anchor) = anchor.filter(|a| !a.is_empty()) {
                anchors_checked += 1;
                if !anchors.get(&resolved).is_some_and(|a| a.contains(anchor)) {
                    findings.push(format!(
                        "{page} links to `{link}`, and {resolved} has no section `#{anchor}` — a \
                         heading was reworded or removed"
                    ));
                }
            }
        }
    }

    // ── The CLI reference agrees with the CLI, both directions ─────────────
    let cli_src = fs::read_to_string(root.join(CLI_SOURCE)).unwrap_or_default();
    // The commands whose tables are in modules of their own: what those
    // tables take is the binary's to parse as much as `main.rs`'s flags are,
    // so `--help` and the reference name it too.
    let command_srcs: Vec<(&str, String)> = CLI_COMMAND_SOURCES
        .iter()
        .map(|path| (*path, without_test_modules(&fs::read_to_string(root.join(path)).unwrap_or_default())))
        .collect();
    let reference = fs::read_to_string(root.join(CLI_REFERENCE)).unwrap_or_default();
    let CliFlags { parsed, in_usage, findings: flag_findings } = cli_flag_findings(&cli_src, &command_srcs, &reference);
    findings.extend(flag_findings);

    // ── The flags each command takes are the flags it reads, both ways ─────
    let mut taken = flags_taken(&cli_src);
    let (table_findings, mut tables) = flag_table_findings(&cli_src);
    findings.extend(table_findings);
    for (path, src) in &command_srcs {
        let (found, n) = command_table_findings(path, src);
        findings.extend(found);
        tables += n;
        taken.extend(flags_taken(src));
    }

    // ── A release is verified against one exact identity ───────────────────
    //
    // Every page on disk, whether or not SUMMARY.md is present: a shipped tree
    // carrying one page of the book must not carry a pattern in it either.
    let verification =
        release_verification(root, &src, &on_disk, &mut findings, VERIFICATION_FIXTURE);

    // ── Every capability the book names is reachable, and tested there ─────
    //
    // Gated on the book as the chapter checks are: a tree carrying one page of
    // it names a fraction of what the register holds, and every other row
    // would read as one no page names. Skipped loudly, for the same reason.
    let reach = match &summary {
        Some(_) => surfaces(root, &src, &on_disk, &mut findings),
        None => "surfaces SKIPPED (no SUMMARY.md)".to_string(),
    };

    // ── What the book quotes the server saying, it says ───────────────────
    //
    // Gated on the book as the register is: a tree carrying one page of it
    // holds a fraction of its quotes, and the floor on how many there are
    // would refuse it. Skipped loudly, for the same reason.
    let quoted = match &summary {
        Some(_) => quoted_messages(root, &src, &on_disk, &mut findings),
        None => "quoted messages SKIPPED (no SUMMARY.md)".to_string(),
    };

    // Vacuity guards, one per half, because the two halves can now run
    // independently and each can be reached with nothing to look at.
    //
    // The chapter half: a book that is present must be more than one page, or
    // the gate's reach is implausible and a clean run means nothing.
    if summary.is_some() && on_disk.len() < 2 {
        findings.push(format!(
            "only {} markdown file(s) found under {BOOK_SRC} — the gate's reach is \
             implausible, so this is a failure rather than a clean run",
            on_disk.len()
        ));
    }
    // The flag half, which is now the ONLY half on a CLI-reference-only tree:
    // no flags parsed means the USAGE shape changed under the parser, and
    // every comparison below it is between two empty sets.
    if parsed.len() < 10 || in_usage.len() < 10 {
        findings.push(format!(
            "the flag scan found {} parsed / {} in USAGE — too few to be real, so the \
             agreement between them proves nothing",
            parsed.len(),
            in_usage.len()
        ));
    }

    let chapters = match &summary {
        Some(s) => format!(
            "{} SUMMARY entr(ies)",
            links_in(s).iter().filter(|l| l.ends_with(".md")).count()
        ),
        // Named, not omitted: the reader must see that this run did not check
        // chapters rather than infer it from a number that isn't there.
        None => "no SUMMARY.md — chapter checks SKIPPED, flags only".to_string(),
    };
    Report {
        passed: findings.is_empty(),
        scanned: format!(
            "{} page(s), {chapters}, {links_checked} intra-book link(s), {anchors_checked} section anchor(s), {} CLI flag(s) \
             parsed / {} in USAGE / {} taken in {tables} table(s), {verification}, {reach}, {quoted}",
            on_disk.len(),
            parsed.len(),
            in_usage.len(),
            taken.len(),
        ),
        findings,
    }
}

/// The release-verification rule's own proof: an identity pattern is named on
/// lines 7, 8 and 9 and nowhere else.
const VERIFICATION_FIXTURE: &str = concat!(
    "## Verifying a release\n",
    "```sh\n",
    "cosign verify-blob a.tar.gz --bundle a.tar.gz.sigstore.json \\\n",
    "  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\\n",
    "  --certificate-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1\n",
    "```\n",
    "cosign verify-blob a --certificate-identity-regexp '^https://github.com/.+/release.yml'\n",
    "  --certificate-oidc-issuer-regexp '.*'\n",
    "Passing `certificate-identity-regexp` matches a workflow in any repository.\n",
    "The --certificate-identity flag takes one exact value.\n",
);

/// Refuse cosign's identity-pattern flags, and any attestation check not held
/// to one exact identity, in every page of the book, in `SECURITY.md` and in
/// the workflows; require that a signed release is attested and that the
/// book tells a reader how to check it ([`release_attestation`]); and report
/// how far the scan reached.
///
/// The rule proves itself on `fixture` ([`VERIFICATION_FIXTURE`]) first, so a
/// needle edited into matching nothing fails here rather than certifying a
/// clean tree, and the attestation check's rule on [`ATTESTATION_FIXTURE`].
fn release_verification(
    root: &Path,
    src: &Path,
    pages: &BTreeSet<String>,
    findings: &mut Vec<String>,
    fixture: &str,
) -> String {
    let fixture = identity_patterns(fixture);
    let fixture_found = fixture.iter().map(|(n, _)| *n).collect::<Vec<_>>() == [7, 8, 9];
    if !fixture_found {
        findings.push(format!(
            "the release-verification rule found {fixture:?} in its fixture, where an identity \
             pattern is named on lines 7, 8 and 9 and nowhere else: it would certify nothing"
        ));
    }

    let files = verification_files(root, src, pages);

    if files.is_empty() {
        findings.push(
            "the release-verification rule read no file — no book page, no SECURITY.md, no \
             workflow — so its clean result would be one it never earned"
                .into(),
        );
    }

    let mut commands = 0usize;
    let mut sites = Vec::new();
    for (label, text) in &files {
        commands += text.matches("cosign verify-blob").count();
        for (line, flag) in identity_patterns(text) {
            sites.push(format!("{label}:{line} (`--{flag}`)"));
        }
    }
    if !sites.is_empty() {
        findings.push(format!(
            "a release-verification command takes a pattern where the signing identity belongs, \
             at {sites:?}: a pattern that matches the release workflow's path matches a workflow \
             of that name in any repository, so anyone can sign an asset that passes. Give \
             `--certificate-identity https://github.com/{RELEASE_REPOSITORY}/.github/workflows/\
             release.yml@refs/tags/<tag>` and `--certificate-oidc-issuer \
             https://token.actions.githubusercontent.com` exactly"
        ));
    }
    // The attestation's command, held to one exact identity the same way, by a
    // rule that proves itself on its own fixture first.
    let (fixture_checks, fixture_loose) = loose_attestation_checks(ATTESTATION_FIXTURE);
    let fixture_refused: Vec<usize> = fixture_loose.iter().map(|(n, _)| *n).collect();
    let attestation_fixture_found = fixture_refused == ATTESTATION_FIXTURE_REFUSES
        && fixture_checks == ATTESTATION_FIXTURE_COMMANDS;
    if !attestation_fixture_found {
        findings.push(format!(
            "the attestation-check rule refused lines {fixture_refused:?} of {fixture_checks} \
             `{ATTESTATION_CHECK}` command(s) in its fixture, where it must refuse lines \
             {ATTESTATION_FIXTURE_REFUSES:?} of {ATTESTATION_FIXTURE_COMMANDS}: it would certify \
             nothing"
        ));
    }
    let mut checks = 0usize;
    let mut loose = Vec::new();
    for (label, text) in &files {
        let (n, found) = loose_attestation_checks(text);
        checks += n;
        loose.extend(found.into_iter().map(|(line, why)| format!("{label}:{line} ({why})")));
    }
    if !loose.is_empty() {
        findings.push(format!(
            "a `{ATTESTATION_CHECK}` command is not held to one exact identity, at {loose:?}. \
             Give `--repo {RELEASE_REPOSITORY}` and `--cert-identity \
             https://github.com/{RELEASE_REPOSITORY}/.github/workflows/release.yml@refs/tags/<tag>`, \
             and no flag that widens either"
        ));
    }
    findings.extend(release_attestation(&files));
    // Each page a reader copies the commands from names the one repository
    // releases are built, signed and tagged in, exactly (L-410). SECURITY.md
    // is one of the verification pages, so each is read once.
    let mut identities = 0usize;
    for page in VERIFICATION_PAGES.iter().copied() {
        let Some((_, text)) = files.iter().find(|(label, _)| label == page) else {
            findings.push(format!(
                "{page} gives a reader the release's verification commands and was not read: the rule \
                 that they name {RELEASE_REPOSITORY} exactly checked nothing there"
            ));
            continue;
        };
        let (commands, faults) = release_identity_faults(text);
        identities += commands;
        if commands == 0 {
            findings.push(format!(
                "{page} gives no release verification command, so a reader has nothing that names \
                 {RELEASE_REPOSITORY} to type"
            ));
        }
        for (line, why) in faults {
            findings.push(format!(
                "{page}:{line}: {why}. Releases are built, signed and tagged in {RELEASE_REPOSITORY}, and a \
                 reader types the command from this page: write it there exactly"
            ));
        }
    }

    // What the self-test found, so a run whose rule missed its fixture does not
    // print, beside its FAIL, that it found it.
    let fixture = if fixture_found { "fixture found" } else { "fixture NOT found" };
    let attestation_fixture =
        if attestation_fixture_found { "fixture found" } else { "fixture NOT found" };
    format!(
        "release verification: {commands} `cosign verify-blob` command(s) across {} file(s), {} \
         identity pattern(s) ({fixture}), {checks} `{ATTESTATION_CHECK}` command(s), {} not held \
         to one identity ({attestation_fixture}), {identities} on the readers' pages naming \
         {RELEASE_REPOSITORY}",
        files.len(),
        sites.len(),
        loose.len()
    )
}

/// `(label, text)` for every file a reader copies a verification command from:
/// each page of the book, `SECURITY.md` and each workflow.
fn verification_files(root: &Path, src: &Path, pages: &BTreeSet<String>) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = Vec::new();
    for page in pages {
        if let Ok(text) = fs::read_to_string(src.join(page)) {
            files.push((format!("{BOOK_SRC}/{page}"), text));
        }
    }
    if let Ok(text) = fs::read_to_string(root.join(SECURITY_POLICY)) {
        files.push((SECURITY_POLICY.to_string(), text));
    }
    if let Ok(entries) = fs::read_dir(root.join(WORKFLOWS)) {
        let mut workflows: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
            .collect();
        workflows.sort();
        for w in workflows {
            if let Ok(text) = fs::read_to_string(&w) {
                let name = w.file_name().map(|n| n.to_string_lossy().into_owned());
                files.push((format!("{WORKFLOWS}/{}", name.unwrap_or_default()), text));
            }
        }
    }
    files
}

/// The attestation-check rule's own proof: lines 3 (continued to 5), 11, 13
/// and 16 (by the CLI's alias, `gh at`) give the exact identity and line 12's
/// first mention is prose; lines 7, 8, 9, 10, 12's second command, 14 (by the
/// alias), 15 and 17 (a flag the release check does not allow) do not hold
/// the check to one identity.
const ATTESTATION_FIXTURE: &str = concat!(
    "## Verifying a release's provenance\n",
    "```sh\n",
    "gh attestation verify a.tar.gz \\\n",
    "  --repo o/r \\\n",
    "  --cert-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1\n",
    "```\n",
    "gh attestation verify a.tar.gz --repo o/r\n",
    "gh attestation verify a.tar.gz --owner o --cert-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1\n",
    "gh attestation verify a.tar.gz --repo o/r --signer-workflow o/r/.github/workflows/release.yml\n",
    "gh attestation verify a.tar.gz -R o/r -i '^https://github.com/o/r/'\n",
    "gh attestation verify a.tar.gz --repo=o/r --cert-identity=https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1\n",
    "Run `gh attestation verify` on each asset, never `gh attestation verify a.tar.gz --repo o/r`.\n",
    "for a in *; do gh attestation verify \"$a\" --repo \"$R\" --cert-identity \"$I\"; done\n",
    "gh at verify a.tar.gz --owner o\n",
    "gh attestation verify a.tar.gz --repo o/r --cert-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1 --custom-trusted-root trusted_root.jsonl\n",
    "gh at verify a.tar.gz --repo o/r --cert-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1\n",
    "gh attestation verify a.tar.gz --repo o/r --cert-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1 --hostname github.com\n",
);
/// The lines of [`ATTESTATION_FIXTURE`] the rule must refuse, and how many
/// commands (not mentions) it holds.
const ATTESTATION_FIXTURE_REFUSES: [usize; 8] = [7, 8, 9, 10, 12, 14, 15, 17];
const ATTESTATION_FIXTURE_COMMANDS: usize = 12;

/// Every [`ATTESTATION_CHECK`] command in `text`, by its name or by
/// [`ATTESTATION_CHECK_ALIAS`], that is not held to one exact identity, as
/// (1-based line, why), and how many commands there were.
fn loose_attestation_checks(text: &str) -> (usize, Vec<(usize, String)>) {
    let commands = commands_in(text, &[ATTESTATION_CHECK, ATTESTATION_CHECK_ALIAS]);
    let loose = commands
        .iter()
        .filter_map(|(line, args)| {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            attestation_check_fault(&args).map(|why| (*line, why))
        })
        .collect();
    (commands.len(), loose)
}

/// Every command in `text` named by one of `names`, in the order written, as
/// (1-based line, its arguments).
///
/// A command is the name followed by arguments: to the end of the line,
/// through every line its `\` continues onto, or to the end of the inline code
/// span it opens. The name with nothing after it, as in "run `gh attestation
/// verify`", is a mention. Anywhere else, prose included, the words after the
/// name are read as its arguments, which over-collects into a findable line.
fn commands_in(text: &str, names: &[&str]) -> Vec<(usize, Vec<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        // Each command on the line, by every spelling, in the order written.
        // No spelling is a part of another, so none is read twice.
        let mut named: Vec<(usize, &str)> = names.iter().flat_map(|name| line.match_indices(name)).collect();
        named.sort_unstable();
        for (start, name) in named {
            let from = start + name.len();
            let mut rest = line[from..].to_string();
            if line[..start].ends_with('`') {
                rest = rest.split('`').next().unwrap_or("").to_string();
            } else {
                let mut next = i + 1;
                while rest.trim_end().ends_with('\\') && next < lines.len() {
                    rest = format!("{} {}", rest.trim_end().trim_end_matches('\\'), lines[next]);
                    next += 1;
                }
            }
            let args: Vec<String> = rest
                .split_whitespace()
                .take_while(|a| !matches!(*a, ";" | "&&" | "||" | "|") && !a.starts_with('#'))
                .map(str::to_string)
                .collect();
            if !args.is_empty() {
                out.push((i + 1, args));
            }
        }
    }
    out
}

/// Why one attestation check's arguments do not hold it to one exact
/// identity, if they do not: a flag [`ATTESTATION_ALLOWED_FLAGS`] does not
/// hold, no repository, or no exact signer.
fn attestation_check_fault(args: &[&str]) -> Option<String> {
    let flag = |a: &str| a.split_once('=').map_or(a, |(name, _)| name).to_string();
    for a in args.iter().filter(|a| a.starts_with('-') && a.len() > 1) {
        let name = flag(a);
        if ATTESTATION_ALLOWED_FLAGS.contains(&name.as_str()) {
            continue;
        }
        return Some(match ATTESTATION_LOOSE_FLAGS.iter().find(|(f, _)| *f == name) {
            Some((_, why)) => format!("`{name}` {why}"),
            None => format!(
                "`{name}` is not a flag the release check allows, so it may widen the trust behind the \
                 exact signer: give only {}",
                ATTESTATION_ALLOWED_FLAGS.join(", ")
            ),
        });
    }
    let given = |names: &[&str]| {
        args.iter().enumerate().any(|(k, a)| {
            names.contains(&flag(a).as_str())
                && (a.contains('=') || args.get(k + 1).is_some_and(|v| !v.starts_with('-')))
        })
    };
    if !given(&["--repo", "-R"]) {
        return Some("names no repository: give `--repo <owner>/<repo>`".into());
    }
    if !given(&["--cert-identity"]) {
        return Some(
            "names no exact signer: give `--cert-identity` with the release workflow at the \
             release's tag, which must match exactly"
                .into(),
        );
    }
    None
}

/// A release that is signed is attested, and each of [`VERIFICATION_PAGES`]
/// tells a reader how to check the attestation; a page never tells a reader to
/// check an attestation no workflow makes. While a workflow signs or attests,
/// a verification page that is not among `files` is a finding of its own.
fn release_attestation(files: &[(String, String)]) -> Vec<String> {
    let mut findings = Vec::new();
    let workflows: Vec<&str> = files
        .iter()
        .filter(|(label, _)| label.starts_with(WORKFLOWS))
        .map(|(_, text)| text.as_str())
        .collect();
    let signs = workflows.iter().any(|t| t.contains("cosign sign-blob"));
    let attests = workflows
        .iter()
        .any(|t| t.contains("actions/attest@") || t.contains("actions/attest-build-provenance@"));
    if signs && !attests {
        findings.push(format!(
            "a workflow under {WORKFLOWS} signs the release's assets and none attests their build \
             provenance (`actions/attest`), so a reader has no record of which repository, \
             workflow and commit built what they run"
        ));
    }
    for page in VERIFICATION_PAGES {
        let Some((_, text)) = files.iter().find(|(label, _)| label == page) else {
            // A page that moved or was renamed would otherwise pass this rule
            // by never being looked at.
            if signs || attests {
                findings.push(format!(
                    "{page} is a verification page and was not read: the rule that a reader is \
                     told how to check the release's attestation checked nothing there. Restore \
                     the page, or name where it went in VERIFICATION_PAGES (xtask/src/docs.rs)"
                ));
            }
            continue;
        };
        let (checks, _) = loose_attestation_checks(text);
        if (signs || attests) && checks == 0 {
            findings.push(format!(
                "{page} tells a reader how to check a release's signature and not its \
                 build-provenance attestation: give `{ATTESTATION_CHECK} <asset> --repo \
                 {RELEASE_REPOSITORY} --cert-identity https://github.com/{RELEASE_REPOSITORY}/.github/\
                 workflows/release.yml@refs/tags/<tag>` beside the cosign command"
            ));
        }
        if checks > 0 && !attests {
            findings.push(format!(
                "{page} tells a reader to check a build-provenance attestation that no workflow \
                 under {WORKFLOWS} makes"
            ));
        }
    }
    findings
}

/// The one repository releases are built, signed and tagged in.
const RELEASE_REPOSITORY: &str = "dsamford/engram";

/// How many verification commands `text` gives — a signature's check
/// (`cosign verify-blob`) and an attestation's — and each that does not name
/// [`RELEASE_REPOSITORY`] exactly, as (1-based line, why); a line holding the
/// `<owner>` or `<repo>` placeholder is one as well. A reader types the
/// command from the page, so the page is where the repository is written
/// down, and a placeholder leaves the reader to fill it in from whatever came
/// with the assets.
fn release_identity_faults(text: &str) -> (usize, Vec<(usize, String)>) {
    let signer = format!("https://github.com/{RELEASE_REPOSITORY}/.github/workflows/release.yml@refs/tags/");
    let value = |args: &[String], names: &[&str]| -> Option<String> {
        args.iter().enumerate().find_map(|(k, a)| match a.split_once('=') {
            Some((name, v)) if names.contains(&name) => Some(v.to_string()),
            None if names.contains(&a.as_str()) => args.get(k + 1).cloned(),
            _ => None,
        })
    };
    let names_the_signer = |v: &Option<String>| {
        v.as_deref()
            .and_then(|v| v.trim_matches(['"', '\'']).strip_prefix(signer.as_str()))
            .is_some_and(|tag| !tag.is_empty())
    };
    let mut faults = Vec::new();
    let cosign = commands_in(text, &["cosign verify-blob"]);
    for (line, args) in &cosign {
        if !names_the_signer(&value(args, &["--certificate-identity"])) {
            faults.push((
                *line,
                format!("its `--certificate-identity` is not {signer}<tag>, the release workflow of {RELEASE_REPOSITORY}"),
            ));
        }
    }
    let gh = commands_in(text, &[ATTESTATION_CHECK, ATTESTATION_CHECK_ALIAS]);
    for (line, args) in &gh {
        if value(args, &["--repo", "-R"]).as_deref().map(|r| r.trim_matches(['"', '\''])) != Some(RELEASE_REPOSITORY) {
            faults.push((*line, format!("its `--repo` is not {RELEASE_REPOSITORY}")));
        }
        if !names_the_signer(&value(args, &["--cert-identity"])) {
            faults.push((
                *line,
                format!("its `--cert-identity` is not {signer}<tag>, the release workflow of {RELEASE_REPOSITORY}"),
            ));
        }
    }
    for (i, l) in text.lines().enumerate() {
        if l.contains("<owner>") || l.contains("<repo>") {
            faults.push((i + 1, format!("a placeholder where the release repository, {RELEASE_REPOSITORY}, belongs")));
        }
    }
    faults.sort();
    faults.dedup();
    (cosign.len() + gh.len(), faults)
}

/// Every line of `text` naming one of [`IDENTITY_PATTERN_FLAGS`], 1-based, with
/// the flag. Anywhere on the line — a code block, prose or a comment — because
/// a page that names the flag at all is one edit from telling a reader to use
/// it, and a match is a findable line, never a silent pass.
fn identity_patterns(text: &str) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if let Some(flag) = IDENTITY_PATTERN_FLAGS.iter().find(|f| line.contains(**f)) {
            out.push((i + 1, *flag));
        }
    }
    out
}

// ── G7: every capability the book names is reachable, and tested there ─────

/// The register check over the tree: every administrative statement,
/// configuration key and subcommand the book's using and reference chapters
/// name has a row in [`SURFACES`], and every row names a surface the server
/// has and an end-to-end test that exists, runs, and reaches that surface.
///
/// The rule proves itself on its canary ([`SURFACE_CANARY`]) first, so a
/// change that stopped it refusing a row with no surface fails here rather
/// than certifying the register.
fn surfaces(
    root: &Path,
    src: &Path,
    pages: &BTreeSet<String>,
    findings: &mut Vec<String>,
) -> String {
    let canary = surface_canary();
    if let Some(failed) = &canary {
        findings.push(failed.clone());
    }

    let read = |p: &str| fs::read_to_string(root.join(p)).ok();
    let register = read(SURFACES).unwrap_or_default();
    if register.trim().is_empty() {
        findings.push(format!(
            "{SURFACES} is absent or empty: no capability the book names is held to a surface or \
             a test, and the check must not pass by finding nothing to hold"
        ));
    }
    let grammar = read(ADMIN_GRAMMAR).unwrap_or_default();
    let config_src = read(CONFIG_SOURCE).unwrap_or_default();
    let mut server_files = Vec::new();
    rust_files_in(&root.join(SERVER_SOURCE), &mut server_files);
    let server_src: String = server_files
        .iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .collect::<Vec<_>>()
        .join("\n");
    let texts: Vec<(String, String)> = pages
        .iter()
        .filter(|p| CAPABILITY_CHAPTERS.iter().any(|c| p.starts_with(c)))
        .filter_map(|p| fs::read_to_string(src.join(p)).ok().map(|t| (p.clone(), t)))
        .collect();

    let check = check_surfaces(&SurfaceInputs {
        pages: &texts,
        register: &register,
        grammar: &grammar,
        config_src: &config_src,
        server_src: &server_src,
        read: &read,
        parse_level_allowance: PARSE_LEVEL_ROWS,
        cli_src: &read(CLI_SOURCE).unwrap_or_default(),
        catalogue: &read(PROCEDURE_CATALOGUE).unwrap_or_default(),
        untested_allowance: UNTESTED_ROWS,
        unserved_allowance: UNSERVED_ROWS,
        end_to_end: &END_TO_END_CRATES,
        entries: &END_TO_END_ENTRIES,
        in_process: IN_PROCESS_ROWS,
    });
    findings.extend(check.findings);

    // Vacuity floors, one per thing the check reads: a grammar whose forms
    // moved, a page format the scan stopped matching, a register emptied —
    // each would otherwise compare two empty sets and pass.
    for (what, found, floor) in [
        ("statement forms in the grammar", check.forms, 10),
        ("administrative statements the book names", check.statements, 10),
        ("configuration keys the book names", check.keys, 20),
        ("subcommands the book names", check.subcommands, 3),
        ("command-like flags the book names", check.flags, 2),
        ("procedures the book names", check.procedures, 10),
        ("rows in the register", check.rows, 10),
    ] {
        if found < floor {
            findings.push(format!(
                "the surface check found {found} {what}, fewer than {floor}: its reach is \
                 implausible, so this is a failure rather than a clean run"
            ));
        }
    }

    format!(
        "surfaces: {} statement(s), {} configuration key(s), {} subcommand(s), {} command-like flag(s) \
         and {} procedure(s) named across {} page(s), {} statement form(s) in the grammar, {} row(s) in \
         {SURFACES}, {} of them held at the parse level only, {UNSERVED_ROWS} that nothing serves yet, {} with a listed reason in place of a \
         test and {} with a test that drives the server's own code in-process ({})",
        check.statements,
        check.keys,
        check.subcommands,
        check.flags,
        check.procedures,
        texts.len(),
        check.forms,
        check.rows,
        check.parse_level,
        check.untested,
        IN_PROCESS_ROWS.len(),
        if canary.is_none() {
            "canary: 4 bad rows and 1 unknown statement refused, 1 whole row taken"
        } else {
            "canary FAILED"
        }
    )
}

/// What begins a line the server, the library or the engine writes to its
/// log: a line of a book's `text` block that begins with one quotes it.
const MESSAGE_PREFIXES: &[&str] = &["[engram-server]", "[engram]", "[bolt]", "[plan]"];

/// How a status code a refusal carries begins: a line of a `text` block that
/// begins with one quotes the code, and the message that follows it.
const STATUS_CODE_PREFIXES: &[&str] = &["Neo.ClientError.", "Neo.TransientError.", "Neo.DatabaseError."];

/// The line a page writes directly above a `text` block that quotes what the
/// server, the library or the engine says with neither a prefix nor a code:
/// a refusal's message as a client reads it. The block is one message.
const QUOTE_MARKER: &str = "<!-- quoted from the source -->";

/// The fewest words a run of a quote's words holds to be looked for in the
/// source: two words of a message are in some literal by chance.
const QUOTED_RUN_WORDS: usize = 3;

/// What stands, among the source's runs ([`quoted_message_findings`]), for a
/// value at a run's edge: a character no page writes.
const VALUE_MARK: &str = "\u{2}";

/// The fewest quotes the book holds: it quotes the server's boot, its log
/// lines and its refusals on page after page, so fewer means the reader of
/// its blocks broke, not that the book stopped quoting.
const QUOTES_AT_LEAST: usize = 20;

/// What the book quotes the server, the library and the engine saying is
/// what they say (ledger L-1694). `tuning.md` quoted a memory-ceiling
/// refusal that no code emitted, through all of R5, and no gate read it.
/// Every page's quotes ([`quoted_message_findings`]) are held to the string
/// literals of every crate's `src`, after the rule proves itself on its own
/// page and source ([`QUOTE_CANARY`]).
fn quoted_messages(root: &Path, src: &Path, pages: &BTreeSet<String>, findings: &mut Vec<String>) -> String {
    let (canary_quotes, canary) = quoted_message_findings(
        &[("canary.md".to_string(), QUOTE_CANARY[0].to_string())],
        &[QUOTE_CANARY[1].to_string()],
    );
    if canary_quotes != 3 || canary.len() != 1 || !canary[0].starts_with("canary.md:6 ") {
        findings.push(format!(
            "the quoted-message rule read {canary_quotes} quote(s) in its canary and found {canary:?}, where it \
             holds three and one of them is no source's, on line 6: it would certify nothing"
        ));
    }
    let mut sources = Vec::new();
    let mut files = Vec::new();
    for e in fs::read_dir(root.join("crates")).into_iter().flatten().flatten() {
        rust_files_in(&e.path().join("src"), &mut files);
    }
    for f in &files {
        if let Ok(text) = fs::read_to_string(f) {
            sources.push(text);
        }
    }
    let read: Vec<(String, String)> =
        pages.iter().filter_map(|p| fs::read_to_string(src.join(p)).ok().map(|t| (p.clone(), t))).collect();
    let (quotes, found) = quoted_message_findings(&read, &sources);
    findings.extend(found.iter().cloned());
    if quotes < QUOTES_AT_LEAST {
        findings.push(format!(
            "the book's `text` blocks hold {quotes} quote(s) of what the server says, fewer than \
             {QUOTES_AT_LEAST}: the reader of its blocks is broken, and holding them to the source checks nothing"
        ));
    }
    format!(
        "{quotes} quoted message(s) held to {} source file(s), {} not said there",
        files.len(),
        found.len()
    )
}

/// The quoted-message rule's own proof: a page with a boot line the source
/// writes, a marked refusal whose words it does not, and a code beside a
/// message it sends; and the source.
const QUOTE_CANARY: [&str; 2] = [
    "```text\n[engram-server] listening on bolt://127.0.0.1:7687\n```\n<!-- quoted from the source -->\n```text\n\
     the store refuses this write because it is sad\n```\n```text\nNeo.ClientError.Statement.SyntaxError\n\
     the statement does not parse\n```\n",
    "fn f() {\n    eprintln!(\"[engram-server] listening on bolt://{addr}\");\n    \
     let _ = \"Neo.ClientError.Statement.SyntaxError\";\n    let _ = format!(\"the statement does not parse: {e}\");\n}\n",
];

/// The book's quotes of what the server, the library or the engine says,
/// held to the string literals of `sources`: how many quotes `pages` hold,
/// and a finding for each run of a quote's words no literal holds, and each
/// status code none holds.
///
/// A quote is, in a `text` block: a line that begins with a log prefix
/// ([`MESSAGE_PREFIXES`]), with the lines under it that begin with neither,
/// which wrap it; a status code ([`STATUS_CODE_PREFIXES`]), with the rest of
/// its line and the lines under it, its message; or the whole block, where
/// the line above it is [`QUOTE_MARKER`]. A quote's words are read in runs
/// ([`word_runs`]): a value — a number, a path, a name in backticks, a
/// placeholder, an ellipsis — or a clause's end breaks one, so a value the
/// source formats, or a part it writes from another string, stands for what
/// it does. Each run of [`QUOTED_RUN_WORDS`] words or more must be a run of
/// some literal's words, read the same way with its `{…}` placeholders as
/// values. A run that borders a value may begin or end with a word of it;
/// with that word set aside, what is left must still be a run of some
/// literal's words, and, where it is shorter than [`QUOTED_RUN_WORDS`], one
/// the literal borders with a value at the same edge. A value that is a
/// plain word (a key's name, say) is written as a placeholder, `<name>`.
fn quoted_message_findings(pages: &[(String, String)], sources: &[String]) -> (usize, Vec<String>) {
    // Each literal's runs, one a line, with a value's mark at an edge a
    // value borders, so a run too short to be looked for alone is found
    // only where the source has a value beside it too.
    let mut said = String::new();
    let mut literals = Vec::new();
    for s in sources {
        for (_, text) in lex(s).strings {
            for (run, after, before) in word_runs(&text.replace("{{", "\u{1}").replace("}}", "\u{1}"), true) {
                said.push(' ');
                if after {
                    said.push_str(VALUE_MARK);
                    said.push(' ');
                }
                said.push_str(&run.join(" "));
                if before {
                    said.push(' ');
                    said.push_str(VALUE_MARK);
                }
                said.push_str(" \n");
            }
            literals.push(text);
        }
    }
    let mut quotes = 0usize;
    let mut found = Vec::new();
    for (page, text) in pages {
        for (line, quote) in quotes_in(text) {
            quotes += 1;
            for code in quote.split_whitespace().map(|w| w.trim_end_matches([':', ',', '.'])) {
                if STATUS_CODE_PREFIXES.iter().any(|p| code.starts_with(p))
                    && !literals.iter().any(|l| l.contains(code))
                {
                    found.push(format!(
                        "{page}:{line} quotes the status code `{code}`, which no string of crates/ holds: the server \
                         sends no such code"
                    ));
                }
            }
            // A run that borders a value may end, or begin, with a word of
            // it: `{prev}` is written `pid 78972`, `{what}` `range() of 2000000
            // values`. Such a word is set aside where the whole run is not
            // found, and what is left is held to the source: anywhere, if it
            // is still a run's worth of words; and if it is fewer, only as a
            // run the source borders with a value where the word was set
            // aside (`held by {prev}`), so a run of three beside a value is
            // never passed unread.
            let holds = |words: &[String], after: bool, before: bool| {
                let run = words.join(" ");
                if words.len() >= QUOTED_RUN_WORDS {
                    return said.contains(&format!(" {run} "));
                }
                let open = if after { format!(" {VALUE_MARK} ") } else { " ".to_string() };
                let close = if before { format!(" {VALUE_MARK} ") } else { " ".to_string() };
                said.contains(&format!("{open}{run}{close}"))
            };
            for (words, after, before) in word_runs(&quote, false) {
                let n = words.len();
                if n < QUOTED_RUN_WORDS {
                    continue;
                }
                let (from, to) = (usize::from(after), n - usize::from(before));
                if said.contains(&format!(" {} ", words.join(" ")))
                    || (before && holds(&words[..n - 1], false, true))
                    || (after && holds(&words[1..], true, false))
                    || (from < to && holds(&words[from..to], after, before))
                {
                    continue;
                }
                let run = words.join(" ");
                {
                    found.push(format!(
                        "{page}:{line} quotes `{run}`, which no string of crates/ says: the book has the server say \
                         what it does not. Quote what the source writes, with a value it formats as `<what>`"
                    ));
                }
            }
        }
    }
    (quotes, found)
}

/// Each quote of a page's `text` blocks ([`quoted_message_findings`]): the
/// line it begins on, and its text, its lines joined by a space.
fn quotes_in(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let begins = |l: &str| {
        let t = l.trim_start();
        MESSAGE_PREFIXES.iter().chain(STATUS_CODE_PREFIXES).any(|p| t.starts_with(p))
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() != "```text" {
            i += 1;
            continue;
        }
        let open = i;
        let end = (open + 1..lines.len()).find(|&k| lines[k].trim() == "```").unwrap_or(lines.len());
        let body = &lines[open + 1..end];
        let marked = lines[..open].iter().rev().find(|l| !l.trim().is_empty()).is_some_and(|l| l.trim() == QUOTE_MARKER);
        if marked {
            let joined: Vec<&str> = body.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
            if !joined.is_empty() {
                out.push((open + 2, joined.join(" ")));
            }
        } else {
            let mut current: Option<(usize, String)> = None;
            for (k, l) in body.iter().enumerate() {
                if begins(l) {
                    out.extend(current.take());
                    current = Some((open + 2 + k, l.trim().to_string()));
                } else if l.trim().is_empty() {
                    out.extend(current.take());
                } else if let Some((_, q)) = current.as_mut() {
                    q.push(' ');
                    q.push_str(l.trim());
                }
            }
            out.extend(current);
        }
        i = end + 1;
    }
    out
}

/// `text`'s runs of plain words: a word of letters, with `-`, `'` and a
/// `(s)` kept, its surrounding quotes and brackets and its trailing comma or
/// stop set aside. Anything else breaks a run — a number, a path, a name in
/// backticks, `<a placeholder>`, `…` — and so does a clause's end: a word
/// followed by `,`, `.`, `:`, `;`, `!` or `?`, and a dash; a parenthesis or
/// a quotation opening begins a run. In a `source` literal, `{…}` is a
/// placeholder and breaks a run (`{{` and `}}`, the braces it writes, are set
/// aside before). Each run comes with whether it begins right after a value,
/// and whether one ends it.
fn word_runs(text: &str, source: bool) -> Vec<(Vec<String>, bool, bool)> {
    let text = if source {
        let mut out = String::with_capacity(text.len());
        let mut depth = 0usize;
        for c in text.chars() {
            match c {
                '{' => {
                    depth += 1;
                    out.push_str(" \u{2} ");
                }
                '}' if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                c => out.push(c),
            }
        }
        out
    } else {
        text.to_string()
    };
    let plural = ["(s)", "(es)", "(ies)"];
    let mut runs = Vec::new();
    let mut run: Vec<String> = Vec::new();
    // Whether the run being read began right after a value, and whether the
    // last token read was one.
    let (mut after, mut value) = (false, false);
    for raw in text.split_whitespace() {
        // A parenthesis or a quotation opening begins a run of its own.
        if raw.starts_with(['(', '[', '"', '\'']) && !run.is_empty() {
            runs.push((std::mem::take(&mut run), after, false));
        }
        let mut word = raw.trim_start_matches(['(', '[', '"', '\'']);
        let mut closed = false;
        while !plural.iter().any(|p| word.ends_with(p)) {
            match word.chars().last() {
                Some(c) if "\"')],.:;!?".contains(c) => {
                    word = &word[..word.len() - c.len_utf8()];
                    closed = true;
                }
                _ => break,
            }
        }
        let stem = plural.iter().find_map(|p| word.strip_suffix(p)).unwrap_or(word);
        let plain = !raw.contains('`')
            && stem.chars().all(|c| c.is_alphabetic() || c == '-' || c == '\'')
            && stem.chars().any(char::is_alphabetic);
        if plain {
            if run.is_empty() {
                after = value;
            }
            run.push(word.to_string());
        }
        if (!plain || closed) && !run.is_empty() {
            runs.push((std::mem::take(&mut run), after, !plain));
        }
        value = !plain && !closed;
    }
    if !run.is_empty() {
        runs.push((run, after, false));
    }
    runs
}

/// Every `.rs` file beneath `dir`.
fn rust_files_in(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files_in(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The register rule's canary (remediation plan G7): a page naming a
/// statement, a statement the grammar does not have, a key and three
/// subcommands, and a register whose row for the statement names no surface,
/// whose row for the key names a test that does not exist, whose row for one
/// subcommand is whole, and whose rows for the other two name a test of an
/// engine crate and a server's test that drives the engine directly (ledger
/// L-1620, L-1619). The unknown statement opens with `SHOW`, a word the query
/// language has too. It and the four bad rows must be refused and the whole
/// row taken, so a rule that refuses everything fails its canary as surely
/// as one that refuses nothing.
const SURFACE_CANARY: [&str; 3] = [
    // The page.
    "```cypher\nSET LEGAL HOLD ON REALM r\nSHOW LEGAL HOLDS\n```\n\n## `[keys]`\n\n| key | type | default | meaning |\n\
     |---|---|---|---|\n| `root_rotation_days` | days | `0` | rotate the root |\n\n\
     ```text\nengram-server keystore rotate-root --config FILE\nengram-server keystore status --config FILE\n\
     engram-server keystore verify --config FILE\n```\n",
    // The grammar.
    "pub enum AdminCmd {\n    /// `SET LEGAL HOLD ON REALM r`\n    SetLegalHold {\n        realm: u32,\n    },\n}\n",
    // The register.
    "SET LEGAL HOLD ON REALM |  | crates/canary/tests/holds.rs::a_hold_is_set\n\
     [keys] root_rotation_days | configuration | crates/canary/tests/holds.rs::no_such_test\n\
     keystore rotate-root | cli | crates/canary/tests/holds.rs::a_hold_is_set\n\
     keystore status | cli | crates/engine/tests/holds.rs::a_hold_is_set\n\
     keystore verify | cli | crates/canary/tests/holds.rs::a_hold_is_verified_on_the_graph\n",
];

/// The test file the canary's rows name, under the server's crate and under
/// an engine crate alike: one test reaches the server, through the shared TLS
/// harness and the binary, and one drives the engine's own API.
const SURFACE_CANARY_TESTS: &str = "\
#[test]
fn a_hold_is_set() {
    let mut session = engram_test_tls::connect(ADDR).expect(\"a session\");
    session.run(\"SET LEGAL HOLD ON REALM 9\", \"root_rotation_days = 1\");
    let bin = env!(\"CARGO_BIN_EXE_engram-server\");
    cmd(bin, &[\"keystore\", \"rotate-root\"]);
    cmd(bin, &[\"keystore\", \"status\"]);
}

#[test]
fn a_hold_is_verified_on_the_graph() {
    let g = Graph::new(Store::new(), Realm(9), Namespace(1));
    run_stmt(&g, &[\"keystore\", \"verify\"]);
}
";

/// Run the canary; `Some` says what it got wrong.
fn surface_canary() -> Option<String> {
    surface_canary_with(&["crates/canary/"], &END_TO_END_ENTRIES)
}

/// [`surface_canary`], with `end_to_end` as the crates whose tests may hold a
/// row and `entries` as how a test reaches the server or the library: a rule
/// that took any crate's test, or any test of the server's crate, must fail
/// its canary.
fn surface_canary_with(end_to_end: &[&str], entries: &Entries<'_>) -> Option<String> {
    let [page, grammar, register] = SURFACE_CANARY;
    let pages = vec![("using/canary.md".to_string(), page.to_string())];
    let read = |p: &str| {
        matches!(p, "crates/canary/tests/holds.rs" | "crates/engine/tests/holds.rs")
            .then(|| SURFACE_CANARY_TESTS.to_string())
    };
    let check = check_surfaces(&SurfaceInputs {
        pages: &pages,
        register,
        grammar,
        config_src: "struct FileRoot {\n    keys: Option<FileKeys>,\n}\n\nstruct FileKeys {\n    \
                     root_rotation_days: Option<u32>,\n}\n",
        server_src: "Some(\"keystore\") => match Some(\"rotate-root\") | Some(\"status\") | Some(\"verify\")",
        read: &read,
        parse_level_allowance: 0,
        cli_src: "",
        catalogue: "",
        untested_allowance: 0,
        unserved_allowance: 0,
        end_to_end,
        entries,
        in_process: &[],
    });
    let mut wrong: Vec<&str> = [
        ("names no surface", "a row with no surface was taken"),
        ("has no `fn no_such_test`", "a row naming a test that does not exist was taken"),
        ("names `SHOW LEGAL HOLDS`, which begins no statement", "a statement the grammar does not have was taken"),
        (
            "`keystore status`: `crates/engine/tests/holds.rs` is a test of neither the server nor the library",
            "a row held by an engine crate's test was taken",
        ),
        (
            "`keystore verify`: `a_hold_is_verified_on_the_graph` in `crates/canary/tests/holds.rs` reaches neither",
            "a row whose test drives the engine directly was taken",
        ),
    ]
    .into_iter()
    .filter(|(needle, _)| !check.findings.iter().any(|f| f.contains(needle)))
    .map(|(_, what)| what)
    .collect();
    if check.findings.iter().any(|f| f.contains("rotate-root")) {
        wrong.push("a whole row was refused");
    }
    (!wrong.is_empty()).then(|| {
        format!(
            "SELF-TEST FAILED: the surface check's canary says {wrong:?} (it found {:?}), so its \
             verdict on the register means nothing",
            check.findings
        )
    })
}

/// What the register is checked against, read once, so the rule can run over
/// fixtures as well as over the tree.
struct SurfaceInputs<'a> {
    /// `(page, text)` for every page whose capabilities the register holds.
    pages: &'a [(String, String)],
    /// The register itself.
    register: &'a str,
    /// The administrative grammar's source.
    grammar: &'a str,
    /// The configuration parser's source.
    config_src: &'a str,
    /// The server's source, where its subcommands are matched.
    server_src: &'a str,
    /// A repository file's text, by its forward-slashed path.
    read: &'a dyn Fn(&str) -> Option<String>,
    /// How many configuration rows the register holds at the parse level
    /// only: exactly this many ([`PARSE_LEVEL_ROWS`]).
    parse_level_allowance: usize,
    /// The CLI's source, whose parsed flags a `flag` row must name.
    cli_src: &'a str,
    /// The procedure catalogue's source, whose procedures each need a row.
    catalogue: &'a str,
    /// How many rows the register holds with a listed reason in place of a
    /// test: exactly this many ([`UNTESTED_ROWS`]).
    untested_allowance: usize,
    /// How many rows the register holds of what nothing serves yet: exactly
    /// this many ([`UNSERVED_ROWS`]).
    unserved_allowance: usize,
    /// The crates a row's test may be one of ([`END_TO_END_CRATES`]), each
    /// as its directory with a trailing `/`.
    end_to_end: &'a [&'a str],
    /// How a row's test reaches the server or the library
    /// ([`END_TO_END_ENTRIES`]).
    entries: &'a Entries<'a>,
    /// The rows whose test may drive the server's own code in-process
    /// instead ([`IN_PROCESS_ROWS`]), by capability.
    in_process: &'a [&'a str],
}

/// What a test names to reach the server or the library ([`reaches_an_entry`]).
struct Entries<'a> {
    /// `(crate, name)`: `name(` or `name::` in the test or a helper it calls,
    /// written bare in a file whose code names `crate` (a `use` or a path),
    /// or as `crate::name`; a crate of `""` is the test file's own helper, and
    /// may sit under a module's path. A method (`.name(`) and another path's
    /// item (`TcpStream::connect`) are not it.
    names: &'a [(&'a str, &'a str)],
    /// Text a string the test reaches holds (`CARGO_BIN_EXE_engram-server`).
    strings: &'a [&'a str],
}

/// What the register check found, and how far it reached.
#[derive(Default)]
struct SurfaceCheck {
    findings: Vec<String>,
    /// The statement forms the grammar's variants write in their docs.
    forms: usize,
    /// Distinct capabilities the pages name, per surface.
    statements: usize,
    keys: usize,
    subcommands: usize,
    flags: usize,
    procedures: usize,
    /// The register's rows.
    rows: usize,
    /// Of them, the configuration rows held at the parse level only.
    parse_level: usize,
    /// Of them, the rows with a listed reason in place of a test.
    untested: usize,
}

/// Where a capability is reached from: the register's second column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Surface {
    /// An administrative statement, over Bolt or through the library.
    Statement,
    /// A key of the configuration file.
    Configuration,
    /// An `engram-server` subcommand.
    Cli,
    /// A command-like `engram-server` flag: one that does its work and exits
    /// rather than setting how the server serves (`--hash-password`).
    Flag,
    /// A procedure a `CALL` reaches (`engram.export.file`).
    Procedure,
}

impl Surface {
    const ALL: [Surface; 5] =
        [Surface::Statement, Surface::Configuration, Surface::Cli, Surface::Flag, Surface::Procedure];
    /// A configuration row whose key is held at the parse level only, as the
    /// register writes it ([`PARSE_LEVEL_ROWS`]).
    const PARSE_LEVEL: &'static str = "configuration-parse";

    /// As the register writes it.
    fn word(self) -> &'static str {
        match self {
            Surface::Statement => "statement",
            Surface::Configuration => "configuration",
            Surface::Cli => "cli",
            Surface::Flag => "flag",
            Surface::Procedure => "procedure",
        }
    }

    /// As a finding names a capability reached from it.
    fn noun(self) -> &'static str {
        match self {
            Surface::Statement => "statement",
            Surface::Configuration => "configuration key",
            Surface::Cli => "subcommand",
            Surface::Flag => "command-like flag",
            Surface::Procedure => "procedure",
        }
    }

    /// The surface a register's cell names, and whether the row is held at
    /// the parse level only.
    fn parse(s: &str) -> Option<(Surface, bool)> {
        if s == Surface::PARSE_LEVEL {
            return Some((Surface::Configuration, true));
        }
        Surface::ALL.into_iter().find(|x| x.word() == s).map(|x| (x, false))
    }
}

/// A capability one page names, and where.
struct Named {
    surface: Surface,
    /// A configuration key as `[section] key`, a subcommand as its words, a
    /// statement as the page wrote it.
    name: String,
    /// A statement's capitalised words, in order; empty for the others.
    words: Vec<String>,
    /// The grammar's form a statement belongs to; empty for the others.
    family: String,
    /// `page:line`.
    at: String,
}

/// One row of the register, once its form is known to fit its surface.
struct Row {
    capability: String,
    surface: Surface,
    /// A configuration row held at the parse level only.
    parse_only: bool,
    /// A statement row's capitalised words, cut at each `…`.
    segments: Vec<Vec<String>>,
    /// The grammar's form a statement row belongs to.
    family: String,
}

/// The register's rule over its inputs. Pure, so its own tests and its
/// canary run it over fixtures, as the gate runs it over the tree.
fn check_surfaces(inp: &SurfaceInputs<'_>) -> SurfaceCheck {
    let mut findings = Vec::new();
    let (grammar, formless) = grammar_forms(inp.grammar);
    let forms: BTreeSet<String> = grammar.iter().map(Form::head).collect();
    for variant in &formless {
        findings.push(format!(
            "the grammar's `AdminCmd::{variant}` names no statement form in backticks in its doc \
             ({ADMIN_GRAMMAR}), so no row can hold what it parses: write the form, as the other \
             variants do"
        ));
    }
    let tables = config_tables(inp.config_src);
    let procedures = catalogue_procedures(inp.catalogue);
    let parsed_flags = flags_parsed(inp.cli_src);

    // ── What the book names ────────────────────────────────────────────────
    let mut named = Vec::new();
    for (page, text) in inp.pages {
        named_capabilities(page, text, &forms, &procedures, &mut named, &mut findings);
    }

    // ── The register, row by row ───────────────────────────────────────────
    let mut cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut read = |p: &str| -> Option<String> {
        cache
            .entry(p.to_string())
            .or_insert_with(|| (inp.read)(p))
            .clone()
    };
    let mut rows: Vec<Row> = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut written = 0usize;
    let mut untested = 0usize;
    let mut unserved_rows = 0usize;
    // The listed in-process rows the register holds with a test.
    let mut in_process_seen: BTreeSet<String> = BTreeSet::new();
    for (i, raw) in inp.register.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        written += 1;
        let at = format!("{SURFACES}:{}", i + 1);
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let [capability, surface, test] = cells[..] else {
            findings.push(format!(
                "{at}: expected `capability | surface | end-to-end test`, found {} cell(s)",
                cells.len()
            ));
            continue;
        };
        let capability = capability.split_whitespace().collect::<Vec<_>>().join(" ");
        if capability.is_empty() {
            findings.push(format!("{at}: a row that names no capability"));
            continue;
        }
        if let Some(first) = seen.get(&capability) {
            findings.push(format!("{at}: `{capability}` is held by line {first} already"));
            continue;
        }
        seen.insert(capability.clone(), i + 1);

        let surface = if surface.is_empty() {
            findings.push(format!(
                "{at}: `{capability}` names no surface. A capability the book names is reached \
                 from a statement, a configuration key, a subcommand, a command-like flag or a \
                 procedure: say which (statement · configuration · {} · cli · flag · procedure), or \
                 take it out of the book until something reaches it",
                Surface::PARSE_LEVEL
            ));
            None
        } else {
            let parsed = Surface::parse(surface);
            if parsed.is_none() {
                findings.push(format!(
                    "{at}: `{capability}`: `{surface}` is not a surface (statement · configuration \
                     · {} · cli · flag · procedure)",
                    Surface::PARSE_LEVEL
                ));
            }
            parsed
        };
        // A listed reason in place of a test: counted, and held to its
        // allowance below.
        let unserved = test.strip_prefix("unserved:").map(str::trim);
        let reason = test.strip_prefix("untested:").map(str::trim);
        if let Some(why) = unserved {
            unserved_rows += 1;
            if why.is_empty() {
                findings.push(format!(
                    "{at}: `{capability}` is listed unserved and says not what it waits for: say it, or name the test"
                ));
            }
        } else if let Some(why) = reason {
            untested += 1;
            if why.is_empty() {
                findings.push(format!(
                    "{at}: `{capability}` is listed untested and gives no reason: say why no end-to-end \
                     test drives it, or name the test"
                ));
            }
        } else if test.is_empty() {
            findings.push(format!(
                "{at}: `{capability}` names no end-to-end test: a capability is held to the test \
                 that drives it through its surface, or to a listed reason (`untested: why`)"
            ));
        }
        let Some((surface, parse_only)) = surface else { continue };
        let Some(mut row) = row_form(&capability, surface, &forms, &at, &mut findings) else {
            continue;
        };
        row.parse_only = parse_only;

        // The surface exists where the server reads it: a key in the table
        // its section is read into, a subcommand where the server matches it.
        let mut table_key = false;
        match surface {
            Surface::Statement => {}
            Surface::Configuration => {
                let (section, key) = parse_key(&capability).unwrap_or((None, ""));
                let place = section.map_or("the file's top level".to_string(), |s| format!("`{s}`"));
                match config_table(&tables, section) {
                    Err(why) => findings.push(format!(
                        "{at}: `{capability}`: {why}: the book names a key the server would refuse"
                    )),
                    Ok((name, keys)) => match keys.get(key) {
                        None => findings.push(format!(
                            "{at}: `{capability}`: `{key}` is no field of `{name}`, the table the \
                             configuration parser ({CONFIG_SOURCE}) reads {place} into: the book \
                             names a key the server would refuse"
                        )),
                        Some(value) => {
                            table_key = value.as_ref().is_some_and(|t| tables.contains_key(t));
                        }
                    },
                }
            }
            Surface::Cli => {
                for w in capability.split(' ') {
                    if !inp.server_src.contains(&format!("\"{w}\"")) {
                        findings.push(format!(
                            "{at}: `{capability}`: the server's source ({SERVER_SOURCE}) never \
                             matches `\"{w}\"`, so no command line reaches it"
                        ));
                    }
                }
            }
            Surface::Flag => {
                // `--help` and `--version` are parsed, and left out of
                // what the reference check compares.
                if !parsed_flags.contains(&capability) && !inp.cli_src.contains(&format!("\"{capability}\"")) {
                    findings.push(format!(
                        "{at}: `{capability}`: the CLI ({CLI_SOURCE}) never parses `{capability}`, so no \
                         command line reaches it"
                    ));
                }
            }
            Surface::Procedure => {
                if !procedures.values().any(|p| *p == capability) {
                    findings.push(format!(
                        "{at}: `{capability}`: the procedure catalogue ({PROCEDURE_CATALOGUE}) declares no \
                         `{capability}`, so no `CALL` reaches it"
                    ));
                }
            }
        }

        // The book names it: a row nothing names is either stale or holds a
        // capability the book never promised. A procedure's row is held to
        // the catalogue instead, which declares every one the engine takes:
        // the book names the algorithms as a grid, not one by one.
        // What nothing serves yet is named by none, and the page that names
        // it comes with its test.
        let on_a_page = named.iter().find(|n| covers(&row, n));
        if unserved.is_some() {
            if let Some(n) = on_a_page {
                findings.push(format!(
                    "{at}: `{capability}` is listed unserved, and {} names it: the book promises what nothing \
                     serves. Take it off the page, or give the row the test that drives it",
                    n.at
                ));
            }
        } else if surface != Surface::Procedure && on_a_page.is_none() {
            findings.push(format!(
                "{at}: `{capability}` is named by no page of the book's using and reference \
                 chapters: take the row out, or document what it reaches"
            ));
        }

        // Its test exists, is a test a gate runs, is one of the server's or
        // the library's, and reaches the surface itself: in what it, or a
        // helper it calls, sends or writes.
        if !test.is_empty() && reason.is_none() && unserved.is_none() {
            let mut end_to_end = true;
            if let Some((path, _)) = test.split_once("::")
                && !inp.end_to_end.iter().any(|c| path.starts_with(c))
            {
                end_to_end = false;
                findings.push(format!(
                    "{at}: `{capability}`: `{path}` is a test of neither the server nor the library ({}): a \
                     row's test drives its capability as a client or a program does, over Bolt or the command \
                     line, or through the embedded library, where an engine crate's test calls the engine's \
                     own API with no session, principal or grant between them",
                    inp.end_to_end.join(", ")
                ));
            }
            match resolve_test(test, &mut read) {
                Err(why) => findings.push(format!("{at}: `{capability}`: {why}")),
                Ok(text) => {
                    let (path, name) = test.split_once("::").unwrap_or((test, ""));
                    let strings = reached_strings(&text, name);
                    if let Some(missing) = unnamed_surface(&row, &strings, table_key) {
                        findings.push(format!(
                            "{at}: `{capability}`: `{name}` in `{path}` never names `{missing}` in \
                             what it sends or writes, nor does a helper it calls there, so its \
                             test does not reach the capability through its surface"
                        ));
                    }
                    // In a server's or the library's test, by what it calls:
                    // the crate rule above cannot see a test there that
                    // drives the engine directly (ledger L-1619).
                    if end_to_end {
                        let reach = reaches_an_entry(&text, name, inp.entries);
                        let listed = inp.in_process.contains(&capability.as_str());
                        if listed {
                            in_process_seen.insert(capability.clone());
                        }
                        if !reach.reached && !listed {
                            let instead = reach.engine.map_or(String::new(), |e| {
                                format!(", and it calls the engine's own `{e}` with no server, session or library between them")
                            });
                            findings.push(format!(
                                "{at}: `{capability}`: `{name}` in `{path}` reaches neither the server nor the library, \
                                 nor does a helper it calls there{instead}: a row's test drives its capability as a \
                                 client or a program does, through a connection of the shared TLS harness \
                                 (`engram_test_tls`), the `engram-server` binary, or the embedded library's \
                                 `engram::Database`"
                            ));
                        } else if reach.reached && listed {
                            findings.push(format!(
                                "{at}: `{capability}` is listed in IN_PROCESS_ROWS (xtask/src/docs.rs) as a row whose \
                                 test drives the server's own code in-process, and `{name}` now reaches the server or \
                                 the library: take it off the list, so the list follows the debt down"
                            ));
                        }
                    }
                }
            }
        }
        rows.push(row);
    }

    // ── The in-process rows: each listed one is still in-process ───────────
    for listed in inp.in_process.iter().filter(|c| !in_process_seen.contains(**c)) {
        findings.push(format!(
            "IN_PROCESS_ROWS (xtask/src/docs.rs) lists `{listed}`, which no row of {SURFACES} holds with a test of \
             the server or the library: take it off the list"
        ));
    }

    // ── The parse-level rows: counted, and held to their allowance ─────────
    let parse_level = rows.iter().filter(|r| r.parse_only).count();
    let allowance = inp.parse_level_allowance;
    if parse_level > allowance {
        findings.push(format!(
            "{SURFACES} holds {parse_level} configuration row(s) at the parse level only \
             (`{}`), more than the {allowance} it is allowed (PARSE_LEVEL_ROWS in \
             xtask/src/docs.rs): name a test that serves from a file setting the key and shows \
             the server acting on it, or raise the allowance in the same change, where a \
             reviewer sees the debt grow",
            Surface::PARSE_LEVEL
        ));
    } else if parse_level < allowance {
        findings.push(format!(
            "{SURFACES} holds {parse_level} configuration row(s) at the parse level only, fewer \
             than the {allowance} it is allowed: lower PARSE_LEVEL_ROWS in xtask/src/docs.rs to \
             {parse_level}, so the allowance follows the register down"
        ));
    }

    // ── The rows with a listed reason: counted, and held to their allowance ─
    let untested_allowance = inp.untested_allowance;
    if untested > untested_allowance {
        findings.push(format!(
            "{SURFACES} holds {untested} row(s) with a listed reason in place of a test (`untested: \
             why`), more than the {untested_allowance} it is allowed (UNTESTED_ROWS in \
             xtask/src/docs.rs): name the test that drives the capability, or raise the allowance in \
             the same change, where a reviewer sees the debt grow"
        ));
    } else if untested < untested_allowance {
        findings.push(format!(
            "{SURFACES} holds {untested} row(s) with a listed reason in place of a test, fewer than the \
             {untested_allowance} it is allowed: lower UNTESTED_ROWS in xtask/src/docs.rs to {untested}, \
             so the allowance follows the register down"
        ));
    }

    // ── The rows nothing serves yet: counted, and held to their allowance ──
    let unserved_allowance = inp.unserved_allowance;
    if unserved_rows != unserved_allowance {
        findings.push(format!(
            "{SURFACES} holds {unserved_rows} row(s) of what nothing serves yet (`unserved: why`), and \
             UNSERVED_ROWS in xtask/src/docs.rs says {unserved_allowance}: raise it in the same change, where a \
             reviewer sees it, or lower it as a row is given its test"
        ));
    }

    // ── The book's half: everything a page names has a row ─────────────────
    let mut uncovered: BTreeMap<(Surface, String), Vec<&str>> = BTreeMap::new();
    for n in &named {
        if !rows.iter().any(|r| covers(r, n)) {
            uncovered
                .entry((n.surface, n.name.clone()))
                .or_default()
                .push(&n.at);
        }
    }
    for ((surface, name), sites) in &uncovered {
        let more = match sites.len() {
            1 => String::new(),
            k => format!(" (and {} more place(s))", k - 1),
        };
        findings.push(format!(
            "{} names the {} `{name}`, which no row of {SURFACES} holds{more}: give it a row \
             naming its surface and the test that drives it there",
            sites[0],
            surface.noun()
        ));
    }

    // ── The grammar's half: every statement form it declares has a row ─────
    //
    // Each form a variant's doc writes, not only each two-word head: a
    // variant sharing a head with another (`SET LEGAL HOLD`, `SET LEGAL
    // RETENTION`) is a statement of its own, and a row holds it only where
    // the row's words are the form's.
    for form in &grammar {
        let family = family_of(&opening_words(&form.text), &forms).unwrap_or_default();
        let held = rows.iter().any(|r| {
            r.surface == Surface::Statement && r.family == family && pattern_matches(&r.segments, &form.keywords)
        });
        if !held {
            findings.push(format!(
                "the grammar's `{}` (`AdminCmd::{}`) has no row in {SURFACES} that matches it: the \
                 server takes a statement the register does not hold, so the book either does not \
                 name it or names it untested",
                form.text, form.variant
            ));
        }
    }

    // ── The catalogue's half: every procedure a `CALL` reaches has a row ───
    //
    // The book names some procedures one by one and the algorithms' grid as
    // a grid, so a row for each is required from the catalogue itself, as
    // a row for each statement form is from the grammar.
    for display in procedures.values() {
        let held = rows.iter().any(|r| r.surface == Surface::Procedure && r.capability == *display);
        if !held {
            findings.push(format!(
                "the procedure catalogue's `{display}` has no row in {SURFACES}: the engine takes a `CALL` \
                 the register does not hold, so the book either does not name it or names it untested"
            ));
        }
    }

    let distinct = |s: Surface| {
        named
            .iter()
            .filter(|n| n.surface == s)
            .map(|n| n.name.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };
    SurfaceCheck {
        forms: grammar.len(),
        statements: distinct(Surface::Statement),
        keys: distinct(Surface::Configuration),
        subcommands: distinct(Surface::Cli),
        flags: distinct(Surface::Flag),
        procedures: distinct(Surface::Procedure),
        rows: written,
        parse_level,
        untested,
        findings,
    }
}

/// A row's capability, checked against the form its surface takes: a
/// statement as its capitalised words, with `…` where it has more; a key as
/// `[section] key`, or `key` at the top of the file; a subcommand as its one
/// or two words.
fn row_form(
    capability: &str,
    surface: Surface,
    forms: &BTreeSet<String>,
    at: &str,
    findings: &mut Vec<String>,
) -> Option<Row> {
    let mut row = Row {
        capability: capability.to_string(),
        surface,
        parse_only: false,
        segments: Vec::new(),
        family: String::new(),
    };
    let fits = match surface {
        Surface::Statement => {
            row.segments = capability
                .split('…')
                .map(|seg| seg.split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .collect();
            let well_formed = row
                .segments
                .iter()
                .all(|seg| !seg.is_empty() && seg.iter().all(|w| is_keyword(w)));
            if well_formed {
                let opening: Vec<&str> = row.segments[0].iter().map(String::as_str).collect();
                match family_of(&opening, forms) {
                    Some(f) => row.family = f,
                    None => {
                        findings.push(format!(
                            "{at}: `{capability}` begins no statement the administrative grammar \
                             has ({ADMIN_GRAMMAR})"
                        ));
                        return None;
                    }
                }
            }
            well_formed
        }
        Surface::Configuration => parse_key(capability).is_some(),
        Surface::Cli => {
            let words: Vec<&str> = capability.split(' ').collect();
            words.len() <= 2 && words.iter().all(|w| is_subcommand_word(w))
        }
        Surface::Flag => capability.strip_prefix("--").is_some_and(is_flag_body),
        Surface::Procedure => is_procedure_name(capability),
    };
    if !fits {
        findings.push(format!(
            "{at}: `{capability}` is not written as a {} is: {}",
            surface.noun(),
            match surface {
                Surface::Statement => "its capitalised words, with `…` where the statement has more",
                Surface::Configuration => "`[section] key`, or `key` at the top of the file",
                Surface::Cli => "its one or two words, as `keystore rotate-root`",
                Surface::Flag => "the long flag, as `--hash-password`",
                Surface::Procedure => "its dotted name as the catalogue declares it, as `engram.export.file`",
            }
        ));
        return None;
    }
    Some(row)
}

/// Whether `row` holds what `n` names: a statement of its form whose words
/// it matches, or one that names the row's opening words in part
/// (`DESTROY KEYS` for `DESTROY KEYS FOR REALM`); the same key or subcommand.
fn covers(row: &Row, n: &Named) -> bool {
    if row.surface != n.surface {
        return false;
    }
    match n.surface {
        Surface::Statement => {
            row.family == n.family
                && (pattern_matches(&row.segments, &n.words)
                    || row.segments[0].starts_with(&n.words))
        }
        Surface::Configuration | Surface::Cli | Surface::Flag | Surface::Procedure => row.capability == n.name,
    }
}

/// `words` open with the first segment, and hold every later one, each
/// whole, in order.
fn pattern_matches(segments: &[Vec<String>], words: &[String]) -> bool {
    let Some((first, rest)) = segments.split_first() else {
        return false;
    };
    if !words.starts_with(first) {
        return false;
    }
    let mut at = first.len();
    for seg in rest {
        if words.len() < seg.len() {
            return false;
        }
        match (at..=words.len() - seg.len()).find(|&i| words[i..i + seg.len()] == seg[..]) {
            Some(i) => at = i + seg.len(),
            None => return false,
        }
    }
    true
}

/// A capitalised word of a statement — `GRANT`, `ON`, `NO` — and never a
/// one-letter placeholder such as `L`.
fn is_keyword(w: &str) -> bool {
    w.len() >= 2
        && w.as_bytes()[0].is_ascii_uppercase()
        && w.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
}

/// The capitalised words a statement opens with, up to its first
/// placeholder, literal or bracket.
fn opening_words(text: &str) -> Vec<&str> {
    text.split_whitespace().take_while(|w| is_keyword(w)).collect()
}

/// Every capitalised word of a statement, in order, whatever lies between.
fn keywords(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| is_keyword(w))
        .map(str::to_string)
        .collect()
}

/// The grammar's form a statement opening with `words` belongs to: its first
/// two words where a form opens with them, else its first.
fn family_of(words: &[&str], forms: &BTreeSet<String>) -> Option<String> {
    if let [a, b, ..] = words {
        let two = format!("{a} {b}");
        if forms.contains(&two) {
            return Some(two);
        }
    }
    words
        .first()
        .filter(|w| forms.contains(**w))
        .map(|w| w.to_string())
}

/// One statement form a variant of `AdminCmd` writes in its doc.
struct Form {
    /// The variant.
    variant: String,
    /// The form as the doc writes it, its spaces collapsed.
    text: String,
    /// Its capitalised words, in order, whatever lies between.
    keywords: Vec<String>,
}

impl Form {
    /// The one or two capitalised words it opens with.
    fn head(&self) -> String {
        let opening = opening_words(&self.text);
        opening[..opening.len().min(2)].join(" ")
    }
}

/// The grammar's statement forms, and the variants whose doc writes none.
///
/// Read from the doc of every variant of `AdminCmd`, which writes each form
/// in backticks (`` `SET LEGAL HOLD ON REALM r` ``), so a statement added to
/// the grammar is a form here without anyone listing it. A backticked word
/// alone (`` `FORCE` ``) is part of a form, not one, and a field's doc is not
/// read. A variant whose doc writes no form is named, since no row could
/// hold a statement nothing writes down.
fn grammar_forms(grammar: &str) -> (Vec<Form>, Vec<String>) {
    let (mut forms, mut formless) = (Vec::new(), Vec::new());
    let Some(start) = grammar.find("pub enum AdminCmd {") else {
        return (forms, formless);
    };
    let body = &grammar[start..];
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    let mut doc = String::new();
    for line in body.lines().skip(1) {
        if let Some(text) = line.strip_prefix("    ///") {
            doc.push_str(text);
            doc.push(' ');
            continue;
        }
        if line.starts_with("    #[") {
            continue;
        }
        let variant: String = line
            .strip_prefix("    ")
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
            .map(|rest| rest.chars().take_while(char::is_ascii_alphanumeric).collect())
            .unwrap_or_default();
        if !variant.is_empty() {
            let before = forms.len();
            for span in doc.split('`').skip(1).step_by(2) {
                if !opening_words(span).is_empty() && span.split_whitespace().count() >= 2 {
                    forms.push(Form {
                        variant: variant.clone(),
                        text: span.split_whitespace().collect::<Vec<_>>().join(" "),
                        keywords: keywords(span),
                    });
                }
            }
            if forms.len() == before {
                formless.push(variant);
            }
        }
        doc.clear();
    }
    (forms, formless)
}

/// The grammar's statement forms, each by the one or two capitalised words
/// it opens with: the families a statement of the book belongs to.
#[cfg(test)]
fn grammar_heads(grammar: &str) -> BTreeSet<String> {
    grammar_forms(grammar).0.iter().map(Form::head).collect()
}

/// Everything one page names: the administrative statements in its `cypher`
/// blocks and its code spans, the configuration keys in its key tables and
/// `toml` blocks, and the subcommands it runs. A `cypher` line that begins
/// no statement of the grammar and opens with a capitalised word the query
/// language does not have, or with two that are not one of its heads
/// ([`QUERY_HEADS`]), is a finding: the page promises a statement the server
/// refuses.
fn named_capabilities(
    page: &str,
    text: &str,
    forms: &BTreeSet<String>,
    procedures: &BTreeMap<String, String>,
    named: &mut Vec<Named>,
    findings: &mut Vec<String>,
) {
    let mut fence: Option<String> = None;
    let mut toml_section = String::new();
    let mut section: Option<String> = None;
    let mut table: Option<Table> = None;
    // The page with every block blanked, so its code spans are read from the
    // prose alone and its line numbers stay the page's.
    let mut prose = String::new();
    for (i, line) in text.lines().enumerate() {
        let at = format!("{page}:{}", i + 1);
        let trimmed = line.trim();
        if let Some(lang) = trimmed.strip_prefix("```") {
            fence = match fence {
                None => Some(lang.trim().to_string()),
                Some(_) => None,
            };
            toml_section.clear();
            table = None;
            prose.push('\n');
            continue;
        }
        if let Some(lang) = &fence {
            prose.push('\n');
            subcommands_in(line, &at, named);
            match lang.as_str() {
                "cypher" => {
                    statement_in(line, &at, forms, true, named, findings);
                    procedures_called(line, &at, procedures, named, findings);
                }
                "toml" => key_in_toml(line, &at, &mut toml_section, named),
                _ => {}
            }
            continue;
        }
        prose.push_str(line);
        prose.push('\n');

        if trimmed.starts_with('#') {
            section = heading_section(trimmed, section.as_deref());
        } else if let Some(s) = trimmed
            .strip_prefix('`')
            .and_then(|r| r.strip_suffix("`:"))
            .filter(|s| is_section(s))
        {
            // `[bao.auth]`: — a table's section named on the line above it.
            section = Some(s.to_string());
        }

        if !trimmed.starts_with('|') {
            table = None;
            continue;
        }
        let cells: Vec<&str> = trimmed.trim_matches('|').split('|').map(str::trim).collect();
        match &mut table {
            None => table = Some(Table::of(&cells, section.as_deref())),
            Some(t) => t.row(&cells, &at, named),
        }
    }
    for (line, span) in code_spans(&prose) {
        let at = format!("{page}:{line}");
        statement_in(&span, &at, forms, false, named, findings);
        subcommands_in(&span, &at, named);
        procedures_called(&span, &at, procedures, named, findings);
        // A procedure named on its own, as a name and not a call.
        let bare = span.trim().trim_end_matches("()");
        if let Some(display) = procedures.get(&bare.to_ascii_lowercase()) {
            push_named(Surface::Procedure, display, &at, named);
        }
    }
}

/// Every procedure `text` calls (`CALL name(…)`): named, by the name the
/// catalogue declares, or a finding where the catalogue declares none, since
/// the page promises a procedure the engine refuses.
fn procedures_called(
    text: &str,
    at: &str,
    procedures: &BTreeMap<String, String>,
    named: &mut Vec<Named>,
    findings: &mut Vec<String>,
) {
    let mut rest = text;
    while let Some(i) = rest.find("CALL ") {
        let after = rest[i + 5..].trim_start();
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            .collect();
        rest = &rest[i + 5..];
        if !is_procedure_name(&name) {
            continue; // `CALL {` opens a subquery
        }
        match procedures.get(&name.to_ascii_lowercase()) {
            Some(display) => push_named(Surface::Procedure, display, at, named),
            // A page that holds no catalogue says nothing of one.
            None if procedures.is_empty() => {}
            None => findings.push(format!(
                "{at} calls the procedure `{name}`, which the procedure catalogue \
                 ({PROCEDURE_CATALOGUE}) does not declare: the book promises a procedure the engine refuses"
            )),
        }
    }
}

/// A procedure's dotted name: two or more segments of letters, digits and
/// `_`, the first opening with a lower-case letter.
fn is_procedure_name(s: &str) -> bool {
    let segments: Vec<&str> = s.split('.').collect();
    segments.len() >= 2
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && segments.iter().all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// The procedures the catalogue declares, by the name the engine reads (any
/// case, so lower-cased), each with the name it is written by.
fn catalogue_procedures(catalogue: &str) -> BTreeMap<String, String> {
    catalogue
        .lines()
        .filter_map(|l| l.trim().strip_prefix("display: \"")?.strip_suffix("\","))
        .map(|d| (d.to_ascii_lowercase(), d.to_string()))
        .collect()
}

fn push_named(surface: Surface, name: &str, at: &str, named: &mut Vec<Named>) {
    named.push(Named {
        surface,
        name: name.to_string(),
        words: Vec::new(),
        family: String::new(),
        at: at.to_string(),
    });
}

/// What a markdown table's rows hold, decided by its header.
enum Table {
    /// `| key | … |` under a section, or `| table | key | … |`: one key, or
    /// several, per row.
    Keys {
        section: Option<String>,
        key_col: usize,
        table_col: Option<usize>,
    },
    /// Any other table: a row whose type is `command` is a subcommand.
    Other,
}

impl Table {
    fn of(header: &[&str], section: Option<&str>) -> Table {
        match header {
            ["key", ..] if section.is_some() => Table::Keys {
                section: section.map(str::to_string),
                key_col: 0,
                table_col: None,
            },
            ["table", "key", ..] => Table::Keys {
                section: None,
                key_col: 1,
                table_col: Some(0),
            },
            _ => Table::Other,
        }
    }

    fn row(&mut self, cells: &[&str], at: &str, named: &mut Vec<Named>) {
        if cells.iter().all(|c| c.chars().all(|ch| matches!(ch, '-' | ':' | ' '))) {
            return; // the separator under the header
        }
        match self {
            Table::Keys {
                section,
                key_col,
                table_col,
            } => {
                if let Some(t) = (*table_col).and_then(|c| cells.get(c)) {
                    if let Some(s) = spans_of(t).into_iter().find(|s| is_section(s)) {
                        *section = Some(s);
                    }
                }
                let (Some(section), Some(cell)) = (section.as_deref(), cells.get(*key_col)) else {
                    return;
                };
                for key in spans_of(cell).into_iter().filter(|k| is_key(k)) {
                    named.push(Named {
                        surface: Surface::Configuration,
                        name: format!("{section} {key}"),
                        words: Vec::new(),
                        family: String::new(),
                        at: at.to_string(),
                    });
                }
            }
            Table::Other => {
                // A flag that does its work and exits: a command, not a
                // setting (`--hash-password`, `--version`).
                if cells.join(" ").contains("and exit") {
                    let flag = cells.first().into_iter().flat_map(|c| spans_of(c)).find_map(|s| {
                        let word = s.split_whitespace().next().unwrap_or("").to_string();
                        word.strip_prefix("--").is_some_and(is_flag_body).then_some(word)
                    });
                    if let Some(flag) = flag {
                        push_named(Surface::Flag, &flag, at, named);
                        return;
                    }
                }
                if cells.get(1) == Some(&"command") {
                    let cell = cells[0].trim_matches('`');
                    let words: Vec<&str> = cell
                        .split_whitespace()
                        .take_while(|w| is_subcommand_word(w))
                        .take(2)
                        .collect();
                    if !words.is_empty() {
                        push_subcommand(&words.join(" "), at, named);
                    }
                }
            }
        }
    }
}

/// The text of every single-backtick span in `s`.
fn spans_of(s: &str) -> Vec<String> {
    s.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// The section a heading opens: a backticked `[section]` or `[[section]]`,
/// or a backticked name under one (`introspection` under `[[oidc.issuer]]`
/// is `[oidc.issuer.introspection]`). Any other heading closes the section,
/// so no table under it is read as one of its keys.
fn heading_section(heading: &str, current: Option<&str>) -> Option<String> {
    let spans = spans_of(heading);
    if let Some(s) = spans.iter().find(|s| is_section(s)) {
        return Some(s.clone());
    }
    let parent = current?;
    let name = spans.iter().find(|s| is_key(s))?;
    Some(format!("[{}.{name}]", parent.trim_matches(|c| c == '[' || c == ']')))
}

/// `[section]` or `[[section]]`.
fn is_section(s: &str) -> bool {
    let inner = s
        .strip_prefix("[[")
        .and_then(|r| r.strip_suffix("]]"))
        .or_else(|| s.strip_prefix('[').and_then(|r| r.strip_suffix(']')));
    inner.is_some_and(|i| {
        !i.is_empty()
            && i.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    })
}

/// A key as the configuration file spells it.
fn is_key(s: &str) -> bool {
    s.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || *b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// `[section] key`, or `key` at the top of the file.
fn parse_key(capability: &str) -> Option<(Option<&str>, &str)> {
    match capability.split_once(' ') {
        Some((section, key)) if is_section(section) && is_key(key) => Some((Some(section), key)),
        None if is_key(capability) => Some((None, capability)),
        _ => None,
    }
}

/// The configuration parser's tables, read from its source: each struct, or
/// enum of tables, by name, with the keys it takes and, for a key whose value
/// is a struct or enum of its own, that type's name.
type ConfigTables = BTreeMap<String, BTreeMap<String, Option<String>>>;

/// Every struct and enum `src` declares at its top level, with its keys: a
/// field by its serde name (`rename` where it has one), and for an enum
/// whose variants are tables told apart by a `tag`, the tag and every
/// variant's fields. Its structs refuse every unknown key, so a key the book
/// names that its section's table lacks is one a boot refuses.
fn config_tables(src: &str) -> ConfigTables {
    let serde = |attr: &str, name: &str| -> Option<String> {
        let at = attr.find(&format!("{name} = \""))? + name.len() + 4;
        attr[at..].split('"').next().map(str::to_string)
    };
    let mut tables = ConfigTables::new();
    let mut attrs: Vec<&str> = Vec::new();
    let mut lines = src.lines();
    while let Some(line) = lines.next() {
        if line.starts_with("#[") {
            attrs.push(line);
            continue;
        }
        let item = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line);
        let (is_enum, header) = match (item.strip_prefix("struct "), item.strip_prefix("enum ")) {
            (Some(h), _) => (false, h),
            (_, Some(h)) => (true, h),
            _ => {
                if !line.starts_with("//") {
                    attrs.clear();
                }
                continue;
            }
        };
        let tag = attrs.iter().find_map(|a| serde(a, "tag"));
        attrs.clear();
        let Some(name) = header.strip_suffix(" {") else {
            continue; // a unit or tuple struct: no table
        };
        let mut keys = BTreeMap::new();
        if let Some(tag) = tag {
            keys.insert(tag, None);
        }
        // A struct's fields sit one level in; a tagged enum's, in its
        // variants, two.
        let depth = if is_enum { 8 } else { 4 };
        let mut field_attrs: Vec<&str> = Vec::new();
        for body in lines.by_ref() {
            if body == "}" {
                break;
            }
            let t = body.trim_start();
            if t.starts_with("#[") {
                field_attrs.push(t);
                continue;
            }
            if t.starts_with("//") || t.is_empty() {
                continue;
            }
            let at_depth = body.len() - t.len() == depth;
            let t = t
                .strip_prefix("pub(crate) ")
                .or_else(|| t.strip_prefix("pub "))
                .unwrap_or(t);
            if let Some((field, ty)) = t.split_once(": ").filter(|(f, _)| at_depth && is_key(f)) {
                let key = field_attrs
                    .iter()
                    .find_map(|a| serde(a, "rename"))
                    .unwrap_or_else(|| field.to_string());
                let mut ty = ty.trim_end_matches(',');
                for wrapper in ["Option<", "Vec<", "Box<"] {
                    if let Some(inner) = ty.strip_prefix(wrapper).and_then(|r| r.strip_suffix('>')) {
                        ty = inner;
                    }
                }
                keys.insert(key, Some(ty.to_string()));
            }
            field_attrs.clear();
        }
        tables.insert(name.trim().to_string(), keys);
    }
    tables
}

/// The table `section` is read into, found from [`CONFIG_ROOT`] by its
/// dotted names (`[tls.bao_pki]` is `FileRoot`'s `tls`, then that table's
/// `bao_pki`), with its name; or why there is none.
fn config_table<'t>(
    tables: &'t ConfigTables,
    section: Option<&str>,
) -> Result<(&'t str, &'t BTreeMap<String, Option<String>>), String> {
    let table = |t: &str| tables.get_key_value(t).map(|(n, k)| (n.as_str(), k));
    let (mut name, mut keys) = table(CONFIG_ROOT).ok_or_else(|| {
        format!(
            "the configuration parser ({CONFIG_SOURCE}) has no `{CONFIG_ROOT}`, the table its \
             file's top level is read into"
        )
    })?;
    let path = section.map_or("", |s| s.trim_matches(|c| c == '[' || c == ']'));
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        let next = keys.get(seg).and_then(Option::as_deref).and_then(table);
        let Some((n, k)) = next else {
            return Err(format!(
                "`{}` is no table of the configuration parser ({CONFIG_SOURCE}): `{name}` has no \
                 table `{seg}`",
                section.unwrap_or_default()
            ));
        };
        (name, keys) = (n, k);
    }
    Ok((name, keys))
}

/// A `toml` block's line: a table header sets the section its keys are in.
fn key_in_toml(line: &str, at: &str, section: &mut String, named: &mut Vec<Named>) {
    let t = line.split('#').next().unwrap_or("").trim();
    if t.starts_with('[') {
        if is_section(t) {
            *section = t.to_string();
        }
        return;
    }
    let key: String = t
        .chars()
        .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .collect();
    if is_key(&key) && t[key.len()..].trim_start().starts_with('=') {
        named.push(Named {
            surface: Surface::Configuration,
            name: if section.is_empty() {
                key
            } else {
                format!("{section} {key}")
            },
            words: Vec::new(),
            family: String::new(),
            at: at.to_string(),
        });
    }
}

/// A statement written on a `cypher` line or in a code span. Only a block's
/// line is held to the grammar when it opens with no form of it: a code span
/// in prose names words (`ACTIVE`, `GRANTED`) as often as statements.
fn statement_in(
    text: &str,
    at: &str,
    forms: &BTreeSet<String>,
    block_line: bool,
    named: &mut Vec<Named>,
    findings: &mut Vec<String>,
) {
    // A comment is no part of the statement; `//` inside a URL is.
    let mut text = text.trim();
    for marker in [" --", " //"] {
        if let Some(i) = text.find(marker) {
            text = text[..i].trim_end();
        }
    }
    if text.starts_with("--") || text.starts_with("//") {
        return;
    }
    let opening = opening_words(text);
    if opening.is_empty() {
        return;
    }
    // A query's line opens with a word of the query language, and with two
    // capitalised words only where they are one of its heads.
    let query = QUERY_WORDS.contains(&opening[0])
        && match &opening[..] {
            [a, b, ..] => QUERY_HEADS.contains(&format!("{a} {b}").as_str()),
            _ => true,
        };
    match family_of(&opening, forms) {
        Some(family) => named.push(Named {
            surface: Surface::Statement,
            name: text.split_whitespace().collect::<Vec<_>>().join(" "),
            words: keywords(text),
            family,
            at: at.to_string(),
        }),
        None if block_line && !query => findings.push(format!(
            "{at} names `{text}`, which begins no statement the administrative grammar has \
             ({ADMIN_GRAMMAR}): the book promises a statement the server refuses"
        )),
        None => {}
    }
}

/// A subcommand's word: `keystore`, `rotate-root`.
fn is_subcommand_word(w: &str) -> bool {
    w.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && w.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Every `engram-server SUBCOMMAND` in `text`, as its one or two words.
/// `engram-server export|import` names two.
fn subcommands_in(text: &str, at: &str, named: &mut Vec<Named>) {
    const BIN: &str = "engram-server";
    let mut rest = text;
    while let Some(i) = rest.find(BIN) {
        let after = &rest[i + BIN.len()..];
        rest = after;
        if !after.starts_with(char::is_whitespace) {
            continue; // `engram-server.toml`, `engram-server-musl`
        }
        let mut words = Vec::new();
        for w in after.split_whitespace().take(2) {
            if words.is_empty() && w.contains('|') {
                if w.split('|').all(is_subcommand_word) {
                    for alt in w.split('|') {
                        push_subcommand(alt, at, named);
                    }
                }
                break;
            }
            if !is_subcommand_word(w) {
                break;
            }
            words.push(w);
        }
        if !words.is_empty() {
            push_subcommand(&words.join(" "), at, named);
        }
    }
}

fn push_subcommand(name: &str, at: &str, named: &mut Vec<Named>) {
    named.push(Named {
        surface: Surface::Cli,
        name: name.to_string(),
        words: Vec::new(),
        family: String::new(),
        at: at.to_string(),
    });
}

/// Every code span in `text`, with the line it opens on. A span opened by
/// a run of backticks closes at the next run of the same length, and never
/// crosses a blank line; a line break inside one is a space.
fn code_spans(text: &str) -> Vec<(usize, String)> {
    let b = text.as_bytes();
    let run = |at: usize| b[at..].iter().take_while(|c| **c == b'`').count();
    let mut out = Vec::new();
    let (mut i, mut line, mut counted) = (0usize, 1usize, 0usize);
    while i < b.len() {
        if b[i] != b'`' {
            i += 1;
            continue;
        }
        let n = run(i);
        let mut j = i + n;
        let mut close = None;
        while j < b.len() {
            if b[j] == b'`' {
                let m = run(j);
                if m == n {
                    close = Some(j);
                    break;
                }
                j += m;
                continue;
            }
            if b[j] == b'\n' && b.get(j + 1) == Some(&b'\n') {
                break;
            }
            j += 1;
        }
        match close {
            Some(c) => {
                line += text[counted..i].matches('\n').count();
                counted = i;
                out.push((line, text[i + n..c].replace('\n', " ").trim().to_string()));
                i = c + n;
            }
            None => i += n,
        }
    }
    out
}

/// The text of the test `path::fn` names, once it is known to be a test a
/// gate runs: a `#[test]` in a file cargo builds as a test, neither ignored
/// nor compiled out.
fn resolve_test(
    test: &str,
    read: &mut dyn FnMut(&str) -> Option<String>,
) -> Result<String, String> {
    let Some((path, name)) = test.split_once("::") else {
        return Err(format!("`{test}` names no file: write it as path::fn"));
    };
    let safe = path.ends_with(".rs")
        && !path.starts_with('/')
        && !path.contains("..")
        && !path.contains('\\')
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !safe {
        return Err(format!(
            "`{test}` is not a test's name: write it as path::fn, the path from the repository's \
             root"
        ));
    }
    let Some(in_source) = test_target(path) else {
        return Err(format!(
            "`{path}` is no file cargo builds as a test: name a test in `crates/<crate>/tests/\
             <file>.rs`, or one in a crate's `src` under `#[cfg(test)]`"
        ));
    };
    let Some(text) = read(path) else {
        return Err(format!("its test names `{path}`, which does not exist"));
    };
    let lines: Vec<&str> = text.lines().collect();
    if let Some(gate) = lines
        .iter()
        .map(|l| l.trim())
        .find(|l| l.starts_with("#![cfg(") && !platform_cfg(l))
    {
        return Err(format!("`{path}` is compiled only under `{gate}`, so no gate builds its tests"));
    }
    let mut verdict = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        let t = t.strip_prefix("pub ").unwrap_or(t);
        let t = t.strip_prefix("async ").unwrap_or(t);
        let Some(rest) = t.strip_prefix("fn ").and_then(|r| r.strip_prefix(name)) else {
            continue;
        };
        if !rest.starts_with(['(', '<']) {
            continue;
        }
        // Its attributes: the lines above it, up to the first that is
        // neither an attribute nor a comment.
        let (mut test_here, mut ignored, mut gated) = (false, false, None);
        for above in lines[..i].iter().rev() {
            let a = above.trim();
            if a.starts_with("#[") {
                test_here |= a == "#[test]";
                // `ignore` under a `cfg_attr` is ignored wherever the gate
                // runs without the condition, which is everywhere it runs.
                ignored |= a.starts_with("#[ignore") || (a.starts_with("#[cfg_attr(") && a.contains("ignore"));
                if a.starts_with("#[cfg(") && !platform_cfg(a) {
                    gated = Some(a.to_string());
                }
            } else if !a.starts_with("//") {
                break;
            }
        }
        let this = if !test_here {
            Err(format!("`{name}` is not a #[test] (in `{path}`), so nothing runs it"))
        } else if ignored {
            Err(format!("`{name}` is ignored (in `{path}`), so no gate runs it"))
        } else if let Some(gate) = gated {
            Err(format!("`{name}` is compiled only under `{gate}` (in `{path}`), so no gate builds it"))
        } else if in_source && !under_test_module(&lines[..i]) {
            Err(format!(
                "`{name}` is outside a `#[cfg(test)]` module (in `{path}`): a test in a crate's \
                 source is held in its test module"
            ))
        } else {
            Ok(())
        };
        if this.is_ok() {
            return Ok(text);
        }
        verdict = Some(this);
    }
    match verdict {
        None => Err(format!("`{path}` has no `fn {name}`")),
        Some(Err(why)) => Err(why),
        Some(Ok(())) => Ok(text),
    }
}

/// Whether `path` is a file cargo builds as a test, and if so whether it is
/// a crate's source (`Some(true)`), whose tests sit in a `#[cfg(test)]`
/// module, or a test target (`Some(false)`): a file directly under a
/// crate's `tests/`, or the `main.rs` of a directory there. A file anywhere
/// else under `tests/` is a module only some target may name.
fn test_target(path: &str) -> Option<bool> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts[..] {
        ["crates", _, "tests", _] => Some(false),
        ["crates", _, "tests", _, "main.rs"] => Some(false),
        ["crates", _, "src", ..] | ["xtask", "src", ..] => Some(true),
        _ => None,
    }
}

/// Whether a `#[cfg(…)]` or `#![cfg(…)]` attribute names only a platform —
/// `unix`, `windows`, a `target_os` or `target_family`, or `not` one — or
/// `test`, so what it gates is built where `cargo test` runs on that
/// platform.
fn platform_cfg(attr: &str) -> bool {
    fn platform(p: &str) -> bool {
        if let Some(inner) = p.strip_prefix("not(").and_then(|r| r.strip_suffix(')')) {
            return inner != "test" && platform(inner);
        }
        p == "test"
            || p == "unix"
            || p == "windows"
            || ["target_os=\"", "target_family=\""].iter().any(|k| {
                p.strip_prefix(k)
                    .and_then(|v| v.strip_suffix('"'))
                    .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            })
    }
    let pred: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    pred.strip_prefix("#![cfg(")
        .or_else(|| pred.strip_prefix("#[cfg("))
        .and_then(|r| r.strip_suffix(")]"))
        .is_some_and(platform)
}

/// Whether the line after `above` sits in a `#[cfg(test)]` module: one
/// opens somewhere in `above`.
fn under_test_module(above: &[&str]) -> bool {
    above.iter().enumerate().any(|(i, l)| {
        l.trim() == "#[cfg(test)]"
            && above[i + 1..]
                .iter()
                .map(|n| n.trim())
                .find(|n| !n.starts_with("#[") && !n.starts_with("//"))
                .is_some_and(|n| n.starts_with("mod ") || n.starts_with("pub mod ") || n.starts_with("pub(crate) mod "))
    })
}

/// A Rust source told apart: its code, with every comment, string and
/// character literal blanked to spaces (line breaks kept, so an offset is
/// the source's), and every string literal's text, by the offset of its
/// opening quote, with its escapes read as the compiler reads them.
struct Lexed {
    code: Vec<u8>,
    strings: Vec<(usize, String)>,
}

/// [`Lexed`] for `src`. Deliberately not a parser: it knows comments, string
/// and raw string literals and character literals, which is all it takes to
/// tell a test's braces and names from the text it sends.
fn lex(src: &str) -> Lexed {
    let b = src.as_bytes();
    let mut code = b.to_vec();
    let mut strings = Vec::new();
    let blank = |code: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut code[from..to.min(b.len())] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let ident = |at: usize| b[at].is_ascii_alphanumeric() || b[at] == b'_';
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut code, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = src[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
                blank(&mut code, i, end);
                i = end;
            }
            b'r' | b'b' if (i == 0 || !ident(i - 1)) && raw_string_at(&b[i..]).is_some() => {
                let (open, hashes) = raw_string_at(&b[i..]).unwrap_or_default();
                let start = i + open;
                let close = format!("\"{}", "#".repeat(hashes));
                let end = src[start..].find(&close).map_or(b.len(), |n| start + n);
                strings.push((start - 1, src[start..end].to_string()));
                let after = (end + close.len()).min(b.len());
                blank(&mut code, i, after);
                i = after;
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let end = j.min(b.len());
                strings.push((i, unescape(&src[i + 1..end])));
                blank(&mut code, i, end + 1);
                i = end + 1;
            }
            b'\'' => {
                // A character literal, or else a lifetime or a label.
                // An escape is at least one character past its backslash,
                // so `'\''` closes at its second quote.
                let len = if b.get(i + 1) == Some(&b'\\') {
                    src.get(i + 3..).and_then(|r| r.find('\'')).filter(|n| *n < 10).map(|n| n + 4)
                } else {
                    src[i + 1..]
                        .chars()
                        .next()
                        .map(char::len_utf8)
                        .filter(|n| b.get(i + 1 + n) == Some(&b'\''))
                        .map(|n| n + 2)
                };
                match len {
                    Some(n) => {
                        blank(&mut code, i, i + n);
                        i += n;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    Lexed { code, strings }
}

/// At a raw string's opening (`r"`, `r#"`, `br"`, …): how many bytes open
/// it, and how many `#` close it.
fn raw_string_at(b: &[u8]) -> Option<(usize, usize)> {
    let r = usize::from(b.first() == Some(&b'b'));
    if b.get(r) != Some(&b'r') {
        return None;
    }
    let hashes = b[r + 1..].iter().take_while(|c| **c == b'#').count();
    (b.get(r + 1 + hashes) == Some(&b'"')).then_some((r + 2 + hashes, hashes))
}

/// A string literal's text as the compiler reads it: `\n` a line break, a
/// backslash at a line's end joining it to the next line's first
/// non-blank, and the other escapes their character.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('\n') => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// Every fn, const and static of a lexed source by name, each as the range
/// from its keyword to its end: a fn's closing brace, a const's semicolon.
fn items(code: &[u8]) -> BTreeMap<String, Vec<(usize, usize)>> {
    let mut out: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let word_at = |at: usize| -> &[u8] {
        let n = code[at..].iter().take_while(|c| ident(**c)).count();
        &code[at..at + n]
    };
    let skip_blank = |mut at: usize| {
        while code.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        at
    };
    let mut i = 0;
    while i < code.len() {
        if !ident(code[i]) || (i > 0 && ident(code[i - 1])) {
            i += 1;
            continue;
        }
        let word = word_at(i);
        let start = i;
        i += word.len().max(1);
        let is_fn = word == b"fn";
        if !(is_fn || word == b"const" || word == b"static") {
            continue;
        }
        let at = skip_blank(i);
        let name = word_at(at);
        if name.is_empty() || (!is_fn && (name == b"fn" || name == b"mut")) {
            continue; // `const fn`, `static mut`: the next word names it
        }
        let after = at + name.len();
        let end = if is_fn {
            // The body's braces; a `;` first is a declaration with none.
            let Some(open) = code[after..].iter().position(|c| *c == b'{' || *c == b';') else {
                continue;
            };
            if code[after + open] == b';' {
                continue;
            }
            let mut depth = 0usize;
            let mut j = after + open;
            loop {
                match code.get(j) {
                    Some(b'{') => depth += 1,
                    Some(b'}') => {
                        depth -= 1;
                        if depth == 0 {
                            break j + 1;
                        }
                    }
                    None => break code.len(),
                    _ => {}
                }
                j += 1;
            }
        } else {
            let mut depth = 0isize;
            let mut j = after;
            loop {
                match code.get(j) {
                    Some(b'{' | b'(' | b'[') => depth += 1,
                    Some(b'}' | b')' | b']') => depth -= 1,
                    Some(b';') if depth <= 0 => break j + 1,
                    None => break code.len(),
                    _ => {}
                }
                j += 1;
            }
        };
        out.entry(String::from_utf8_lossy(name).into_owned())
            .or_default()
            .push((start, end));
    }
    out
}

/// The string literals the test `name` in `src` reaches: its own, and those
/// of every fn, const and static of the file it names — in its code, or as
/// an argument written inside a format string (`{CONFIG}`) — and they in
/// turn. What a test sends or writes is in these, and only in these: a
/// comment, a struct's field and another test of the file are not.
fn reached_strings(src: &str, name: &str) -> Vec<String> {
    let (lexed, spans) = reached_spans(src, name);
    lexed
        .strings
        .iter()
        .filter(|(at, _)| spans.iter().any(|&(a, b)| (a..b).contains(at)))
        .map(|(_, s)| s.clone())
        .collect()
}

/// What a row's test reaches of the server and the library
/// ([`reaches_an_entry`]).
struct Reach {
    /// It, or a helper it calls in its file, names one of the entries.
    reached: bool,
    /// The engine's own entry point it calls ([`ENGINE_ENTRY_POINTS`]), if
    /// any.
    engine: Option<&'static str>,
}

/// Whether the test `name` in `src`, or a fn, const or static of its file
/// that it reaches ([`reached_strings`] walks the same items), reaches the
/// server or the library by one of `entries`, and which of the engine's own
/// entry points it calls.
fn reaches_an_entry(src: &str, name: &str, entries: &Entries<'_>) -> Reach {
    let (lexed, spans) = reached_spans(src, name);
    let code = std::str::from_utf8(&lexed.code).unwrap_or_default();
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // A crate the file's code names by a path: `krate::` not inside a longer
    // word.
    let names_crate = |krate: &str| {
        code.match_indices(krate).any(|(i, _)| {
            !code[..i].chars().next_back().is_some_and(ident) && code[i + krate.len()..].starts_with("::")
        })
    };
    // `word` called, or named as a path's head, in `span`, as `entries`
    // says an entry is written.
    let named_in = |span: &str, krate: &str, word: &str| {
        span.match_indices(word).any(|(i, _)| {
            let after = span[i + word.len()..].trim_start();
            if span[..i].chars().next_back().is_some_and(ident)
                || span[i + word.len()..].chars().next().is_some_and(ident)
                || !(after.starts_with('(') || after.starts_with("::"))
            {
                return false;
            }
            let before = span[..i].trim_end();
            if before.ends_with('.') {
                return false;
            }
            match before.strip_suffix("::") {
                Some(path) => {
                    let head = path.trim_end();
                    let from = head
                        .char_indices()
                        .rev()
                        .find(|(_, c)| !ident(*c))
                        .map_or(0, |(k, c)| k + c.len_utf8());
                    let segment = &head[from..];
                    krate.is_empty() || segment == krate
                }
                None => krate.is_empty() || names_crate(krate),
            }
        })
    };
    let spans_code: Vec<&str> = spans.iter().filter_map(|&(a, b)| code.get(a..b)).collect();
    let reached = entries.names.iter().any(|(krate, word)| spans_code.iter().any(|s| named_in(s, krate, word)))
        || lexed
            .strings
            .iter()
            .filter(|(at, _)| spans.iter().any(|&(a, b)| (a..b).contains(at)))
            .any(|(_, s)| entries.strings.iter().any(|e| s.contains(e)));
    let engine = ENGINE_ENTRY_POINTS
        .into_iter()
        .find(|word| spans_code.iter().any(|s| named_in(s, "", word)));
    Reach { reached, engine }
}

/// The items the test `name` in `src` reaches, as [`reached_strings`] says:
/// the lexed file, and the span of each.
fn reached_spans(src: &str, name: &str) -> (Lexed, Vec<(usize, usize)>) {
    let lexed = lex(src);
    let items = items(&lexed.code);
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut todo = vec![name.to_string()];
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    while let Some(item) = todo.pop() {
        if !seen.insert(item.clone()) {
            continue;
        }
        for &(a, b) in items.get(&item).into_iter().flatten() {
            spans.push((a, b));
            let code = &lexed.code[a..b];
            let mut names: Vec<String> = Vec::new();
            let mut i = 0;
            while i < code.len() {
                let n = code[i..].iter().take_while(|c| ident(**c)).count();
                if n > 0 && (i == 0 || !ident(code[i - 1])) {
                    names.push(String::from_utf8_lossy(&code[i..i + n]).into_owned());
                }
                i += n.max(1);
            }
            for (_, s) in lexed.strings.iter().filter(|(at, _)| (a..b).contains(at)) {
                for arg in s.split('{').skip(1) {
                    let arg: String = arg.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    names.push(arg);
                }
            }
            todo.extend(names.into_iter().filter(|n| items.contains_key(n) && !seen.contains(n)));
        }
    }
    (lexed, spans)
}

/// What of its surface a row's test never names, if anything, among the
/// strings it reaches ([`reached_strings`]): each of a statement's segments,
/// as words of what it sends; a key, as a TOML assignment (`key =`, or a
/// table of its own as `[section.key]`), and its section's header; a
/// subcommand's words, each a whole string of the command line it builds.
fn unnamed_surface(row: &Row, strings: &[String], table_key: bool) -> Option<String> {
    let text = strings.join("\n");
    match row.surface {
        Surface::Statement => {
            let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
            row.segments
                .iter()
                .map(|seg| seg.join(" "))
                .find(|seg| !contains_word(&flat, seg))
        }
        Surface::Configuration => {
            let (section, key) = parse_key(&row.capability)?;
            let inner = section.map(|s| s.trim_matches(|c| c == '[' || c == ']'));
            let table = match inner {
                Some(inner) => format!("[{inner}.{key}]"),
                None => format!("[{key}]"),
            };
            let set = assigns(&text, key) || (table_key && text.contains(&table));
            if !set {
                return Some(key.to_string());
            }
            inner
                .map(|inner| format!("[{inner}]"))
                .filter(|header| !text.contains(header.as_str()))
        }
        Surface::Cli => row
            .capability
            .split(' ')
            .find(|w| !strings.iter().any(|s| s.trim() == *w))
            .map(|w| format!("\"{w}\"")),
        // The binary run with the flag, as a whole argument.
        Surface::Flag => (!strings.iter().any(|s| s.trim() == row.capability))
            .then(|| format!("\"{}\"", row.capability)),
        // The procedure sent, by its name as the engine reads it: whatever
        // its case.
        Surface::Procedure => (!contains_word(&text.to_ascii_lowercase(), &row.capability.to_ascii_lowercase()))
            .then(|| row.capability.clone()),
    }
}

/// Whether `text` assigns `key` as TOML does: the key at a line's start, or
/// after a blank, a `{` or a `,`, then `=` and not `==`.
fn assigns(text: &str, key: &str) -> bool {
    text.match_indices(key).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + key.len()..].trim_start_matches([' ', '\t']);
        before.is_none_or(|c| c == '\n' || c == ' ' || c == '\t' || c == '{' || c == ',')
            && after.starts_with('=')
            && !after.starts_with("==")
    })
}

/// `needle` in `hay`, not inside a longer word.
fn contains_word(hay: &str, needle: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    hay.match_indices(needle).any(|(i, _)| {
        !hay[..i].chars().next_back().is_some_and(ident)
            && !hay[i + needle.len()..].chars().next().is_some_and(ident)
    })
}

/// Every `*.md` beneath `dir`, as forward-slashed paths relative to `base`.
fn collect_markdown(base: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_markdown(base, &p, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            if let Ok(rel) = p.strip_prefix(base) {
                out.insert(normalise(&rel.to_string_lossy()));
            }
        }
    }
}

/// Markdown link targets: the parenthesised half of every `[text](target)`.
///
/// Deliberately not a markdown parser. It over-collects — a link inside a
/// fenced code block counts — and that is the safe direction: a false positive
/// is a findable line, a false negative is a dead link that ships.
fn links_in(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b']' && b[i + 1] == b'(' {
            let start = i + 2;
            let mut j = start;
            let mut depth = 1usize;
            while j < b.len() {
                match b[j] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b'\n' => break,
                    _ => {}
                }
                j += 1;
            }
            if j < b.len() && b[j] == b')' {
                // `[text](target "title")` — the title is not part of the path.
                if let Some(target) = text[start..j].split_whitespace().next() {
                    if !target.is_empty() {
                        out.push(target.to_string());
                    }
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// The anchors a page answers to: one per heading, as the book's renderer
/// derives them — lower-cased, letters, digits, `_` and `-` kept, each space
/// a `-`, everything else dropped, and a repeat given `-1`, `-2`, … — plus
/// every `<a id="…">` written by hand. Headings inside a fenced code block
/// are not headings.
fn anchors_in(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("<a id=\"") {
            let from = at + "<a id=\"".len();
            match rest[from..].find('"') {
                Some(end) => {
                    out.insert(rest[from..from + end].to_string());
                    rest = &rest[from + end..];
                }
                None => break,
            }
        }
        let hashes = line.bytes().take_while(|b| *b == b'#').count();
        if !(1..=6).contains(&hashes) || !line[hashes..].starts_with(' ') {
            continue;
        }
        let title = line[hashes..].trim().trim_end_matches('#').trim();
        // A link in a heading contributes its text, not its target.
        let mut plain = String::new();
        let mut chars = title.chars().peekable();
        while let Some(c) = chars.next() {
            if c == ']' && chars.peek() == Some(&'(') {
                for d in chars.by_ref() {
                    if d == ')' {
                        break;
                    }
                }
                continue;
            }
            plain.push(c);
        }
        let mut id = String::new();
        for c in plain.chars().flat_map(char::to_lowercase) {
            if c.is_alphanumeric() || c == '_' || c == '-' {
                id.push(c);
            } else if c.is_whitespace() {
                id.push('-');
            }
        }
        let n = seen.entry(id.clone()).or_insert(0);
        out.insert(if *n == 0 { id.clone() } else { format!("{id}-{n}") });
        *n += 1;
    }
    out
}

/// `a/./b` and `a/../b` reduced, backslashes forward-slashed.
fn normalise(p: &str) -> String {
    let p = p.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// The `USAGE` literal, and everything else, as two separate haystacks — so
/// the two halves of the flag comparison never read the same bytes.
fn split_usage(src: &str) -> (String, String) {
    let Some(start) = src.find("const USAGE") else {
        return (String::new(), src.to_string());
    };
    let Some(end) = src[start..].find("\";") else {
        return (String::new(), src.to_string());
    };
    let usage = src[start..start + end].to_string();
    let rest = format!("{}{}", &src[..start], &src[start + end..]);
    (usage, rest)
}

fn is_flag_body(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c == '-' || c.is_ascii_digit())
}

/// The flag tables of the CLI's source, each a `const <NAME>_FLAGS: &[...] =
/// &[ ... ];` the binary refuses every argument outside of (ledger L-1685),
/// named and in order, and the rest of the source: two haystacks, as
/// [`split_usage`] makes two.
fn split_flag_tables(src: &str) -> (Vec<(String, String)>, String) {
    let (mut tables, mut rest) = (Vec::new(), String::new());
    let mut at = 0usize;
    while let Some(found) = src[at..].find("const ") {
        let start = at + found;
        let line_end = src[start..].find('\n').map_or(src.len(), |e| start + e);
        let head = &src[start..line_end];
        let name = head
            .split_whitespace()
            .nth(1)
            .map(|name| name.trim_end_matches(':'))
            .filter(|name| name.ends_with("_FLAGS"));
        let end = src[start..].find("];").map(|e| start + e + 2);
        match (name, end) {
            (Some(name), Some(end)) => {
                rest.push_str(&src[at..start]);
                tables.push((name.to_string(), src[start..end].to_string()));
                at = end;
            }
            _ => {
                rest.push_str(&src[at..line_end]);
                at = line_end;
            }
        }
    }
    rest.push_str(&src[at..]);
    (tables, rest)
}

/// `src` without its test modules: from each `#[cfg(test)]` at the first
/// column that a `mod NAME {` line follows, through the `}` alone at the
/// first column that closes it. A test's command lines are no command's, and
/// a flag one names would be told to none ([`CLI_COMMAND_SOURCES`]).
fn without_test_modules(src: &str) -> String {
    let opens_a_module = |next: &&str| {
        let next = next.strip_prefix("pub ").unwrap_or(next);
        next.starts_with("mod ") && next.trim_end().ends_with('{')
    };
    let mut out = String::with_capacity(src.len());
    let mut lines = src.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        if line.trim_end() == "#[cfg(test)]" && lines.peek().is_some_and(opens_a_module) {
            for inner in lines.by_ref() {
                if inner.trim_end() == "}" {
                    break;
                }
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

/// The long flags the CLI's flag tables hold, all of them together: every
/// one the binary takes as an argument of one of its command lines
/// ([`split_flag_tables`]).
fn flags_taken(src: &str) -> BTreeSet<String> {
    let (tables, _) = split_flag_tables(src);
    tables.iter().flat_map(|(_, text)| long_flag_literals(text)).collect()
}

/// The flag table of the server's own command line, the one that must be
/// large enough to be real.
const SERVE_TABLE: &str = "SERVE_FLAGS";

/// One top-level function of the CLI's source: its name, its signature (its
/// text up to its body's opening brace) and its whole text.
struct CliFn<'a> {
    name: &'a str,
    signature: &'a str,
    text: &'a str,
}

/// The top-level functions of `src`, and the text outside them. A function
/// starts at a line that opens with `fn ` (or `pub fn `) at its first
/// column, and ends at the next line that is `}` alone, as every function of
/// the CLI's source is laid out; one whose first line closes it ends there,
/// and none runs on past the start of the next.
fn top_level_fns(src: &str) -> (Vec<CliFn<'_>>, String) {
    // Where the name starts in a line that opens a function.
    let fn_name = |line: &str| -> Option<usize> {
        let body = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line)
            .strip_prefix("fn ")?;
        let rest = body.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        (rest.len() < body.len()).then_some(line.len() - body.len())
    };
    let mut lines = Vec::new();
    let mut at = 0usize;
    for line in src.split_inclusive('\n') {
        lines.push((at, line));
        at += line.len();
    }
    let (mut fns, mut outside) = (Vec::new(), String::new());
    let mut i = 0usize;
    while i < lines.len() {
        let (start, first) = lines[i];
        let Some(name_at) = fn_name(first) else {
            outside.push_str(first);
            i += 1;
            continue;
        };
        let one_line = first.contains('{') && first.matches('{').count() == first.matches('}').count();
        let mut last = i;
        if !one_line {
            while last + 1 < lines.len() && fn_name(lines[last + 1].1).is_none() {
                last += 1;
                if lines[last].1.trim_end() == "}" {
                    break;
                }
            }
        }
        let text = &src[start..lines[last].0 + lines[last].1.len()];
        let name_len = text[name_at..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(text.len() - name_at);
        fns.push(CliFn {
            name: &text[name_at..name_at + name_len],
            signature: &text[..text.find('{').unwrap_or(text.len())],
            text,
        });
        i = last + 1;
    }
    (fns, outside)
}

/// Whether `word` stands in `text` as a whole identifier.
fn names_word(text: &str, word: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(ident) && !text[i + word.len()..].chars().next().is_some_and(ident)
    })
}

/// The names `text` calls as functions of its own file: an identifier
/// before `(` that is not a method's (`.f(`) or a path's (`m::f(`).
fn calls_in(text: &str) -> BTreeSet<&str> {
    let b = text.as_bytes();
    let mut out = BTreeSet::new();
    for (i, _) in text.match_indices('(') {
        let mut s = i;
        while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
            s -= 1;
        }
        if s < i && !(s > 0 && matches!(b[s - 1], b'.' | b':')) {
            out.insert(&text[s..i]);
        }
    }
    out
}

/// Each of the binary's flag tables held to the flags its own command reads,
/// both ways (ledger L-1685), and how many tables there are.
///
/// The binary holds each command line to one table: the server's to
/// `SERVE_FLAGS` in `fn main`, `export`'s to `EXPORT_FLAGS` in
/// `fn export_command`, and so on. So a table is paired with the functions
/// that name it, and what they read is every long flag literal in them and
/// in the functions they call, but not in a function that names another
/// table, which is another command, nor in one whose signature takes a table
/// (`Takes`), which checks arguments and reads none for a command: its `-d`
/// names `--data-dir` without reading it.
///
/// A flag a table holds that its command never reads is taken and ignored,
/// the silence the tables exist to end, though another command may read it;
/// a flag a command reads that its own table does not hold is refused by
/// it, though another table may hold it. A table no function names checks
/// nothing; a flag read where no command reaches, or named outside any
/// function, cannot be told to any command. The server's own table must hold
/// ten flags or more, or its agreement with the server's code proves nothing.
fn flag_table_findings(src: &str) -> (Vec<String>, usize) {
    let (mut findings, tables) = tables_held_to_their_commands(CLI_SOURCE, src);
    match tables.iter().find(|(t, _)| t == SERVE_TABLE) {
        None => findings.push(format!(
            "{CLI_SOURCE} has no `{SERVE_TABLE}`, the server's table of the flags it takes, so what the server \
             takes is checked against nothing"
        )),
        Some((_, text)) => {
            let n = long_flag_literals(text).len();
            if n < 10 {
                findings.push(format!(
                    "`{SERVE_TABLE}` of {CLI_SOURCE}, the server's table, holds {n} flag(s) — too few to be real, \
                     so its agreement with what the server reads proves nothing"
                ));
            }
        }
    }
    (findings, tables.len())
}

/// [`flag_table_findings`] for one of [`CLI_COMMAND_SOURCES`], read at
/// `source` (ledger L-1779): its tables each held to its own command's code,
/// both ways, as `main.rs`'s are. A module that holds no table holds its
/// command line to nothing, so its command passes over every argument it
/// does not take, as `audit` and `open-export` did: that is a finding too.
fn command_table_findings(source: &str, src: &str) -> (Vec<String>, usize) {
    let (mut findings, tables) = tables_held_to_their_commands(source, src);
    if tables.is_empty() {
        findings.push(format!(
            "{source} holds no flag table (`const <NAME>_FLAGS`), so the command it holds is checked against \
             nothing and passes over an argument it does not take"
        ));
    }
    (findings, tables.len())
}

/// What [`flag_table_findings`] finds in any source, read at `source`: each
/// flag table held to the code of the functions that name it and those they
/// call, both ways. Also the tables, each named, with its text.
fn tables_held_to_their_commands(source: &str, src: &str) -> (Vec<String>, Vec<(String, String)>) {
    let mut findings = Vec::new();
    let (_, body) = split_usage(src);
    let (tables, code) = split_flag_tables(&body);
    let (fns, outside) = top_level_fns(&code);
    let by_name: BTreeMap<&str, &CliFn> = fns.iter().map(|f| (f.name, f)).collect();
    let is_checker = |f: &CliFn| names_word(f.signature, "Takes");
    let reads_of = |f: &CliFn| {
        let mut out = long_flag_literals(f.text);
        // Answered before any command line is checked, whatever the command.
        out.remove("--help");
        out.remove("--version");
        out
    };
    let mut reached: BTreeSet<&str> = BTreeSet::new();
    for (table, text) in &tables {
        let taken = long_flag_literals(text);
        let commands: Vec<&CliFn> = fns.iter().filter(|f| names_word(f.text, table)).collect();
        if commands.is_empty() {
            findings.push(format!(
                "`{table}` of {source} is named by no function, so no command line is checked against it — \
                 its flags are taken by nothing"
            ));
            continue;
        }
        let named = commands.iter().map(|f| format!("`fn {}`", f.name)).collect::<Vec<_>>().join(" and ");
        let (mut read, mut seen) = (BTreeSet::new(), BTreeSet::new());
        let mut stack = commands.clone();
        while let Some(f) = stack.pop() {
            if !seen.insert(f.name) || is_checker(f) {
                continue;
            }
            reached.insert(f.name);
            read.extend(reads_of(f));
            for callee in calls_in(f.text).into_iter().filter_map(|c| by_name.get(c).copied()) {
                let another_command = tables.iter().any(|(t, _)| t != table && names_word(callee.text, t));
                if !another_command {
                    stack.push(callee);
                }
            }
        }
        for f in taken.difference(&read) {
            findings.push(format!(
                "`{f}` is in `{table}` of {source}, so {named} takes it, but neither it nor a function it calls \
                 reads it — an argument accepted and ignored, whatever another command reads"
            ));
        }
        for f in read.difference(&taken) {
            findings.push(format!(
                "`{f}` is read by {named} of {source}, or by a function it calls, but `{table}`, the table it \
                 holds its arguments to, does not hold it — refused as an argument it does not take, whatever \
                 another table holds"
            ));
        }
    }
    for f in fns.iter().filter(|f| !reached.contains(f.name) && !is_checker(f)) {
        for flag in reads_of(f) {
            findings.push(format!(
                "`{flag}` is read by `fn {}` of {source}, which no command holding its arguments to a flag \
                 table reaches — no command line can give it",
                f.name
            ));
        }
    }
    for flag in long_flag_literals(&outside) {
        findings.push(format!(
            "`{flag}` is named in {source} outside any function, so which command reads it cannot be told — \
             write it where it is read"
        ));
    }
    (findings, tables)
}

/// Every string literal of `src` that is a long flag and nothing else.
fn long_flag_literals(src: &str) -> BTreeSet<String> {
    let b = src.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while i + 3 < b.len() {
        if b[i] == b'"' && b[i + 1] == b'-' && b[i + 2] == b'-' {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && b[j] != b'"' {
                j += 1;
            }
            let flag = &src[start..j];
            if flag.len() > 2 && is_flag_body(&flag[2..]) {
                out.insert(flag.to_string());
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    out
}

/// The flags the binary parses, held to its own `--help` and to the CLI
/// reference ([`cli_flag_findings`]).
struct CliFlags<'a> {
    /// Each flag the binary parses, with the files that parse it, in the
    /// order they are read.
    parsed: BTreeMap<String, Vec<&'a str>>,
    /// The flags its `USAGE` string declares.
    in_usage: BTreeSet<String>,
    /// Where the three disagree.
    findings: Vec<String>,
}

/// The CLI reference agrees with the CLI, both directions: what `cli_src`
/// ([`CLI_SOURCE`]) parses outside its `USAGE` string, and what the tables
/// of each of `command_srcs` ([`CLI_COMMAND_SOURCES`]) take, held to that
/// string and to `reference`, the CLI reference's text. A finding names the
/// files that parse its flag: one that only `audit.rs` takes, told to
/// `main.rs`, would send whoever reads it to a file that never names it.
fn cli_flag_findings<'a>(cli_src: &str, command_srcs: &[(&'a str, String)], reference: &str) -> CliFlags<'a> {
    let mut findings = Vec::new();
    let mut parsed: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
    let sources = std::iter::once((CLI_SOURCE, flags_parsed(cli_src)))
        .chain(command_srcs.iter().map(|(path, src)| (*path, flags_taken(src))));
    for (path, flags) in sources {
        for f in flags {
            let by = parsed.entry(f).or_default();
            if !by.contains(&path) {
                by.push(path);
            }
        }
    }
    let in_usage = flags_in_usage(cli_src);

    if reference.trim().is_empty() {
        findings.push(format!(
            "{CLI_REFERENCE} is absent or empty — the flag check must not pass by finding \
             nothing to disagree with"
        ));
    } else {
        for (f, by) in &parsed {
            if !reference.contains(f.as_str()) {
                findings.push(format!(
                    "`{f}` is parsed by {} but absent from the CLI reference",
                    by.join(" and ")
                ));
            }
        }
    }

    for (f, by) in parsed.iter().filter(|(f, _)| !in_usage.contains(*f)) {
        findings.push(format!(
            "`{f}` is parsed by {} but absent from the binary's USAGE string in {CLI_SOURCE} — \
             `--help` is wrong about the program printing it",
            by.join(" and ")
        ));
    }
    for f in in_usage.iter().filter(|f| !parsed.contains_key(*f)) {
        findings.push(format!(
            "`{f}` appears in USAGE but is never parsed — `--help` promises a flag that \
             does nothing"
        ));
    }
    CliFlags { parsed, in_usage, findings }
}

/// Long flags the CLI actually parses, read from the string literals OUTSIDE
/// the usage text, so `--help` and the parser can be compared to each other.
fn flags_parsed(src: &str) -> BTreeSet<String> {
    let (_, body) = split_usage(src);
    let b = body.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while i + 3 < b.len() {
        if b[i] == b'"' && b[i + 1] == b'-' && b[i + 2] == b'-' {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && b[j] != b'"' {
                j += 1;
            }
            let flag = &body[start..j];
            if flag.len() > 2 && is_flag_body(&flag[2..]) {
                out.insert(flag.to_string());
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    out.remove("--help");
    out.remove("--version");
    out
}

/// Long flags DECLARED in the `USAGE` string — at the head of a line, because a
/// flag named inside a prose paragraph is a cross-reference, not a declaration.
fn flags_in_usage(src: &str) -> BTreeSet<String> {
    let (usage, _) = split_usage(src);
    let mut out = BTreeSet::new();
    for line in usage.lines() {
        for token in line.split_whitespace().take(3) {
            let token = token.trim_end_matches(',');
            if let Some(rest) = token.strip_prefix("--") {
                if is_flag_body(rest) {
                    out.insert(token.to_string());
                }
            }
        }
    }
    out.remove("--help");
    out.remove("--version");
    out
}

#[cfg(test)]
mod tests {
    /// A page quotes what the server says, and the server says otherwise:
    /// `tuning.md` quoted a memory-ceiling refusal that no code emitted, all
    /// through R5, and no gate read it (ledger L-1694). A quote is a line of
    /// a `text` block that begins with a prefix the server's lines begin
    /// with, a status code and the message under it, or a block marked as a
    /// quote; each run of its words must be one a string literal of the
    /// source holds, where a value — a number, a path, a placeholder, an
    /// ellipsis — stands for what the source formats.
    #[test]
    fn a_quoted_message_no_source_holds_fails_the_docs_gate() {
        let page = "Refused:\n\n<!-- quoted from the source -->\n```text\nmemory ceiling reached: the server sheds \
                    load until memory\ncomes back; retry after 1000 ms\n```\n\nAt boot:\n\n```text\n\
                    [engram-server] warmed in 12 ms: 40 nodes, 7 adjacency table(s) holding 3 MB …\n\
                    [engram-server] listening on bolt://127.0.0.1:7687 for any client it trusts\n```\n\n\
                    ```text\nNeo.ClientError.Statement.SemanticError\nrow budget exceeded: the statement \
                    materialised more\nrows than its share of the <budget>-row budget allows\n```\n\n\
                    ```text\nNeo.ClientError.Security.Forged: a token nobody signed\n```\n\n\
                    ```text\na diagram: of no message at all\n```\n\n\
                    ```text\n[engram-server] held by pid 78972\n[engram-server] the server refuses 4 writes\n```\n";
        let source = "fn refuse() -> String {\n    format!(\"memory ceiling reached: the server admits no new \
                      statement until memory comes back; retry after {ms} ms\")\n}\n\
                      fn warm() {\n    eprintln!(\"[engram-server] warmed in {} ms: {} nodes, {} adjacency \
                      table(s) holding {} MB in {} MB allocated\", a, b, c, d, e);\n    \
                      eprintln!(\"[engram-server] listening on bolt://{addr}\");\n}\n\
                      const SEMANTIC: &str = \"Neo.ClientError.Statement.SemanticError\";\n\
                      fn budget(named: u64) -> String {\n    format!(\"row budget exceeded: the statement \
                      materialised more intermediate rows than its share of the {named}-row budget \
                      allows\")\n}\n\
                      fn held(prev: &str, n: u64) {\n    eprintln!(\"[engram-server] held by {prev}\");\n    \
                      eprintln!(\"[engram-server] the store refuses {n} writes\");\n}\n";
        let (quotes, found) =
            super::quoted_message_findings(&[("tuning.md".to_string(), page.to_string())], &[source.to_string()]);
        assert_eq!(quotes, 7, "the quotes the page holds: {found:?}");
        let said = |line: usize, words: &str| {
            found.iter().any(|f| f.starts_with(&format!("tuning.md:{line} ")) && f.contains(&format!("`{words}`")))
        };
        assert!(said(5, "the server sheds load until memory comes back"), "a rotted refusal passed: {found:?}");
        assert!(said(13, "for any client it trusts"), "a rotted line of the boot passed: {found:?}");
        assert!(
            said(17, "the statement materialised more rows than its share of the"),
            "a rotted message under its code passed: {found:?}"
        );
        assert!(said(23, "Neo.ClientError.Security.Forged"), "a status code no source holds passed: {found:?}");
        assert!(said(23, "a token nobody signed"), "a message beside its code passed: {found:?}");
        // A run of three words beside a value: what is left once the word
        // nearest the value is set aside is held to the source too, as a run
        // the source ends at a value of its own. `held by` is said before
        // `{prev}`, which `pid 78972` stands for; `the server` is said
        // nowhere before a value (ledger L-1694's review).
        assert!(said(32, "the server refuses"), "a rotted run of three words beside a number passed: {found:?}");
        assert_eq!(found.len(), 6, "only the rotted runs, each once: {found:?}");
    }

    use super::*;

    #[test]
    fn finds_links_and_ignores_bare_parentheses() {
        let got = links_in("see [a](./a.md) and [b](../b/c.md \"t\") but not (plain).");
        assert_eq!(got, vec!["./a.md", "../b/c.md"]);
    }

    /// The anchors are the renderer's, or a link the gate passes is dead in
    /// the built book — and one it refuses is fine.
    #[test]
    fn a_pages_anchors_are_derived_as_the_book_derives_them() {
        let page = "\
# The `engram` crate: what's in it?\n\
## Opening a database\n\
```sh\n\
# not a heading: a comment in a code block\n\
```\n\
## Opening a database\n\
### A [link](./x.md) in a heading\n\
<a id=\"by-hand\"></a>\n\
#no-space-is-not-a-heading\n";
        let got = anchors_in(page);
        let want: BTreeSet<String> = [
            "the-engram-crate-whats-in-it",
            "opening-a-database",
            "opening-a-database-1",
            "a-link-in-a-heading",
            "by-hand",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn normalise_resolves_dot_dot() {
        assert_eq!(normalise("intro/../using/a.md"), "using/a.md");
        assert_eq!(normalise(".\\x\\y.md"), "x/y.md");
    }

    /// The canary for the check that matters: the two flag sets must be read
    /// from DIFFERENT bytes, or the comparison is a tautology that passes
    /// whatever the tree does.
    #[test]
    fn the_two_flag_sets_are_read_from_different_halves() {
        let src = "\
            const USAGE: &str = \"\n\
                --only-in-usage  does nothing\n\
            \";\n\
            if args.iter().any(|a| a == \"--real-flag\") { }\n";
        let parsed = flags_parsed(src);
        let usage = flags_in_usage(src);
        assert!(parsed.contains("--real-flag"), "{parsed:?}");
        assert!(!parsed.contains("--only-in-usage"), "{parsed:?}");
        assert!(usage.contains("--only-in-usage"), "{usage:?}");
        assert!(!usage.contains("--real-flag"), "{usage:?}");
    }

    /// The canary for the binary's flag tables (ledger L-1685): what a table
    /// takes and what its command reads are read from different bytes, so a
    /// flag taken and never read, and one read and in no table, each show
    /// on one side only. A constant that is no flag table is read as code,
    /// where a flag named outside any function is told to no command; so is
    /// one read by a function no command reaches, and a table no function
    /// names checks nothing. A flag named inside a longer literal is on
    /// neither side.
    #[test]
    fn a_flag_taken_and_never_read_or_read_and_never_taken_is_seen() {
        let src = concat!(
            "const USAGE: &str = \"\n",
            "    --in-usage  does nothing\n",
            "\";\n",
            "const SERVE_FLAGS: &[(&str, Takes)] = &[\n",
            "    (\"--both\", Takes::Nothing),\n",
            "    (\"--taken-only\", Takes::Number),\n",
            "];\n",
            "const UNCHECKED_FLAGS: &[(&str, Takes)] = &[(\"--unchecked\", Takes::Nothing)];\n",
            "const LIMIT: usize = 4; // \"--not-a-table\"\n",
            "fn main() {\n",
            "    refuse_what_is_not_taken(\"the server\", &args, SERVE_FLAGS);\n",
            "    if args.iter().any(|a| a == \"--both\") { }\n",
            "    if args.iter().any(|a| a == \"--read-only\") { }\n",
            "    eprintln!(\"--prose-only and more words\");\n",
            "}\n",
            "fn reached_by_nothing(args: &[String]) -> bool { args.iter().any(|a| a == \"--orphan\") }\n",
        );
        let want = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<BTreeSet<String>>();
        assert_eq!(flags_taken(src), want(&["--both", "--taken-only", "--unchecked"]));
        let (findings, tables) = flag_table_findings(src);
        assert_eq!(tables, 2, "{findings:#?}");
        let said = |needles: &[&str]| findings.iter().filter(|f| needles.iter().all(|n| f.contains(n))).count();
        assert_eq!(said(&["`--taken-only`", "`SERVE_FLAGS`", "accepted and ignored"]), 1, "{findings:#?}");
        assert_eq!(said(&["`--read-only`", "`fn main`", "does not hold it"]), 1, "{findings:#?}");
        assert_eq!(said(&["`--not-a-table`", "outside any function"]), 1, "{findings:#?}");
        assert_eq!(said(&["`--orphan`", "`fn reached_by_nothing`", "no command"]), 1, "{findings:#?}");
        assert_eq!(said(&["`UNCHECKED_FLAGS`", "named by no function"]), 1, "{findings:#?}");
        assert_eq!(said(&["`SERVE_FLAGS`", "holds 2 flag(s)", "too few"]), 1, "{findings:#?}");
        for quiet in ["`--both`", "--prose-only", "--in-usage"] {
            assert_eq!(said(&[quiet]), 0, "{quiet}: {findings:#?}");
        }
        assert_eq!(findings.len(), 6, "{findings:#?}");
    }

    /// Two commands, each holding its arguments to a table of its own, as
    /// `main` and `export_command` do in the binary: the server's table takes
    /// `--label`, which only the export reads, and the export's leaves out
    /// `--config`, which it reads through a helper the server calls too.
    /// Held as one union to all the code, the tables agree with it; held
    /// each to its own command, neither does.
    const TWO_COMMANDS: &str = concat!(
        "const USAGE: &str = \"\n",
        "    --workers N   the engine workers\n",
        "\";\n",
        "const SERVE_FLAGS: &[(&str, Takes)] =\n",
        "    &[(\"--workers\", Takes::Number), (\"--config\", Takes::Value), (\"--label\", Takes::Value)];\n",
        "const EXPORT_FLAGS: &[(&str, Takes)] = &[(\"--label\", Takes::Value), (\"--out\", Takes::Value)];\n",
        "/// The file `--config` names.\n",
        "fn configured(args: &[String]) -> Option<&String> {\n",
        "    flag_value(args, \"--config\")\n",
        "}\n",
        "/// The checker: `-d` stands for `--data-dir`, which it reads for no one.\n",
        "fn refuse_what_is_not_taken(what: &str, args: &[String], flags: &[(&str, Takes)]) {\n",
        "    let name = if arg == \"-d\" { \"--data-dir\" } else { arg.as_str() };\n",
        "}\n",
        "fn export_command(args: &[String]) -> std::io::Result<()> {\n",
        "    refuse_what_is_not_taken(\"`export`\", args, EXPORT_FLAGS);\n",
        "    let (label, out) = (flag_value(args, \"--label\"), flag_value(args, \"--out\"));\n",
        "    let keys = configured(args);\n",
        "    Ok(())\n",
        "}\n",
        "fn main() -> std::io::Result<()> {\n",
        "    if args.first().is_some_and(|a| a == \"export\") {\n",
        "        return export_command(&args[1..]);\n",
        "    }\n",
        "    refuse_what_is_not_taken(\"the server\", &args, SERVE_FLAGS);\n",
        "    let workers = flag_value(&args, \"--workers\");\n",
        "    let keys = configured(&args);\n",
        "    Ok(())\n",
        "}\n",
    );

    /// The canary for the tables held one by one (ledger L-1685): a flag one
    /// command's table takes and only another command reads is taken by the
    /// first and ignored, and a flag a command reads that its own table does
    /// not hold is refused by it, whatever another table holds. The checker's
    /// own literal is no command's read, and the server's table, too small
    /// to be real here, fails as too few.
    #[test]
    fn a_flag_one_command_takes_and_only_another_reads_is_seen() {
        let (findings, tables) = flag_table_findings(TWO_COMMANDS);
        assert_eq!(tables, 2, "{findings:#?}");
        let found = |flag: &str, table: &str| findings.iter().any(|f| f.contains(&format!("`{flag}`")) && f.contains(table));
        assert!(found("--label", "SERVE_FLAGS"), "the server's table takes `--label`, which only the export reads: {findings:#?}");
        assert!(found("--config", "EXPORT_FLAGS"), "the export reads `--config`, which its table refuses: {findings:#?}");
        assert!(
            findings.iter().any(|f| f.contains("SERVE_FLAGS") && f.contains("holds 3 flag(s)")),
            "the server's table of three flags passed as real: {findings:#?}"
        );
        for quiet in ["`--data-dir`", "`--workers`", "`--out`"] {
            assert!(!findings.iter().any(|f| f.contains(quiet)), "{quiet} is taken and read by one command: {findings:#?}");
        }
        assert_eq!(findings.len(), 3, "{findings:#?}");
    }

    /// A command whose table is in a module of its own, as `audit.rs` holds
    /// `audit verify|quarantine`'s and `export.rs` `open-export`'s.
    const COMMAND_MODULE: &str = concat!(
        "const COMMAND_USAGE: &str = \"usage: engram-server audit verify DIR [--config FILE] [--beacons FILE]\";\n",
        "const AUDIT_FLAGS: &[(&str, Takes)] =\n",
        "    &[(\"--config\", Takes::Value), (\"--beacons\", Takes::Value), (\"--taken-only\", Takes::Value)];\n",
        "pub fn command(args: &[String]) -> i32 {\n",
        "    if let Err(e) = arguments_taken(\"`audit verify`\", &args[1..], 3, &[\"DIR\"], AUDIT_FLAGS) {\n",
        "        return 2;\n",
        "    }\n",
        "    let sec = opt(\"--config\");\n",
        "    verify_command(opt(\"--beacons\"), opt(\"--data-dir\"))\n",
        "}\n",
        "fn verify_command(beacons: Option<PathBuf>, data: Option<PathBuf>) -> i32 {\n",
        "    0\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn a_test_runs_a_test_binary() {\n",
        "        cmd.args([\"--ignored\", \"--exact\"]);\n",
        "    }\n",
        "}\n",
    );

    /// The canary for the commands whose tables are in modules of their own
    /// (ledger L-1779): a module's table is held to its own command's code,
    /// both ways, as `main.rs`'s are, and the module's test module is left
    /// out, or a test's command line would be read as no command's. A module
    /// that holds no table holds its command line to nothing, the silence
    /// `audit` and `open-export` kept, and is a finding.
    #[test]
    fn a_command_modules_table_is_held_to_its_command_and_a_module_with_none_is_seen() {
        let source = "crates/engram-server/src/audit.rs";
        let said = |findings: &[String], needles: &[&str]| {
            findings.iter().filter(|f| needles.iter().all(|n| f.contains(n))).count()
        };
        let (findings, tables) = command_table_findings(source, &without_test_modules(COMMAND_MODULE));
        assert_eq!(tables, 1, "{findings:#?}");
        assert_eq!(said(&findings, &["`--taken-only`", "`AUDIT_FLAGS`", source, "accepted and ignored"]), 1, "{findings:#?}");
        assert_eq!(said(&findings, &["`--data-dir`", "`fn command`", source, "does not hold it"]), 1, "{findings:#?}");
        for quiet in ["`--config`", "`--beacons`", "--ignored", "--exact"] {
            assert_eq!(said(&findings, &[quiet]), 0, "{quiet}: {findings:#?}");
        }
        assert_eq!(findings.len(), 2, "{findings:#?}");
        assert_eq!(flags_taken(COMMAND_MODULE).len(), 3, "the module's table takes three flags");

        // Read with its test module, a test's flags are told to no command.
        let (with_tests, _) = command_table_findings(source, COMMAND_MODULE);
        assert_eq!(said(&with_tests, &["`--ignored`", "outside any function"]), 1, "{with_tests:#?}");

        // A module that holds no table.
        let bare = "pub fn command_open(args: &[String]) -> i32 {\n    0\n}\n";
        let (findings, tables) = command_table_findings("crates/engram-server/src/export.rs", bare);
        assert_eq!(tables, 0, "{findings:#?}");
        assert_eq!(said(&findings, &["export.rs", "holds no flag table"]), 1, "{findings:#?}");
        assert_eq!(findings.len(), 1, "{findings:#?}");
    }

    /// A flag the binary parses that `--help` or the CLI reference leaves
    /// out is told to the file that parses it (ledger L-1779's review). The
    /// check reads what `audit.rs`'s and `export.rs`'s tables take as well
    /// as `main.rs`'s flags, and said of every flag that `main.rs` parsed it:
    /// `--beacons`, which only `audit.rs` takes, taken out of the reference
    /// sent whoever read the finding to the wrong file. A flag both parse
    /// names both.
    #[test]
    fn a_flag_left_out_of_help_or_the_reference_is_told_to_the_file_that_parses_it() {
        let cli = concat!(
            "const USAGE: &str = \"\n",
            "    --workers N      the engine workers\n",
            "    --taken-only X   what the audit command takes\n",
            "\";\n",
            "fn main() {\n",
            "    let workers = flag_value(&args, \"--workers\");\n",
            "    let config = flag_value(&args, \"--config\");\n",
            "}\n",
        );
        let audit = "crates/engram-server/src/audit.rs";
        let modules = [(audit, without_test_modules(COMMAND_MODULE))];
        let CliFlags { parsed, in_usage, findings } = cli_flag_findings(cli, &modules, "`--config` and `--taken-only`");
        assert_eq!(parsed.len(), 4, "--workers, --config, --beacons and --taken-only: {findings:#?}");
        assert_eq!(in_usage.len(), 2, "--workers and --taken-only: {findings:#?}");
        // The files a finding says parse the flag.
        let parsed_by = |f: &str| f.split_once(" is parsed by ").and_then(|(_, r)| r.split_once(" but ")).map(|(by, _)| by.to_string());
        let both = format!("{CLI_SOURCE} and {audit}");
        for (flag, absent_from, by) in [
            ("--beacons", "the CLI reference", audit),
            ("--beacons", "USAGE", audit),
            ("--workers", "the CLI reference", CLI_SOURCE),
            ("--config", "USAGE", both.as_str()),
        ] {
            let found: Vec<&String> =
                findings.iter().filter(|f| f.starts_with(&format!("`{flag}` ")) && f.contains(absent_from)).collect();
            assert_eq!(found.len(), 1, "`{flag}` left out of {absent_from}, once: {findings:#?}");
            assert_eq!(
                parsed_by(found[0]).as_deref(),
                Some(by),
                "`{flag}` left out of {absent_from} is not told to the file that parses it: {}",
                found[0]
            );
        }
        assert_eq!(findings.len(), 4, "{findings:#?}");
    }

    /// The command this project first published, and its exact replacement.
    #[test]
    fn a_verification_command_that_matches_the_identity_by_pattern_is_refused() {
        let published = "cosign verify-blob <asset> --bundle <asset>.sigstore.json \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            --certificate-identity-regexp '^https://github.com/.+/.github/workflows/release.yml@refs/tags/v'";
        assert_eq!(
            identity_patterns(published),
            vec![(1, "certificate-identity-regexp")]
        );
        let exact = "cosign verify-blob <asset> --bundle <asset>.sigstore.json \\\n  \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \\\n  \
            --certificate-identity https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/<tag>\n";
        assert_eq!(identity_patterns(exact), vec![]);
        assert_eq!(
            identity_patterns("a\n--certificate-oidc-issuer-regexp '.*'\n"),
            vec![(2, "certificate-oidc-issuer-regexp")]
        );
    }

    /// The summary line says what the self-test found, not what it hoped to:
    /// a rule that misses its fixture fails, and says so on the line a reader
    /// sees beside the verdict.
    #[test]
    fn a_verification_rule_that_misses_its_fixture_says_so_on_its_summary_line() {
        let nowhere = Path::new("this-directory-does-not-exist");
        let mut findings = Vec::new();
        let scanned =
            release_verification(nowhere, nowhere, &BTreeSet::new(), &mut findings, "no pattern\n");
        assert!(
            findings.iter().any(|f| f.contains("in its fixture")),
            "{findings:?}"
        );
        assert!(scanned.contains("fixture NOT found"), "{scanned}");

        let mut findings = Vec::new();
        let scanned = release_verification(
            nowhere,
            nowhere,
            &BTreeSet::new(),
            &mut findings,
            VERIFICATION_FIXTURE,
        );
        assert!(!findings.iter().any(|f| f.contains("in its fixture")), "{findings:?}");
        assert!(scanned.contains("(fixture found)"), "{scanned}");
    }

    // ── G7: the docs-to-surface register ──────────────────────────────────

    /// A grammar in the shape `admin.rs` writes it: each variant's statement
    /// form in its doc, with words in backticks that are no statement
    /// (`FORCE`, `r`) beside them.
    const GRAMMAR: &str = "\
pub enum AdminCmd {
    /// `SET LEGAL HOLD ON REALM r` (remediation plan M35): the trail keeps
    /// realm `r`'s records.
    SetLegalHold {
        /// The realm.
        realm: u32,
    },
    /// `RELEASE LEGAL HOLD ON REALM r` — the hold lifted, under dual
    /// control.
    ReleaseLegalHold {
        /// The realm.
        realm: u32,
    },
    /// `GRANT action ON resource TO role` and `DENY action ON resource TO
    /// role`
    Grant {
        /// Written with `NO AUDIT READS`.
        deny: bool,
    },
    /// `ALTER PROPERTY p ON GRAPH r/n DECRYPT [FORCE]` — refused without
    /// `FORCE`.
    DecryptProperty {
        /// The property.
        property: String,
    },
}
";

    /// A page naming each of the grammar's statements, a configuration key
    /// and a subcommand, the ways the book names them.
    const PAGE: &str = "\
# Holds

```cypher
SET LEGAL HOLD ON REALM r
RELEASE LEGAL HOLD ON REALM r
GRANT READ  ON GRAPH 7/1 NODES Person TO support   -- only people
DENY  READ  ON GRAPH 7/1 PROPERTIES salary TO staff
MATCH (n) RETURN n
```

`ALTER PROPERTY … DECRYPT FORCE` needs a second approver, and `SET LEGAL
HOLD` runs at once.

## `[keys]`

| key | type | default | meaning |
|---|---|---|---|
| `root_rotation_days` | days | `0` | rotate the root |

```text
engram-server keystore rotate-root --config /etc/engram/engram.toml
```
";

    /// Every capability `PAGE` names, each with a surface and a test that
    /// names it.
    const REGISTER: &str = "\
# capability | surface | end-to-end test
SET LEGAL HOLD ON REALM | statement | crates/s/tests/holds.rs::a_hold_is_set
RELEASE LEGAL HOLD ON REALM | statement | crates/s/tests/holds.rs::a_hold_is_released
GRANT | statement | crates/s/tests/grants.rs::a_grant_and_a_deny
DENY | statement | crates/s/tests/grants.rs::a_grant_and_a_deny
ALTER PROPERTY … DECRYPT FORCE | statement | crates/s/tests/grants.rs::a_grant_and_a_deny
[keys] root_rotation_days | configuration | crates/s/tests/keys.rs::a_scheduled_rotation
keystore rotate-root | cli | crates/s/tests/cli.rs::the_root_is_rotated_from_the_cli
";

    /// How the fixtures' tests reach their server: `run` a statement, `cmd`
    /// a command line and `serve` a configuration, each standing for a
    /// session or the binary.
    const FIXTURE_ENTRIES: Entries<'static> = Entries {
        names: &[("", "run"), ("", "cmd"), ("", "serve")],
        strings: &[],
    };

    /// The test files the register names, as their source reads.
    fn test_file(path: &str) -> Option<String> {
        let text = match path {
            "crates/s/tests/holds.rs" => concat!(
                "#[test]\nfn a_hold_is_set() {\n    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n\n",
                "/// Released.\n#[test]\nfn a_hold_is_released() {\n    run(\"RELEASE LEGAL HOLD ON REALM 9\");\n}\n\n",
                "fn a_helper() {}\n\n#[test]\n#[ignore = \"needs a live trail\"]\nfn a_live_hold() {}\n\n",
                "#[test]\n#[cfg_attr(not(feature = \"live\"), ignore)]\nfn a_gated_hold() {\n",
                "    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n\n",
                "#[test]\n#[cfg(any())]\nfn a_hold_never_built() {\n    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n\n",
                "#[cfg(unix)]\n#[test]\nfn a_unix_hold() {\n    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n",
            ),
            // Not a test target: cargo builds `tests/support` only as a
            // module some target names.
            "crates/s/tests/support/holds.rs" => {
                "#[test]\nfn a_hold_is_set() {\n    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n"
            }
            "crates/s/tests/gated.rs" => concat!(
                "#![cfg(feature = \"live\")]\n\n",
                "#[test]\nfn a_hold_is_set() {\n    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n",
            ),
            "crates/s/src/lib.rs" => concat!(
                "#[test]\nfn a_hold_is_set() {\n    run(\"SET LEGAL HOLD ON REALM 9\");\n}\n\n",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_hold_in_src() {\n",
                "        run(\"SET LEGAL HOLD ON REALM 9\");\n    }\n}\n",
            ),
            "crates/s/tests/grants.rs" => concat!(
                "#[test]\nfn a_grant_and_a_deny() {\n    run(\"GRANT READ ON REALM 7 TO r\");\n",
                "    run(\"DENY READ ON REALM 7 TO r\");\n",
                "    run(\"ALTER PROPERTY p ON GRAPH 7/1 DECRYPT FORCE\");\n}\n\n",
                "#[test]\nfn only_a_grant() {\n    run(\"GRANT READ ON REALM 7 TO r\");\n}\n",
            ),
            "crates/s/tests/keys.rs" => concat!(
                "#[test]\nfn a_scheduled_rotation() {\n",
                "    let c = \"[keys]\\nroot_rotation_days = 1\";\n    serve(c);\n}\n\n",
                "#[test]\nfn a_commented_rotation() {\n",
                "    // [keys] root_rotation_days = 1 is not exercised here\n",
                "    let keys = Keys { root_rotation_days: 1 };\n    serve(keys);\n}\n\n",
                "#[test]\nfn a_rotation_by_a_helper() {\n    let c = with_rotation();\n    serve(&c);\n}\n\n",
                "fn with_rotation() -> String {\n",
                "    format!(\"[keys]\\nroot_rotation_days = {}\\n\", 1)\n}\n\n",
                "#[test]\nfn a_rotation_with_no_section() {\n    let c = \"root_rotation_days = 1\";\n    serve(c);\n}\n",
            ),
            "crates/s/tests/cli.rs" => concat!(
                "#[test]\nfn the_root_is_rotated_from_the_cli() {\n",
                "    cmd(&[\"keystore\", \"rotate-root\", \"--config\"]);\n}\n\n",
                "#[test]\nfn only_init() {\n    cmd(&[\"keystore\", \"init\"]);\n}\n",
            ),
            "crates/s/tests/tls.rs" => concat!(
                "#[test]\nfn a_role() {\n",
                "    let c = \"[tls]\\nrole = \\\"r\\\"\\n[tls.bao_pki]\\nrole = \\\"r\\\"\\n\";\n    serve(c);\n}\n",
            ),
            _ => return None,
        };
        Some(text.to_string())
    }

    /// The configuration parser's tables, as `config.rs` writes them: a root
    /// that names each section's table by the field it is read into.
    const CONFIG: &str = "\
struct FileRoot {
    keys: Option<FileKeys>,
    tls: Option<FileTls>,
}

struct FileKeys {
    root_rotation_days: Option<u32>,
}

struct FileTls {
    certificate: Option<String>,
    bao_pki: Option<FilePki>,
}

struct FilePki {
    #[serde(default = \"default_pki_mount\")]
    mount: String,
    role: String,
}
";

    /// The register check over `page` and `register`, with the fixtures'
    /// grammar, parsers and test files.
    fn surface_findings(page: &str, register: &str) -> Vec<String> {
        check(GRAMMAR, CONFIG, page, register)
    }

    /// [`surface_findings`], over `grammar` and `config` instead.
    fn check(grammar: &str, config: &str, page: &str, register: &str) -> Vec<String> {
        check_allowing(grammar, config, page, register, 0)
    }

    /// [`check`], allowing `parse_level` rows held at the parse level only.
    fn check_allowing(grammar: &str, config: &str, page: &str, register: &str, parse_level: usize) -> Vec<String> {
        let pages = vec![("using/holds.md".to_string(), page.to_string())];
        check_surfaces(&SurfaceInputs {
            pages: &pages,
            register,
            grammar,
            config_src: config,
            server_src: "Some(\"keystore\") => keystore(args), Some(\"rotate-root\") => rotate(),",
            read: &test_file,
            parse_level_allowance: parse_level,
            cli_src: "",
            catalogue: "",
            untested_allowance: 0,
            unserved_allowance: 0,
            end_to_end: &["crates/s/"],
            entries: &FIXTURE_ENTRIES,
            in_process: &[],
        })
        .findings
    }

    /// A CLI reference naming a command-like flag (one that does its work and
    /// exits) beside a flag that is a setting, and a page calling procedures.
    const COMMANDS_PAGE: &str = "\
# Server CLI

| flag | type | default | what it does |
|---|---|---|---|
| `--hash-password` | flag | — | Read a password from standard input, print its verifier, and exit. |
| `--workers N` | count | one per CPU | Engine worker threads. |
| `-V`, `--version` | — | — | Print the version and exit. |

```cypher
CALL db.labels() YIELD label RETURN label
```

`engram.export.file` writes a file, and `CALL engram.checkpoint()` spills.
";

    /// The CLI's source: the flags it parses.
    const CLI: &str = "match a { \"--hash-password\" => hash(), \"--workers\" => n(), \"--version\" => v(), _ => {} }";

    /// The procedure catalogue's source: what a `CALL` reaches.
    const CATALOGUE: &str = "\
    ProcedureSignature {
        name: \"db.labels\",
        display: \"db.labels\",
    },
    ProcedureSignature {
        name: \"engram.checkpoint\",
        display: \"engram.checkpoint\",
    },
    ProcedureSignature {
        name: \"engram.export.file\",
        display: \"engram.export.file\",
    },
    ProcedureSignature {
        name: \"engram.algo.wcc.stats\",
        display: \"engram.algo.wcc.stats\",
    },
";

    /// The tests the command and procedure rows name.
    fn command_test_file(path: &str) -> Option<String> {
        let text = match path {
            "crates/s/tests/commands.rs" => concat!(
                "#[test]\nfn a_password_is_hashed() {\n    cmd(&[\"--hash-password\"]);\n}\n\n",
                "#[test]\nfn the_version_is_printed() {\n    cmd(&[\"--version\"]);\n}\n\n",
                "#[test]\nfn labels_and_files() {\n    run(\"CALL db.labels() YIELD label RETURN label\");\n",
                "    run(\"CALL engram.export.file('Person', 'p.jsonl')\");\n",
                "    run(\"CALL engram.checkpoint()\");\n    run(\"CALL engram.algo.wcc.stats({})\");\n}\n\n",
                "#[test]\nfn nothing_called() {\n    run(\"RETURN 1\");\n}\n",
            ),
            // The same calls, made by an engine crate's test.
            "crates/engine/tests/commands.rs" => return command_test_file("crates/s/tests/commands.rs"),
            // A server's test that drives the engine's own API: a graph made
            // in the test, and a statement run on it with no server, session
            // or library between them.
            "crates/s/tests/direct.rs" => concat!(
                "#[test]\nfn the_engine_alone() {\n    let g = Graph::new(Store::new(), Realm(1), Namespace(1));\n",
                "    run_stmt(&g, &parse(\"CALL db.labels() YIELD label RETURN label\"), BTreeMap::new());\n}\n",
            ),
            other => return test_file(other),
        };
        Some(text.to_string())
    }

    /// The register check over `page` and `register` with the CLI and the
    /// catalogue above, allowing `untested` rows with a listed reason.
    fn command_findings(page: &str, register: &str, untested: usize) -> Vec<String> {
        command_findings_listing(page, register, untested, 0, &[])
    }

    /// [`command_findings`], with `in_process` listed as rows whose tests
    /// drive the server's own code in-process (`IN_PROCESS_ROWS`).
    fn command_findings_listing(page: &str, register: &str, untested: usize, unserved: usize, in_process: &[&str]) -> Vec<String> {
        let pages = vec![("reference/cli.md".to_string(), page.to_string())];
        check_surfaces(&SurfaceInputs {
            pages: &pages,
            register,
            grammar: GRAMMAR,
            config_src: CONFIG,
            server_src: "",
            read: &command_test_file,
            parse_level_allowance: 0,
            cli_src: CLI,
            catalogue: CATALOGUE,
            untested_allowance: untested,
            unserved_allowance: unserved,
            end_to_end: &["crates/s/"],
            entries: &FIXTURE_ENTRIES,
            in_process,
        })
        .findings
        .into_iter()
        // The fixtures' grammar is the statement checks'; this test is
        // about flags and procedures.
        .filter(|f| !f.contains("the grammar's"))
        .collect()
    }

    /// Command-like flags and procedures are surfaces of G7 (the owner's
    /// decision, 2026-10-17, item 36; ledger L-1071). A flag the CLI
    /// reference says does its work and exits, and a procedure a page calls
    /// or names, each needs a row with its end-to-end test, and so does
    /// every procedure the catalogue declares, named by the book or not; a
    /// flag that is a setting needs none. A row's test must run the binary
    /// with the flag, or send the procedure; a row may give a listed reason
    /// in place of a test only within its allowance; and a row naming a flag
    /// the CLI does not parse, or a procedure the catalogue does not have, is
    /// refused.
    #[test]
    fn a_command_like_flag_or_a_procedure_with_no_test_fails_the_docs_gate() {
        let findings = command_findings(COMMANDS_PAGE, "", 0);
        refused(&findings, "reference/cli.md:5 names the command-like flag `--hash-password`, which no row");
        refused(&findings, "reference/cli.md:7 names the command-like flag `--version`, which no row");
        refused(&findings, "reference/cli.md:10 names the procedure `db.labels`, which no row");
        refused(&findings, "reference/cli.md:13 names the procedure `engram.export.file`, which no row");
        refused(&findings, "the procedure catalogue's `engram.algo.wcc.stats` has no row");
        assert!(!findings.iter().any(|f| f.contains("--workers")), "a flag that is a setting was held to a row: {findings:#?}");

        let whole = "\
--hash-password | flag | crates/s/tests/commands.rs::a_password_is_hashed
--version | flag | crates/s/tests/commands.rs::the_version_is_printed
db.labels | procedure | crates/s/tests/commands.rs::labels_and_files
engram.export.file | procedure | crates/s/tests/commands.rs::labels_and_files
engram.checkpoint | procedure | crates/s/tests/commands.rs::labels_and_files
engram.algo.wcc.stats | procedure | crates/s/tests/commands.rs::labels_and_files
";
        let findings = command_findings(COMMANDS_PAGE, whole, 0);
        assert!(findings.is_empty(), "a register holding every flag and procedure was refused: {findings:#?}");

        let wrong = whole.replace("commands.rs::a_password_is_hashed", "commands.rs::nothing_called");
        refused(&command_findings(COMMANDS_PAGE, &wrong, 0), "`nothing_called` in `crates/s/tests/commands.rs` never names `\"--hash-password\"`");
        let wrong = whole.replace(
            "engram.checkpoint | procedure | crates/s/tests/commands.rs::labels_and_files",
            "engram.checkpoint | procedure | crates/s/tests/commands.rs::nothing_called",
        );
        refused(&command_findings(COMMANDS_PAGE, &wrong, 0), "never names `engram.checkpoint`");
        let unknown = format!("{whole}--no-such-flag | flag | crates/s/tests/commands.rs::nothing_called\n");
        refused(&command_findings(COMMANDS_PAGE, &unknown, 0), "the CLI (crates/engram-server/src/main.rs) never parses `--no-such-flag`");
        let unknown = format!("{whole}db.nothing | procedure | crates/s/tests/commands.rs::nothing_called\n");
        refused(&command_findings(COMMANDS_PAGE, &unknown, 0), "the procedure catalogue (crates/engram-proc/src/lib.rs) declares no `db.nothing`");

        // A listed reason in place of a test: counted, and held to its
        // allowance in both directions.
        let reasoned = whole.replace(
            "--version | flag | crates/s/tests/commands.rs::the_version_is_printed",
            "--version | flag | untested: the version is the crate's, printed by the argument parser",
        );
        refused(&command_findings(COMMANDS_PAGE, &reasoned, 0), "holds 1 row(s) with a listed reason in place of a test");
        assert!(command_findings(COMMANDS_PAGE, &reasoned, 1).is_empty());
        refused(&command_findings(COMMANDS_PAGE, whole, 1), "lower UNTESTED_ROWS in xtask/src/docs.rs to 0");
        let empty = whole.replace(
            "--version | flag | crates/s/tests/commands.rs::the_version_is_printed",
            "--version | flag | untested:",
        );
        refused(&command_findings(COMMANDS_PAGE, &empty, 1), "gives no reason");
    }

    /// What the tree holds and nothing serves yet has a row that says what it
    /// waits for, and no page and no test. Such a row is counted, and a page
    /// that names what it holds fails the gate.
    #[test]
    fn a_row_nothing_serves_yet_waits_and_no_page_may_name_it() {
        let whole = "\
--hash-password | flag | crates/s/tests/commands.rs::a_password_is_hashed
--version | flag | crates/s/tests/commands.rs::the_version_is_printed
db.labels | procedure | crates/s/tests/commands.rs::labels_and_files
engram.export.file | procedure | crates/s/tests/commands.rs::labels_and_files
engram.checkpoint | procedure | crates/s/tests/commands.rs::labels_and_files
engram.algo.wcc.stats | procedure | crates/s/tests/commands.rs::labels_and_files
";
        let of = |page: &str, register: &str, unserved: usize| command_findings_listing(page, register, 0, unserved, &[]);
        // `--workers` is a setting: no page's naming of it asks for a row, and a row of it is one no page names.
        let waiting = format!("{whole}--workers | flag | unserved: the pool is not built\n");
        assert!(of(COMMANDS_PAGE, &waiting, 1).is_empty(), "{:#?}", of(COMMANDS_PAGE, &waiting, 1));
        refused(&of(COMMANDS_PAGE, &waiting, 0), "UNSERVED_ROWS in xtask/src/docs.rs says 0");
        refused(&of(COMMANDS_PAGE, whole, 1), "holds 0 row(s) of what nothing serves yet");
        refused(&of(COMMANDS_PAGE, &format!("{whole}--workers | flag | unserved:\n"), 1), "says not what it waits for");
        // Named by the page: the row must have its test.
        let hidden = whole.replace(
            "--version | flag | crates/s/tests/commands.rs::the_version_is_printed",
            "--version | flag | unserved: not yet",
        );
        refused(&of(COMMANDS_PAGE, &hidden, 1), "`--version` is listed unserved, and reference/cli.md:7 names it");
    }

    /// A row's test reaches its capability as a client or a program does:
    /// over Bolt or the command line to a server, or through the embedded
    /// library (the owner's decision, 2026-10-17, item 36; ledger L-1071). An
    /// engine crate's test calls the engine's own API with no session, no
    /// principal and no grant between it and the procedure, so however well
    /// it drives one it holds no row, whatever the surface.
    #[test]
    fn a_row_held_by_an_engine_crates_test_fails_the_docs_gate() {
        let whole = "\
--hash-password | flag | crates/s/tests/commands.rs::a_password_is_hashed
--version | flag | crates/s/tests/commands.rs::the_version_is_printed
db.labels | procedure | crates/s/tests/commands.rs::labels_and_files
engram.export.file | procedure | crates/s/tests/commands.rs::labels_and_files
engram.checkpoint | procedure | crates/s/tests/commands.rs::labels_and_files
engram.algo.wcc.stats | procedure | crates/s/tests/commands.rs::labels_and_files
";
        assert!(command_findings(COMMANDS_PAGE, whole, 0).is_empty());
        for row in [
            "engram.algo.wcc.stats | procedure | crates/s/tests/commands.rs::labels_and_files",
            "--version | flag | crates/s/tests/commands.rs::the_version_is_printed",
        ] {
            let below = whole.replace(row, &row.replace("crates/s/tests/", "crates/engine/tests/"));
            let (capability, _) = row.split_once(" | ").expect("a row");
            refused(
                &command_findings(COMMANDS_PAGE, &below, 0),
                &format!("`{capability}`: `crates/engine/tests/commands.rs` is a test of neither the server nor the library"),
            );
        }
    }

    /// The crate rule above works by crate, so a server's or the library's
    /// test that drives the engine's own API, a `Graph` and `run_stmt` with no
    /// server, session or library between them, passed it (ledger L-1619):
    /// `ai.text.embedBatch`'s row was held by such a test, found by hand. A
    /// row's test reaches the server or the library itself, or through a
    /// helper it calls in its file.
    #[test]
    fn a_row_whose_test_drives_the_engine_directly_fails_the_docs_gate() {
        let whole = "\
--hash-password | flag | crates/s/tests/commands.rs::a_password_is_hashed
--version | flag | crates/s/tests/commands.rs::the_version_is_printed
db.labels | procedure | crates/s/tests/commands.rs::labels_and_files
engram.export.file | procedure | crates/s/tests/commands.rs::labels_and_files
engram.checkpoint | procedure | crates/s/tests/commands.rs::labels_and_files
engram.algo.wcc.stats | procedure | crates/s/tests/commands.rs::labels_and_files
";
        assert!(command_findings(COMMANDS_PAGE, whole, 0).is_empty());
        let direct = whole.replace(
            "db.labels | procedure | crates/s/tests/commands.rs::labels_and_files",
            "db.labels | procedure | crates/s/tests/direct.rs::the_engine_alone",
        );
        refused(
            &command_findings(COMMANDS_PAGE, &direct, 0),
            "`db.labels`: `the_engine_alone` in `crates/s/tests/direct.rs` reaches neither the server nor the library",
        );
    }

    /// The rows listed in `IN_PROCESS_ROWS` are held both ways, so the list
    /// can only shrink with the debt it records: a listed row whose test
    /// drives the server's code in-process passes, a listed row whose test
    /// now reaches the server is refused until it is taken off, and a listed
    /// capability that no row holds is refused.
    #[test]
    fn the_in_process_list_follows_the_debt_down() {
        let whole = "\
--hash-password | flag | crates/s/tests/commands.rs::a_password_is_hashed
--version | flag | crates/s/tests/commands.rs::the_version_is_printed
db.labels | procedure | crates/s/tests/commands.rs::labels_and_files
engram.export.file | procedure | crates/s/tests/commands.rs::labels_and_files
engram.checkpoint | procedure | crates/s/tests/commands.rs::labels_and_files
engram.algo.wcc.stats | procedure | crates/s/tests/commands.rs::labels_and_files
";
        let direct = whole.replace(
            "db.labels | procedure | crates/s/tests/commands.rs::labels_and_files",
            "db.labels | procedure | crates/s/tests/direct.rs::the_engine_alone",
        );
        let listed = command_findings_listing(COMMANDS_PAGE, &direct, 0, 0, &["db.labels"]);
        assert!(listed.is_empty(), "a listed row whose test drives the server's code in-process was refused: {listed:#?}");

        // The row's test reaches the server now, and the list still names it.
        refused(
            &command_findings_listing(COMMANDS_PAGE, whole, 0, 0, &["db.labels"]),
            "`db.labels` is listed in IN_PROCESS_ROWS (xtask/src/docs.rs) as a row whose test drives the server's \
             own code in-process, and `labels_and_files` now reaches the server or the library: take it off the \
             list, so the list follows the debt down",
        );

        // The list names a capability no row of the register holds.
        refused(
            &command_findings_listing(COMMANDS_PAGE, whole, 0, 0, &["engram.no.such.row"]),
            "IN_PROCESS_ROWS (xtask/src/docs.rs) lists `engram.no.such.row`, which no row of",
        );
    }

    /// The surface check's canary proves each of the rules a row's test is
    /// held to on every run (ledger L-1620): a rule that took any crate's test
    /// fails it, where the canary once passed its own fixture crate as
    /// end-to-end and so proved nothing of the crate rule.
    #[test]
    fn the_surface_canary_fails_when_a_rule_on_a_rows_test_is_off() {
        assert_eq!(surface_canary(), None, "the canary fails with every rule on");
        let crates_off = surface_canary_with(&["crates/"], &END_TO_END_ENTRIES);
        assert!(
            crates_off.as_deref().is_some_and(|f| f.contains("a row held by an engine crate's test was taken")),
            "with every crate's test taken, the canary passed: {crates_off:?}"
        );
        // The reach rule off: the engine's own entry point taken for the
        // server's.
        let engine = Entries { names: &[("", "run_stmt")], strings: &[] };
        let reach_off = surface_canary_with(&["crates/canary/"], &engine);
        assert!(
            reach_off.as_deref().is_some_and(|f| f.contains("a row whose test drives the engine directly was taken")),
            "with a test that drives the engine taken for one that reaches the server, the canary passed: {reach_off:?}"
        );
    }

    /// The entries a row's test reaches the server or the library by, as the
    /// tree writes them, and what is not one: a socket of the standard
    /// library's, a method of the same name, and a harness's connection named
    /// in a file that does not use the harness.
    #[test]
    fn a_test_reaches_the_server_only_through_its_entries() {
        let reach = |src: &str| reaches_an_entry(src, "t", &END_TO_END_ENTRIES).reached;
        for src in [
            "use engram_test_tls::{connect, pki};\n#[test]\nfn t() {\n    let c = connect(addr);\n}\n",
            "#[test]\nfn t() {\n    let s = engram_test_tls::stream(addr);\n}\n",
            "use engram_test_tls::pki;\n#[test]\nfn t() {\n    session(addr);\n}\nfn session(a: A) -> C {\n    \
             engram_test_tls::connect_as(a, LOGON).expect(\"a session\")\n}\n",
            "#[test]\nfn t() {\n    Command::new(env!(\"CARGO_BIN_EXE_engram-server\")).arg(\"--version\");\n}\n",
            "#[test]\nfn t() {\n    Command::new(server_bin()).arg(\"--version\");\n}\nfn server_bin() -> PathBuf {\n    \
             PathBuf::new()\n}\n",
            "use engram::{Database, Options};\n#[test]\nfn t() {\n    let db = Database::open(Options::in_memory());\n}\n",
        ] {
            assert!(reach(src), "a test that reaches the server or the library was not seen to: {src}");
        }
        for src in [
            "use engram_test_tls::pki;\n#[test]\nfn t() {\n    let s = TcpStream::connect(addr);\n}\n",
            "use engram_test_tls::pki;\n#[test]\nfn t() {\n    let s = pool.connect(addr);\n}\n",
            "#[test]\nfn t() {\n    let c = connect(addr);\n}\n",
            "#[test]\nfn t() {\n    // engram_test_tls::connect(addr)\n    let r = run_stmt(&g, &q);\n}\n",
            "#[test]\nfn t() {\n    let db = Database::open(o);\n}\n",
        ] {
            assert!(!reach(src), "a test that reaches neither the server nor the library was taken for one: {src}");
        }
        let direct = "#[test]\nfn t() {\n    let r = engram_graph::run_stmt(&g, &q);\n}\n";
        assert_eq!(reaches_an_entry(direct, "t", &END_TO_END_ENTRIES).engine, Some("run_stmt"));
    }

    /// A row held at the parse level only is counted, and the register holds
    /// exactly as many as it is allowed: one more fails, and so does one
    /// fewer until the allowance is lowered to it.
    #[test]
    fn a_new_parse_level_row_fails_the_docs_gate() {
        let register = REGISTER.replace(
            "[keys] root_rotation_days | configuration |",
            "[keys] root_rotation_days | configuration-parse |",
        );
        assert_ne!(register, REGISTER);
        refused(
            &check_allowing(GRAMMAR, CONFIG, PAGE, &register, 0),
            "holds 1 configuration row(s) at the parse level only (`configuration-parse`), more than the 0",
        );
        let allowed = check_allowing(GRAMMAR, CONFIG, PAGE, &register, 1);
        assert!(allowed.is_empty(), "{allowed:#?}");
        refused(&check_allowing(GRAMMAR, CONFIG, PAGE, &register, 2), "lower PARSE_LEVEL_ROWS in xtask/src/docs.rs to 1");
        // A parse-level row is a configuration row in every other respect.
        let wrong = register.replace("keys.rs::a_scheduled_rotation", "keys.rs::a_commented_rotation");
        refused(&check_allowing(GRAMMAR, CONFIG, PAGE, &wrong, 1), "never names `root_rotation_days`");
    }

    /// `SetLegalHold` as [`GRAMMAR`] writes it, to take out.
    const SET_LEGAL_HOLD_VARIANT: &str = "    /// `SET LEGAL HOLD ON REALM r` (remediation plan M35): the trail keeps
    /// realm `r`'s records.
    SetLegalHold {
        /// The realm.
        realm: u32,
    },
";

    #[track_caller]
    fn refused(findings: &[String], needle: &str) {
        assert!(
            findings.iter().any(|f| f.contains(needle)),
            "expected a finding containing `{needle}`, got {findings:#?}"
        );
    }

    /// The positive control: every rule below refuses something, so a
    /// register that satisfies them all must pass, or the rules prove
    /// nothing about the tree.
    #[test]
    fn a_register_holding_every_capability_its_page_names_passes() {
        let findings = surface_findings(PAGE, REGISTER);
        assert!(findings.is_empty(), "{findings:#?}");
    }

    /// The gate's canary (remediation plan G7): a capability the book names
    /// with no surface that reaches it.
    #[test]
    fn a_capability_with_no_surface_fails_the_docs_gate() {
        let register = REGISTER.replace(
            "SET LEGAL HOLD ON REALM | statement |",
            "SET LEGAL HOLD ON REALM |  |",
        );
        refused(&surface_findings(PAGE, &register), "`SET LEGAL HOLD ON REALM` names no surface");
    }

    /// Exit criterion 4: no row without a surface and a test. A row with
    /// either missing is refused, by its line.
    #[test]
    fn the_docs_to_surface_table_refuses_a_capability_with_no_surface_or_test() {
        let register = REGISTER
            .replace("keystore rotate-root | cli |", "keystore rotate-root |  |")
            .replace(
                "| crates/s/tests/keys.rs::a_scheduled_rotation",
                "| ",
            );
        let findings = surface_findings(PAGE, &register);
        refused(&findings, "surfaces.txt:8: `keystore rotate-root` names no surface");
        refused(&findings, "surfaces.txt:7: `[keys] root_rotation_days` names no end-to-end test");
        // A surface that is not one of the three is no surface either.
        let register = REGISTER.replace("keystore rotate-root | cli |", "keystore rotate-root | shell |");
        refused(&surface_findings(PAGE, &register), "`shell` is not a surface");
    }

    /// A test the row names must exist, be a test, and be one a gate runs.
    #[test]
    fn a_surface_row_naming_a_missing_test_fails_the_docs_gate() {
        for (test, why) in [
            ("crates/s/tests/holds.rs::no_such_test", "has no `fn no_such_test`"),
            ("crates/s/tests/gone.rs::a_hold_is_set", "`crates/s/tests/gone.rs`, which does not exist"),
            ("crates/s/tests/holds.rs::a_helper", "`a_helper` is not a #[test]"),
            ("crates/s/tests/holds.rs::a_live_hold", "`a_live_hold` is ignored"),
            ("a_hold_is_set", "write it as path::fn"),
            // Ignored unless a feature is on, which no gate turns on.
            ("crates/s/tests/holds.rs::a_gated_hold", "`a_gated_hold` is ignored"),
            // Compiled out: `any()` of nothing is never true.
            ("crates/s/tests/holds.rs::a_hold_never_built", "`a_hold_never_built` is compiled only under `#[cfg(any())]`"),
            // A file no test target is: cargo never runs what is in it.
            ("crates/s/tests/support/holds.rs::a_hold_is_set", "`crates/s/tests/support/holds.rs` is no file cargo builds as a test"),
            // A whole file compiled only under a feature.
            ("crates/s/tests/gated.rs::a_hold_is_set", "`crates/s/tests/gated.rs` is compiled only under `#![cfg(feature = \"live\")]`"),
            // A source file's test outside its `#[cfg(test)]` module.
            ("crates/s/src/lib.rs::a_hold_is_set", "`a_hold_is_set` is outside a `#[cfg(test)]` module"),
        ] {
            let register =
                REGISTER.replace("crates/s/tests/holds.rs::a_hold_is_set", test);
            refused(&surface_findings(PAGE, &register), why);
        }
        // A platform's test is one the gate runs on that platform, and a
        // source file's test under `#[cfg(test)]` is a test.
        for test in ["crates/s/tests/holds.rs::a_unix_hold", "crates/s/src/lib.rs::a_hold_in_src"] {
            let register = REGISTER.replace("crates/s/tests/holds.rs::a_hold_is_set", test);
            let findings = surface_findings(PAGE, &register);
            assert!(findings.is_empty(), "{test} was refused: {findings:#?}");
        }
    }

    /// A statement the grammar lacks is refused whatever word it opens with:
    /// `SET` and `SHOW` open clauses of the query language too, and once let
    /// `SET LEGAL HOLD` and `SHOW LEGAL HOLDS` through a grammar that had
    /// neither. The query language's own lines are not refused.
    #[test]
    fn a_statement_the_grammar_lacks_fails_the_docs_gate_though_it_opens_with_a_clause() {
        let grammar = GRAMMAR.replacen(SET_LEGAL_HOLD_VARIANT, "", 1);
        assert_ne!(grammar, GRAMMAR, "the fixture's grammar still has SET LEGAL HOLD");
        let page = "```cypher\nSET LEGAL HOLD ON REALM r\nSHOW LEGAL HOLDS\nSET n.held = true\n\
                    CREATE INDEX held FOR (n:Hold) ON (n.realm)\nSHOW INDEXES\nORDER BY n.realm\n```\n";
        let findings = check(&grammar, CONFIG, page, "");
        refused(
            &findings,
            "using/holds.md:2 names `SET LEGAL HOLD ON REALM r`, which begins no statement the administrative grammar has",
        );
        refused(&findings, "using/holds.md:3 names `SHOW LEGAL HOLDS`, which begins no statement");
        for line in 4..=7 {
            let at = format!("using/holds.md:{line} names");
            assert!(!findings.iter().any(|f| f.contains(&at)), "a query's line was refused: {findings:#?}");
        }
    }

    /// What a client asks beside the administrative grammar: clauses of two words, a query's options, and the statements on
    /// transactions, which a session answers. Two words that begin nothing are refused though each opens a line alone.
    #[test]
    fn a_querys_two_word_openings_are_no_statements_the_grammar_lacks() {
        let page = "```cypher\nLOAD CSV FROM 'file:///a.csv' AS row\nOPTIONAL CALL (n) { RETURN 1 AS one }\n\
                    MATCH REPEATABLE ELEMENTS (a)-->{2}(b)\nCREATE POINT INDEX at FOR (s:Shop) ON (s.at)\n\
                    CYPHER 25 runtime=parallel MATCH (n) RETURN n\nSHOW TRANSACTIONS YIELD transactionId\n\
                    TERMINATE TRANSACTIONS 'neo4j-transaction-1'\nLOAD MATCH\nTERMINATE CALL\n```\n";
        let findings = check(GRAMMAR, CONFIG, page, "");
        for line in 2..=8 {
            let at = format!("using/holds.md:{line} names");
            assert!(!findings.iter().any(|f| f.contains(&at)), "a query's line was refused: {findings:#?}");
        }
        refused(&findings, "using/holds.md:9 names `LOAD MATCH`, which begins no statement");
        refused(&findings, "using/holds.md:10 names `TERMINATE CALL`, which begins no statement");
    }

    /// A key is held to the table its section is read into, not to any table
    /// with a field of its name: `[tls.bao_pki]` takes a `role` and `[tls]`
    /// does not, so a boot refuses a `[tls] role`.
    #[test]
    fn a_key_its_section_does_not_have_fails_the_docs_gate() {
        let page = format!(
            "{PAGE}\n## `[tls]`\n\n| key | type | meaning |\n|---|---|---|\n| `role` | string | a role |\n\n\
             ## `[tls.bao_pki]`\n\n| key | type | meaning |\n|---|---|---|\n| `role` | string | a role |\n"
        );
        let register = format!(
            "{REGISTER}[tls] role | configuration | crates/s/tests/tls.rs::a_role\n\
             [tls.bao_pki] role | configuration | crates/s/tests/tls.rs::a_role\n"
        );
        let findings = check(GRAMMAR, CONFIG, &page, &register);
        refused(
            &findings,
            "`[tls] role`: `role` is no field of `FileTls`, the table the configuration parser",
        );
        assert!(!findings.iter().any(|f| f.contains("`[tls.bao_pki] role`")), "{findings:#?}");
        // A section no table is read from is refused by the name it lacks.
        let register = format!("{REGISTER}[tls.acme] role | configuration | crates/s/tests/tls.rs::a_role\n");
        let page = page.replace("## `[tls.bao_pki]`", "## `[tls.acme]`");
        refused(&check(GRAMMAR, CONFIG, &page, &register), "`[tls.acme]` is no table of the configuration parser");
    }

    /// A row's test names its surface in what it sends or writes, inside the
    /// test or a helper it calls: a comment, a struct's field, or another
    /// test in the same file is not the capability reached.
    #[test]
    fn a_row_whose_test_never_reaches_its_surface_itself_is_refused() {
        let with = |from: &str, to: &str| surface_findings(PAGE, &REGISTER.replace(from, to));
        let rotation = "crates/s/tests/keys.rs::a_scheduled_rotation";
        refused(&with(rotation, "crates/s/tests/keys.rs::a_commented_rotation"), "never names `root_rotation_days`");
        refused(&with(rotation, "crates/s/tests/keys.rs::a_rotation_with_no_section"), "never names `[keys]`");
        let helped = with(rotation, "crates/s/tests/keys.rs::a_rotation_by_a_helper");
        assert!(helped.is_empty(), "a key a helper writes was refused: {helped:#?}");
        refused(
            &with(
                "DENY | statement | crates/s/tests/grants.rs::a_grant_and_a_deny",
                "DENY | statement | crates/s/tests/grants.rs::only_a_grant",
            ),
            "never names `DENY`",
        );
        refused(
            &with("crates/s/tests/cli.rs::the_root_is_rotated_from_the_cli", "crates/s/tests/cli.rs::only_init"),
            "never names `\"rotate-root\"`",
        );
    }

    /// Every statement form the grammar declares is held to a row that
    /// matches it, not only to one of its two-word head; and a variant whose
    /// doc names no form is refused, since nothing could hold it.
    #[test]
    fn a_statement_form_the_grammar_declares_with_no_matching_row_fails_the_docs_gate() {
        let grammar = GRAMMAR.replace(
            "pub enum AdminCmd {\n",
            "pub enum AdminCmd {\n    /// `SET LEGAL RETENTION ON REALM r TO n`: a realm's records kept longer.\n    \
             SetLegalRetention {\n        /// The realm.\n        realm: u32,\n    },\n    \
             /// Erases a subject.\n    EraseSubject {\n        /// The subject.\n        subject: String,\n    },\n",
        );
        let findings = check(&grammar, CONFIG, PAGE, REGISTER);
        refused(
            &findings,
            "the grammar's `SET LEGAL RETENTION ON REALM r TO n` (`AdminCmd::SetLegalRetention`) has no row",
        );
        refused(&findings, "`AdminCmd::EraseSubject` names no statement form");
    }

    /// The book's half: a statement, key or subcommand a page names with no
    /// row is refused where the page names it.
    #[test]
    fn a_page_naming_a_capability_with_no_row_fails_the_docs_gate() {
        let page = format!(
            "{PAGE}\n`engram-server open-export FILE` opens one.\n\n```toml\n[keys]\nunlock_file = \"/k\"\n```\n"
        );
        let register = REGISTER.replace(
            "RELEASE LEGAL HOLD ON REALM | statement | crates/s/tests/holds.rs::a_hold_is_released\n",
            "",
        );
        let findings = surface_findings(&page, &register);
        refused(&findings, "using/holds.md:5 names the statement `RELEASE LEGAL HOLD ON REALM r`, which no row of xtask/surfaces.txt holds");
        refused(&findings, "names the configuration key `[keys] unlock_file`, which no row");
        refused(&findings, "names the subcommand `open-export`, which no row");
        // And the grammar's half: a statement the server takes that no row holds.
        refused(
            &findings,
            "the grammar's `RELEASE LEGAL HOLD ON REALM r` (`AdminCmd::ReleaseLegalHold`) has no row",
        );
    }

    /// A statement the book names that the grammar does not have is
    /// refused even though no row could hold it: the book promises a
    /// statement the server would refuse.
    #[test]
    fn a_page_naming_a_statement_the_grammar_does_not_have_fails_the_docs_gate() {
        let page = PAGE.replace("MATCH (n) RETURN n", "ERASE SUBJECT 'sub@iss'");
        refused(
            &surface_findings(&page, REGISTER),
            "using/holds.md:8 names `ERASE SUBJECT 'sub@iss'`, which begins no statement the administrative grammar has",
        );
    }

    /// A row's test must name what the row says it tests, and the surface
    /// must exist where the server reads it.
    #[test]
    fn a_row_whose_test_never_names_its_surface_is_refused() {
        let register = REGISTER.replace(
            "[keys] root_rotation_days | configuration | crates/s/tests/keys.rs::a_scheduled_rotation",
            "[keys] root_rotation_days | configuration | crates/s/tests/holds.rs::a_hold_is_set",
        );
        refused(&surface_findings(PAGE, &register), "never names `root_rotation_days`");
        let register = REGISTER.replace(
            "keystore rotate-root | cli | crates/s/tests/cli.rs::the_root_is_rotated_from_the_cli",
            "keystore rotate-root | cli | crates/s/tests/holds.rs::a_hold_is_set",
        );
        refused(&surface_findings(PAGE, &register), "never names `\"keystore\"`");
        let register = REGISTER.replace(
            "DENY | statement | crates/s/tests/grants.rs::a_grant_and_a_deny",
            "DENY | statement | crates/s/tests/holds.rs::a_hold_is_set",
        );
        refused(&surface_findings(PAGE, &register), "never names `DENY`");
    }

    /// The register's half: a row no page names, or naming a surface the
    /// server does not have, or written in a form its surface cannot take.
    #[test]
    fn a_row_the_book_or_the_server_does_not_have_is_refused() {
        let register = format!(
            "{REGISTER}[keys] no_such_key | configuration | crates/s/tests/keys.rs::a_scheduled_rotation\n\
             keystore init | configuration | crates/s/tests/cli.rs::the_root_is_rotated_from_the_cli\n\
             SET LEGAL HOLD ON REALM | statement | crates/s/tests/holds.rs::a_hold_is_set\n\
             one | two\n"
        );
        let findings = surface_findings(PAGE, &register);
        refused(&findings, "surfaces.txt:9: `[keys] no_such_key` is named by no page");
        refused(&findings, "`no_such_key` is no field of `FileKeys`, the table the configuration parser");
        refused(&findings, "surfaces.txt:10: `keystore init` is not written as a configuration key is");
        refused(&findings, "surfaces.txt:11: `SET LEGAL HOLD ON REALM` is held by line 2 already");
        refused(&findings, "surfaces.txt:12: expected `capability | surface | end-to-end test`");
    }

    /// What a test reaches is told from its code by a lexer that knows
    /// comments, strings, raw strings and character literals: a brace or a
    /// quote inside any of them is not the code's, and a test's helpers are
    /// found by the names its code, and its format strings, use.
    #[test]
    fn a_tests_strings_are_told_from_its_code_and_its_comments() {
        let src = concat!(
            "const KEYS: &str = \"[keys]\\nroot_rotation_days = 1\\n\";\n",
            "fn other() { run(\"DENY READ ON REALM 7 TO r\"); }\n",
            "#[test]\nfn t() {\n",
            "    let q = '\\''; let b = '{'; let r = r#\"say \"}\" here\"#;\n",
            "    // run(\"GRANT ROLE x TO USER 'y'\") is not sent\n",
            "    /* nor \"REVOKE ROLE\" */\n",
            "    run(&format!(\"{KEYS}SET LEGAL HOLD ON \\\n                  REALM 9\"));\n",
            "    helper();\n}\n",
            "fn helper() { run(\"RELEASE LEGAL HOLD ON REALM 9\"); }\n",
        );
        let reached = reached_strings(src, "t");
        assert!(reached.contains(&"say \"}\" here".to_string()), "{reached:#?}");
        assert!(reached.contains(&"{KEYS}SET LEGAL HOLD ON REALM 9".to_string()), "{reached:#?}");
        assert!(reached.contains(&"[keys]\nroot_rotation_days = 1\n".to_string()), "the const it formats: {reached:#?}");
        assert!(reached.contains(&"RELEASE LEGAL HOLD ON REALM 9".to_string()), "the helper it calls: {reached:#?}");
        for absent in ["GRANT ROLE", "REVOKE ROLE", "DENY READ"] {
            assert!(!reached.iter().any(|s| s.contains(absent)), "{absent}: {reached:#?}");
        }
        for (attr, built) in [
            ("#[cfg(unix)]", true),
            ("#[cfg(not(windows))]", true),
            ("#[cfg(target_os = \"linux\")]", true),
            ("#[cfg(test)]", true),
            ("#![cfg(windows)]", true),
            ("#[cfg(any())]", false),
            ("#[cfg(feature = \"live\")]", false),
            ("#[cfg(not(test))]", false),
            ("#![cfg(feature = \"live\")]", false),
        ] {
            assert_eq!(platform_cfg(attr), built, "{attr}");
        }
    }

    /// The configuration parser's own source, read as the gate reads it: each
    /// section's table found by the field it is read into, a renamed field
    /// by its serde name, a tagged enum's tag and variants' fields, and a key
    /// moved to another section refused where the book still names it.
    #[test]
    fn the_configuration_parsers_tables_are_read_from_its_source() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let src = fs::read_to_string(root.join(CONFIG_SOURCE)).expect("the configuration parser");
        let tables = config_tables(&src);
        let key = |section: Option<&str>, key: &str| match config_table(&tables, section) {
            Ok((name, keys)) => keys.contains_key(key).then_some(()).ok_or(name.to_string()),
            Err(why) => Err(why),
        };
        for (section, k) in [
            (None, "profile"),
            (Some("[tls]"), "client_ca"),
            (Some("[tls.bao_pki]"), "role"),
            (Some("[[namespace]]"), "realm"),
            (Some("[[auth.certificate]]"), "spki_sha256"),
            (Some("[oidc.issuer.introspection]"), "cache_secs"),
            (Some("[[audit.export]]"), "kind"),
            (Some("[[audit.export]]"), "address"),
            (Some("[bao.auth]"), "jwt_file"),
            (Some("[limits]"), "statement_timeout_seconds"),
        ] {
            assert_eq!(key(section, k), Ok(()), "{section:?} {k}");
        }
        assert_eq!(key(Some("[tls]"), "role"), Err("FileTls".to_string()), "`role` is [tls.bao_pki]'s, not [tls]'s");
        assert_eq!(key(None, "role"), Err(CONFIG_ROOT.to_string()));
        assert!(key(Some("[tls.acme]"), "role").is_err_and(|e| e.contains("no table `acme`")));
    }

    /// The canary the gate runs on every invocation holds on the rule as it
    /// stands: its four bad rows and its unknown statement refused, its whole
    /// row taken.
    #[test]
    fn the_surface_checks_canary_holds() {
        assert_eq!(surface_canary(), None);
    }

    /// The statement forms are the grammar's variant docs, and nothing else
    /// in backticks there.
    #[test]
    fn the_grammars_statement_forms_are_read_from_its_variant_docs() {
        let heads = grammar_heads(GRAMMAR);
        let want: BTreeSet<String> = ["ALTER PROPERTY", "DENY", "GRANT", "RELEASE LEGAL", "SET LEGAL"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(heads, want);
    }

    /// The attestation's command, held to one repository's release workflow at
    /// one tag, and nothing wider.
    #[test]
    fn a_gh_attestation_verify_without_the_exact_repository_is_refused() {
        let identity = "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1";
        let refused = |command: &str| {
            let (n, loose) = loose_attestation_checks(command);
            assert_eq!(n, 1, "{command}");
            loose.first().map(|(_, why)| why.clone())
        };
        assert!(refused(&format!("gh attestation verify a --cert-identity {identity}\n"))
            .is_some_and(|why| why.contains("names no repository")));
        assert!(refused("gh attestation verify a --repo o/r\n")
            .is_some_and(|why| why.contains("names no exact signer")));
        assert!(refused(&format!("gh attestation verify a --owner o --cert-identity {identity}\n"))
            .is_some_and(|why| why.contains("any repository of that owner")));
        assert!(refused("gh attestation verify a --repo o/r --signer-workflow o/r/.github/workflows/release.yml\n")
            .is_some_and(|why| why.contains("as a prefix")));
        assert!(refused("gh attestation verify a --repo o/r --cert-identity-regex '^https://github.com/o/r/'\n")
            .is_some_and(|why| why.contains("regular expression")));
        assert!(refused(&format!(
            "gh attestation verify a --repo o/r --cert-identity {identity} --custom-trusted-root=root.jsonl\n"
        ))
        .is_some_and(|why| why.contains("trusts whatever root")));
        // The CLI's alias for the command is the same command.
        assert!(refused("gh at verify a --owner o\n")
            .is_some_and(|why| why.contains("any repository of that owner")));
        assert_eq!(refused(&format!("gh at verify a --repo o/r --cert-identity {identity}\n")), None);
        assert_eq!(
            refused(&format!("gh attestation verify a \\\n  --repo o/r \\\n  --cert-identity {identity}\n")),
            None
        );
        // The name alone, in prose, is not a command.
        assert_eq!(loose_attestation_checks("Run `gh attestation verify` on each asset.\n"), (0, vec![]));

        let (n, loose) = loose_attestation_checks(ATTESTATION_FIXTURE);
        assert_eq!(n, ATTESTATION_FIXTURE_COMMANDS);
        assert_eq!(loose.iter().map(|(l, _)| *l).collect::<Vec<_>>(), ATTESTATION_FIXTURE_REFUSES);
    }

    /// The release check allows a listed set of `gh attestation verify`
    /// flags and refuses any other by name (the owner's decision, 2026-10-17,
    /// item 44; ledger L-934): a flag the list does not hold, such as
    /// `--hostname` (which trust domain is asked) or `--cert-oidc-issuer`, may
    /// widen the trust behind an exact `--cert-identity`, and a deny-list
    /// passes every flag it does not know. Each listed flag passes.
    #[test]
    fn an_attestation_check_with_a_flag_not_on_the_list_is_refused() {
        let exact = "--repo o/r --cert-identity https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1";
        for unlisted in [
            "--hostname github.com",
            "--cert-oidc-issuer https://token.actions.githubusercontent.com",
            "--bundle-from-oci",
            "--signer-ref refs/heads/main",
        ] {
            let (n, loose) = loose_attestation_checks(&format!("gh attestation verify a {exact} {unlisted}\n"));
            assert_eq!(n, 1, "{unlisted}");
            let flag = unlisted.split(' ').next().unwrap_or_default();
            assert!(
                loose.first().is_some_and(|(_, why)| why.contains(&format!("`{flag}`")) && why.contains("not a flag")),
                "an attestation check given {unlisted} passed: {loose:?}"
            );
        }
        for listed in [
            "--bundle a.jsonl",
            "-b a.jsonl",
            "--deny-self-hosted-runners",
            "--predicate-type https://slsa.dev/provenance/v1",
            "--source-ref refs/tags/v1",
            "--source-digest 0123",
            "--signer-digest 0123",
            "--digest-alg sha512",
            "-d sha512",
            "--format json",
            "--jq .",
            "--template x",
            "--limit 30",
            "-L 30",
            "--no-public-good",
        ] {
            let (n, loose) = loose_attestation_checks(&format!("gh attestation verify a {exact} {listed}\n"));
            assert_eq!((n, loose), (1, vec![]), "{listed}");
        }
    }

    /// The release repository is named exactly in both pages a reader copies
    /// the verification commands from (the owner's decision, 2026-10-17, item
    /// 15; ledger L-410): `dsamford/engram`, where releases are built, signed
    /// and tagged. A placeholder, or any other repository, is refused by its
    /// line.
    #[test]
    fn the_release_verification_command_names_the_one_repository() {
        let cosign = |repo: &str| {
            format!(
                "cosign verify-blob a --bundle a.sigstore.json \\\n  --certificate-oidc-issuer \
                 https://token.actions.githubusercontent.com \\\n  --certificate-identity \
                 https://github.com/{repo}/.github/workflows/release.yml@refs/tags/<tag>\n"
            )
        };
        let gh = |repo: &str, signer: &str| {
            format!(
                "gh attestation verify a \\\n  --repo {repo} \\\n  --cert-identity \
                 https://github.com/{signer}/.github/workflows/release.yml@refs/tags/<tag>\n"
            )
        };
        let page = |text: String| release_identity_faults(&text);
        assert_eq!(page(format!("{}{}", cosign(RELEASE_REPOSITORY), gh(RELEASE_REPOSITORY, RELEASE_REPOSITORY))).1, vec![]);
        for (what, text) in [
            ("the placeholder", cosign("<owner>/<repo>")),
            ("another repository", cosign("dsamford/engram-private")),
            ("the placeholder", gh("<owner>/<repo>", "<owner>/<repo>")),
            ("another signer", gh(RELEASE_REPOSITORY, "someone/engram")),
            ("another repository", gh("someone/engram", RELEASE_REPOSITORY)),
        ] {
            let (_, faults) = page(text.clone());
            assert!(!faults.is_empty(), "{what} passed: {text}");
        }
        // A page that names no verification command at all says nothing.
        assert_eq!(page("Verify each release.\n".into()).0, 0);
    }

    /// What the gate tells an author to write, when it refuses a pattern or a
    /// loose attestation check, is the identity its own rule requires: the
    /// release workflow of the one repository, never a placeholder that the
    /// rule would refuse next (ledger L-410).
    #[test]
    fn a_refused_verification_command_is_told_the_identity_the_gate_requires() {
        let root = std::env::temp_dir().join(format!("engram-xtask-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(BOOK_SRC).join("using")).expect("a scratch book");
        fs::create_dir_all(root.join(WORKFLOWS)).expect("a scratch workflows directory");
        fs::write(
            root.join(SECURITY_POLICY),
            "cosign verify-blob a --certificate-identity-regexp '.*'\ngh attestation verify a --repo o/r\n",
        )
        .expect("a policy");
        // A release that is signed and attested, and a book page that gives
        // the signature's check alone.
        fs::write(
            root.join(WORKFLOWS).join("release.yml"),
            "run: cosign sign-blob a\nuses: actions/attest@0123 # v4\n",
        )
        .expect("a workflow");
        fs::write(
            root.join(BOOK_SRC).join("using/security.md"),
            "cosign verify-blob a --certificate-identity x\n",
        )
        .expect("the book's page");
        let pages: BTreeSet<String> = ["using/security.md".to_string()].into();
        let mut findings = Vec::new();
        release_verification(&root, &root.join(BOOK_SRC), &pages, &mut findings, VERIFICATION_FIXTURE);
        let _ = fs::remove_dir_all(&root);
        let signer = format!("https://github.com/{RELEASE_REPOSITORY}/.github/workflows/release.yml@refs/tags/<tag>");
        for (refusal, names) in [
            ("takes a pattern where the signing identity belongs", vec![signer.clone()]),
            ("is not held to one exact identity", vec![signer.clone(), format!("--repo {RELEASE_REPOSITORY}")]),
            ("and not its build-provenance attestation", vec![signer.clone(), format!("--repo {RELEASE_REPOSITORY}")]),
        ] {
            let said = findings
                .iter()
                .find(|f| f.contains(refusal))
                .unwrap_or_else(|| panic!("no finding says `{refusal}`: {findings:#?}"));
            for name in names {
                assert!(said.contains(&name), "`{refusal}` does not tell the author `{name}`: {said}");
            }
            assert!(!said.contains("<owner>") && !said.contains("<repo>"), "a placeholder the gate refuses: {said}");
        }
    }

    /// Each page a reader copies the commands from is held to the release
    /// repository once. SECURITY.md is one of [`VERIFICATION_PAGES`], so a
    /// loop that also named it on its own read it twice: each of its faults
    /// was reported twice, and its commands were counted twice on the
    /// summary line.
    #[test]
    fn each_readers_page_is_held_to_the_release_repository_once() {
        let root = std::env::temp_dir().join(format!("engram-xtask-readers-pages-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join(BOOK_SRC);
        fs::create_dir_all(src.join("using")).expect("a scratch book");
        let signer = format!("https://github.com/{RELEASE_REPOSITORY}/.github/workflows/release.yml@refs/tags/<tag>");
        let held = format!(
            "cosign verify-blob a --certificate-identity {signer}\n\
             gh attestation verify a --repo {RELEASE_REPOSITORY} --cert-identity {signer}\n"
        );
        fs::write(src.join("using/security.md"), &held).expect("the book's page");
        // SECURITY.md: the same two commands, and a third naming another
        // repository, on its line 3.
        fs::write(
            root.join(SECURITY_POLICY),
            format!("{held}gh attestation verify a --repo someone/engram --cert-identity {signer}\n"),
        )
        .expect("a policy");
        let pages: BTreeSet<String> = ["using/security.md".to_string()].into();
        let mut findings = Vec::new();
        let summary = release_verification(&root, &src, &pages, &mut findings, VERIFICATION_FIXTURE);
        let _ = fs::remove_dir_all(&root);
        // Five commands on the two pages, each counted once.
        assert!(
            summary.ends_with(&format!(", 5 on the readers' pages naming {RELEASE_REPOSITORY}")),
            "the summary does not count each command once: {summary}"
        );
        let faults: Vec<&String> =
            findings.iter().filter(|f| f.starts_with(&format!("{SECURITY_POLICY}:3:"))).collect();
        assert_eq!(faults.len(), 1, "SECURITY.md's fault is not reported once: {findings:#?}");
    }

    /// A signed release with no attestation, and a security page that gives
    /// the signature's command alone, are both refused.
    #[test]
    fn a_signed_release_must_be_attested_and_its_page_must_say_how_to_check_it() {
        let page = VERIFICATION_PAGES[0].to_string();
        let signs = (format!("{WORKFLOWS}/release.yml"), "run: cosign sign-blob a\n".to_string());
        let attests = (
            format!("{WORKFLOWS}/release.yml"),
            "run: cosign sign-blob a\nuses: actions/attest@0123 # v4\n".to_string(),
        );
        let cosign_only = (page.clone(), "cosign verify-blob a --certificate-identity x\n".to_string());
        let both = (
            page,
            "cosign verify-blob a\ngh attestation verify a --repo o/r --cert-identity x\n".to_string(),
        );

        let f = release_attestation(&[signs.clone(), both.clone()]);
        assert!(f.iter().any(|f| f.contains("none attests")), "{f:?}");
        assert!(f.iter().any(|f| f.contains("that no workflow")), "{f:?}");
        let f = release_attestation(&[attests.clone(), cosign_only.clone()]);
        assert!(f.iter().any(|f| f.contains("and not its build-provenance attestation")), "{f:?}");
        // A verification page that moved, or was renamed, leaves the rule
        // nothing to check, and says so rather than passing.
        let f = release_attestation(std::slice::from_ref(&attests));
        assert!(
            f.iter().any(|f| f.starts_with(&format!("{} is a verification page and was not read", VERIFICATION_PAGES[0]))),
            "{f:?}"
        );
        // A verification page that is missing is a finding, though another
        // gives the command.
        let f = release_attestation(&[attests.clone(), both.clone()]);
        assert!(
            f.iter().any(|f| f.starts_with(&format!("{} is a verification page and was not read", VERIFICATION_PAGES[1]))),
            "{f:?}"
        );
        // Every verification page must give it: one page that does, beside
        // another that gives the signature's check alone, is still a finding,
        // and it names the page that does not.
        let f = release_attestation(&[
            attests.clone(),
            (VERIFICATION_PAGES[0].to_string(), both.1.clone()),
            (VERIFICATION_PAGES[1].to_string(), cosign_only.1.clone()),
        ]);
        assert!(
            f.iter().any(|f| f.starts_with(VERIFICATION_PAGES[1]) && f.contains("and not its build-provenance attestation")),
            "{f:?}"
        );
        assert!(!f.iter().any(|f| f.starts_with(VERIFICATION_PAGES[0])), "{f:?}");
        let mut every = vec![attests];
        every.extend(VERIFICATION_PAGES.iter().map(|p| (p.to_string(), both.1.clone())));
        assert_eq!(release_attestation(&every), Vec::<String>::new());
    }

    /// This repository: its release workflow attests what it signs, and the
    /// book's security page and SECURITY.md each give the attestation's
    /// command with the exact identity.
    #[test]
    fn the_release_workflow_attests_every_asset_and_the_book_says_how_to_verify_it() {
        let root = crate::repo_root();
        let src = root.join(BOOK_SRC);
        let mut pages = BTreeSet::new();
        collect_markdown(&src, &src, &mut pages);
        let files = verification_files(&root, &src, &pages);
        assert_eq!(release_attestation(&files), Vec::<String>::new());
        for page in VERIFICATION_PAGES {
            let (_, text) = files.iter().find(|(label, _)| label == page).expect("the page exists");
            let (checks, loose) = loose_attestation_checks(text);
            assert!(checks >= 1, "{page} gives no `{ATTESTATION_CHECK}` command");
            assert_eq!(loose, vec![], "{page}");
        }
    }
}
