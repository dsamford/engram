//! `cargo xtask pinned-actions` — every action a workflow runs is pinned to one
//! commit, every tool it installs to one version, no checkout keeps the job's
//! token, and a job that signs attests what it signs.
//!
//! # Why a tag is not a pin
//!
//! A tag is a pointer its owner can move. `uses: actions/checkout@v4` runs
//! whatever commit `v4` names on the day the job starts, so the account behind
//! any action here — or whoever takes that account over — decides what runs in
//! the job. In the release job that is the job holding `id-token: write`, which
//! is the whole of the signing identity, and `contents: write`, which publishes
//! the assets. A 40-hex commit hash names one tree for good.
//!
//! The version rides in a trailing comment (`@<hash> # v4.4.0`), so a reader can
//! see which release a hash is and Dependabot can move both together
//! (`.github/dependabot.yml`). A hash with no version beside it is refused as
//! well: it is pinned, but nobody can review what it was pinned to.
//!
//! # What passes
//!
//! - `owner/repo[/path]@<40 lowercase hex> # <version>`, for an action or a
//!   reusable workflow;
//! - `./path`, an action in this repository, which the commit being built pins;
//! - `docker://image@sha256:<64 lowercase hex>`, an image by digest.
//!
//! Everything else is a finding: a tag, a branch, a short hash, an image by tag.
//!
//! # How a `uses:` is found
//!
//! Line by line, not by a YAML parser (xtask has no dependencies). A `uses:` is
//! a key where one can start — at the head of a line or a sequence item, after
//! `{`, `[` or `,` in a flow collection, or after `?` as an explicit key, with
//! its value on the next `:` line — outside a comment and outside a quoted
//! string. The key is read in every spelling the runner reads as `uses`: bare,
//! in either quote (a double-quoted key's escapes decoded), and with blanks
//! before its colon.
//!
//! The scan over-collects rather than under-collects: a line of a `run: |`
//! script that begins `uses:` is read as one, which is a findable line, and a
//! `uses` whose value is not written on the key's line (on a later line, or a
//! block scalar, an anchor, an alias or a tag) is refused as unreadable. A
//! missed `uses:` would be an unpinned action that ships. The rule proves
//! itself on a fixture first.
//!
//! # What it does not see
//!
//! The references written in this repository, and no further. A composite
//! action runs `uses:` of its own, from its own repository, at whatever its
//! `action.yml` names there: `actions/upload-pages-artifact` v3.0.1 ran
//! `actions/upload-artifact@v4`, a tag, beneath a hash pinned here. So moving a
//! composite action to a new hash means reading its `action.yml` at that hash.
//!
//! # What else a workflow runs, and what its jobs keep
//!
//! Seven more rules hold the workflows to the same standard. Each reads the
//! jobs and steps by their indentation (the token and npm rules by command),
//! block style only, and proves itself on a fixture of its own before its
//! verdict on the workflows counts.
//!
//! - **Every file is YAML the runner loads.** A workflow that does not parse
//!   never runs, and every job in it goes with it; an unquoted `run: cargo
//!   test --lib console::` did that once (ledger L-1232). [`yaml_refusals`]
//!   reads the block style the workflows are written in and refuses what it
//!   does not take or cannot read, so it fails closed.
//! - **A `cargo install` names one version.** Dependabot moves the actions'
//!   hashes, but it cannot see a `cargo install`, so a tool installed by a
//!   range (`--version ^0.5`) or by no version at all is whatever crates.io
//!   serves newest on the day the job runs. Every `cargo install` in a
//!   workflow, `cargo +<toolchain> install` included, must name an exact
//!   `x.y.z` for each crate it installs (by `--version` when it names one
//!   crate, or as `crate@x.y.z`, one for each) and build the tools from their
//!   own lock files (`--locked`). Those versions move by hand, so they are
//!   listed in one place, the table under [`TOOLS_HEADING`] on [`TOOLS_PAGE`],
//!   and the table must name exactly the tools and versions the workflows
//!   install.
//! - **A checkout drops the job's token.** `actions/checkout` writes the
//!   job's token into the clone's git configuration unless told not to, where
//!   every later step (a build script, a test, a tool just installed) can read
//!   it. No job here pushes with git, so every checkout must set
//!   `persist-credentials: false` under its `with:`, unless its job is named in
//!   [`PUSHING_JOBS`].
//! - **A job that signs attests what it signs.** A job that runs `cosign
//!   sign-blob` in a loop over a glob must also run `actions/attest` (or
//!   `actions/attest-build-provenance`) with that same glob in its
//!   `subject-path`, leaving out nothing but the signature bundles
//!   (`*.sigstore.json`), after its last signature and before any step
//!   publishes a release, in a step with no `if:` and no `continue-on-error:`
//!   but `false`, and its permissions must grant `attestations: write` and
//!   `id-token: write` by name. A signature says the workflow signed the
//!   file; the attestation says which repository, workflow and commit built
//!   it, and a reader is told to check both.
//! - **A job that signs checks what it signs, as a reader would.** It runs
//!   `cosign verify-blob` after its last signature and `gh attestation
//!   verify` after its attestation, each before it publishes and neither in a
//!   step that can be skipped or fail and let the job go on (ledger L-934):
//!   [`verifying`].
//! - **A token stays off a command line.** Any process on the runner can read
//!   another's arguments in `/proc/<pid>/cmdline` while it runs, so a token
//!   is given in a process's environment, on standard input or from a file,
//!   never as an argument: no `bao server -dev -dev-root-token-id`, no
//!   credential header (`X-Vault-Token`, `Authorization:` of any scheme)
//!   passed to a command, no `-token`/`--token`/`--oauth2-bearer` flag, and
//!   no OpenBao command given a token (`bao login "$t"`, `bao token lookup
//!   "$t"`, `token=$t`) (ledger L-1599): [`tokens_on_command_lines`]. It
//!   refuses the forms it lists, not every way a token could reach an
//!   argument.
//! - **A package from npm comes from a committed lock file.** `npm install
//!   pkg@x.y.z` pins one package and resolves the rest of its tree from the
//!   registry on the day, as a `cargo install` without `--locked` would, so
//!   `npm install`, `npm update`, `npm exec` and `npx` are refused, and so is
//!   an `npm ci` that runs its packages' install scripts (no
//!   `--ignore-scripts`): [`npm_installs`].

use std::collections::BTreeSet;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::GateResult;

/// Where workflows and composite actions live, relative to the root.
const GITHUB_DIR: &str = ".github";

/// One `uses:` that is not pinned, and why.
#[derive(Debug, PartialEq, Eq)]
struct Unpinned {
    /// 1-based.
    line: usize,
    /// The reference as written.
    reference: String,
    why: &'static str,
}

/// What one file's `uses:` came to.
#[derive(Debug, Default, PartialEq, Eq)]
struct Scan {
    /// Every `uses:` found.
    uses: usize,
    /// Of those, the ones naming an action in this repository.
    local: usize,
    unpinned: Vec<Unpinned>,
}

/// A deliberately mixed workflow. Lines 13 (a comment) and 14 (`uses:` only
/// inside a string and a comment) hold no action; 5, 10, 12 and 23 are pinned
/// or local; line 20 is an explicit key whose value is on line 21; the rest
/// hold a `uses` the rule must refuse ([`FIXTURE_REFUSES`]) — among them the
/// key quoted either way, spaced from its colon, spelled with an escape, in a
/// flow mapping and in a flow sequence.
const FIXTURE: &str = concat!(
    "jobs:\n",
    "  a:\n",
    "    steps:\n",
    "      - uses: actions/checkout@v4\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "      - uses: \"Swatinem/rust-cache@main\"\n",
    "      - uses: org/repo/sub@11d5960 # v1\n",
    "      - uses: org/repo@11D5960A326750D5838078E36CF38B85AF677262 # v1\n",
    "      - uses: org/repo@11d5960a326750d5838078e36cf38b85af677262\n",
    "      - uses: ./.github/actions/local\n",
    "      - uses: docker://alpine:3.20\n",
    "      - uses: 'docker://alpine@sha256:",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' # 3.20\n",
    "      # - uses: actions/checkout@v3\n",
    "      - run: echo 'uses: nothing@v1'  # uses: x@v1\n",
    "      - { uses: actions/cache@v4, with: { path: x } }\n",
    "      - \"uses\": actions/checkout@v4\n",
    "      - 'uses': actions/checkout@v4\n",
    "      - uses : actions/checkout@v4\n",
    "      - {\"uses\": actions/checkout@v4}\n",
    "      - ? uses\n",
    "        : actions/checkout@v4\n",
    "      - \"\\x75ses\": actions/checkout@v4\n",
    "      - \"uses\": actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "  b:\n",
    "    uses: org/repo/.github/workflows/w.yml@v2\n",
    "  c:\n",
    "    steps: [uses: actions/cache@v4]\n",
);
/// The lines of [`FIXTURE`] the rule must refuse, and nothing else.
const FIXTURE_REFUSES: [usize; 15] = [4, 6, 7, 8, 9, 11, 15, 16, 17, 18, 19, 21, 22, 25, 27];
/// How many `uses` [`FIXTURE`] holds, and how many of those are local.
const FIXTURE_USES: (usize, usize) = (19, 1);

/// The page that lists every tool a workflow installs with `cargo install`,
/// relative to the root, and the heading its table sits under.
const TOOLS_PAGE: &str = "docs/book/src/development/building.md";
const TOOLS_HEADING: &str = "## Tools the workflows install with `cargo install`";

/// Jobs that push with git, and so may keep the token their checkout writes
/// into the clone, as `(workflow, job)`. None does: the release job publishes
/// with `gh` and its token in the environment.
const PUSHING_JOBS: &[(&str, &str)] = &[];

/// The actions that make a build-provenance attestation, lower-cased up to
/// the `@` of their reference.
const ATTEST_ACTIONS: &[&str] = &["actions/attest@", "actions/attest-build-provenance@"];

/// `cargo install` in the shapes a workflow writes it. Lines 6, 7, 12, 15 and
/// 19 pin one version for each crate and build `--locked`, and line 14 is a
/// comment; the rest name a range, a partial version or none, or omit
/// `--locked`, line 10 on a line its `\` continues, line 17 for the second of
/// two crates, and line 18 by one `--version` for two.
const CARGO_FIXTURE: &str = concat!(
    "jobs:\n",
    "  tools:\n",
    "    steps:\n",
    "      - run: cargo install mdbook --version ^0.5 --locked\n",
    "      - run: cargo install mdbook-mermaid --locked\n",
    "      - run: cargo +nightly install cargo-fuzz --locked --version 0.13.2\n",
    "      - run: cargo install cargo-cyclonedx --version=0.5.9 --locked\n",
    "      - run: cargo install cargo-deny --version 0.18.3\n",
    "      - run: |\n",
    "          cargo install --locked \\\n",
    "            cargo-nextest --version ~0.9\n",
    "          cargo install just@1.40.0 --locked\n",
    "          cargo install typos-cli@1 --locked\n",
    "          # cargo install commented-out --version ^1\n",
    "          echo built && cargo install sccache --vers '=0.10.0' --locked && echo ok\n",
    "      - run: cargo install cargo-audit --version '>=0.21' --locked; echo done\n",
    "      - run: cargo install just@1.40.0 typos-cli --locked\n",
    "      - run: cargo install --locked --version 0.5.4 mdbook mdbook-mermaid\n",
    "      - run: cargo install mdbook@0.5.4 mdbook-mermaid@0.17.1 --locked\n",
);
/// The lines of [`CARGO_FIXTURE`] the rule must refuse, and how many
/// `cargo install` commands it holds.
const CARGO_FIXTURE_REFUSES: [usize; 8] = [4, 5, 8, 10, 13, 16, 17, 18];
const CARGO_FIXTURE_INSTALLS: usize = 13;

/// `actions/checkout` with and without its token. Lines 5, 13 and 20 drop it
/// (in a block, in a flow mapping, quoted), line 27 is in a job
/// [`CHECKOUT_FIXTURE_PUSHING`] names, and line 24 is another action; the rest
/// keep it: no `with:`, `persist-credentials: true`, the key under `env:`, the
/// key commented out, and the action named in capitals, which GitHub runs all
/// the same.
const CHECKOUT_FIXTURE: &str = concat!(
    "jobs:\n",
    "  build:\n",
    "    steps:\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "        with:\n",
    "          persist-credentials: false\n",
    "      - name: Check out with history\n",
    "        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "        with:\n",
    "          fetch-depth: 0\n",
    "          persist-credentials: true\n",
    "      - { uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262, with: { persist-credentials: false } }\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "        env:\n",
    "          persist-credentials: false\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "        # with:\n",
    "        #   persist-credentials: false\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "        with:\n",
    "          persist-credentials: \"false\"\n",
    "      - uses: Actions/Checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    "      - uses: actions/cache@11d5960a326750d5838078e36cf38b85af677262 # v4.2.3\n",
    "  publish:\n",
    "    steps:\n",
    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
);
/// The lines of [`CHECKOUT_FIXTURE`] the rule must refuse, how many checkouts
/// it holds, and the job in it that pushes.
const CHECKOUT_FIXTURE_REFUSES: [usize; 5] = [4, 9, 14, 17, 23];
const CHECKOUT_FIXTURE_CHECKOUTS: usize = 9;
const CHECKOUT_FIXTURE_PUSHING: &[&str] = &["publish"];

/// Eleven jobs that sign. `release` attests every asset it signs, after it
/// signs and before it publishes, with the permissions to; each of the others
/// gets one thing wrong: no attestation (line 26), a narrower subject (31), no
/// `attestations: write` (34), an attestation after the publish (49), an
/// asset left out (59), a signature over files no loop names (67), with only
/// the workflow's read permission, no subject path at all (71, 74), an
/// attestation before the signing (82), and an attestation step that may fail
/// (93) or be skipped (103) and the release still publish.
const SIGNING_FIXTURE: &str = concat!(
    "permissions:\n",
    "  contents: read\n",
    "jobs:\n",
    "  release:\n",
    "    permissions:\n",
    "      contents: write\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - name: Sign\n",
    "        run: |\n",
    "          for f in dist/*; do\n",
    "            cosign sign-blob --yes --bundle \"$f.sigstore.json\" \"$f\"\n",
    "          done\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: |\n",
    "            dist/*\n",
    "            !dist/*.sigstore.json\n",
    "      - run: gh release upload \"$TAG\" dist/*\n",
    "  unattested:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob --yes \"$f\"; done\n",
    "  narrower:\n",
    "    permissions: { id-token: write, attestations: write }\n",
    "    steps:\n",
    "      - run: for f in out/*; do cosign sign-blob \"$f\"; done\n",
    "      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2\n",
    "        with:\n",
    "          subject-path: out/*.tar.gz\n",
    "  unpermitted:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: dist/*\n",
    "  late:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n",
    "      - run: gh release upload \"$TAG\" dist/*\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: \"dist/*, !dist/*.sigstore.json\"\n",
    "  leaves-one-out:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - working-directory: dist\n",
    "        run: for f in *; do cosign sign-blob \"$f\"; done\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: dist/*, !dist/*.cdx.json\n",
    "  unlisted:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - run: cosign sign-blob --yes dist/a.tar.gz\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: dist/a.tar.gz\n",
    "  inherits:\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-digest: sha256:0123\n",
    "  early:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: dist/*\n",
    "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n",
    "  may-fail:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n",
    "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        continue-on-error: true\n",
    "        with:\n",
    "          subject-path: dist/*\n",
    "  skipped:\n",
    "    permissions:\n",
    "      id-token: write\n",
    "      attestations: write\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n",
    "      - name: Attest\n",
    "        if: false\n",
    "        uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2\n",
    "        with:\n",
    "          subject-path: dist/*\n",
);
/// The lines of [`SIGNING_FIXTURE`] the rule must refuse, and how many of its
/// jobs sign.
const SIGNING_FIXTURE_REFUSES: [usize; 11] = [26, 31, 34, 49, 59, 67, 71, 74, 82, 93, 103];
const SIGNING_FIXTURE_SIGNERS: usize = 11;

/// A workflow the YAML rule ([`yaml_refusals`]) must refuse in part: lines
/// 7 (an alias where a schedule belongs), 12 (ends in `:`), 14 and 15 (hold
/// `: `), 21 (a key given twice), 24 (indented under a scalar), 27 (a flow
/// collection not closed), 28 (text after a quoted scalar), 29 (a tab) and 35
/// (a quote never closed); the rest are what the workflows write.
const YAML_FIXTURE: &str = concat!(
    "name: fixture\n",
    "on:\n",
    "  push:\n",
    "    branches: [main]\n",
    "  schedule:\n",
    "    - cron: \"17 4 * * *\"\n",
    "    - cron: * * * * *\n",
    "jobs:\n",
    "  test:\n",
    "    runs-on: ubuntu-latest\n",
    "    steps:\n",
    "    - run: cargo test -p engram-server --lib console::\n",
    "    - run: \"cargo test -p engram-server --lib console::\"\n",
    "    - run: cargo test -- process_memory:: --nocapture\n",
    "    - name: a step: with a colon\n",
    "      if: ${{ failure() }}\n",
    "      run: |\n",
    "        echo \"a: b\"\n",
    "        key: value\n",
    "    - run: echo ok # a comment: with a colon\n",
    "      run: echo again\n",
    "  other:\n",
    "    runs-on: ubuntu-latest\n",
    "      timeout-minutes: 5\n",
    "    steps:\n",
    "      - uses: ./.github/actions/local\n",
    "        with: { persist-credentials: false\n",
    "      - run: \"a\" b\n",
    "\tbad: tab\n",
    "      - run: >-\n",
    "          folded text\n",
    "        env:\n",
    "          A: \"\"\n",
    "      - run: 'it''s fine'\n",
    "      - run: 'never closed\n",
    "last: line\n",
);
/// The lines of [`YAML_FIXTURE`] the rule must refuse, and how many it reads
/// as nodes (a block scalar's text, a quoted scalar's continuation and a
/// refused tab are not).
const YAML_FIXTURE_REFUSES: [usize; 10] = [7, 12, 14, 15, 21, 24, 27, 28, 29, 35];
const YAML_FIXTURE_NODES: usize = 31;

/// Four signing jobs for the verification rule ([`verifying`]): `good`
/// checks both, in order; `no-verify` checks neither (line 11, twice);
/// `skippable` checks each in a step that can be skipped (18) or fail and
/// let the job go on (22); `late` checks a signature before it is made (26),
/// an attestation before it exists (28), and a signature after the release
/// is out (31).
const VERIFY_FIXTURE: &str = concat!(
    "jobs:\n",
    "  good:\n",
    "    steps:\n",
    "      - run: for f in dist/*; do cosign sign-blob --yes --bundle \"$f.sigstore.json\" \"$f\"; done\n",
    "      - run: cosign verify-blob a --certificate-identity x\n",
    "      - uses: actions/attest@0123 # v4\n",
    "      - run: gh attestation verify a --repo o/r --cert-identity x\n",
    "      - run: gh release upload v1 dist/*\n",
    "  no-verify:\n",
    "    steps:\n",
    "      - run: cosign sign-blob --yes a\n",
    "      - uses: actions/attest@0123 # v4\n",
    "      - run: gh release upload v1 dist/*\n",
    "  skippable:\n",
    "    steps:\n",
    "      - run: cosign sign-blob --yes a\n",
    "      - name: verify\n",
    "        if: false\n",
    "        run: cosign verify-blob a\n",
    "      - uses: actions/attest@0123 # v4\n",
    "      - name: check\n",
    "        continue-on-error: true\n",
    "        run: gh at verify a --repo o/r --cert-identity x\n",
    "  late:\n",
    "    steps:\n",
    "      - run: cosign verify-blob a\n",
    "      - run: cosign sign-blob --yes a\n",
    "      - run: gh attestation verify a --repo o/r --cert-identity x\n",
    "      - uses: actions/attest@0123 # v4\n",
    "      - run: gh release upload v1 a\n",
    "      - run: cosign verify-blob a\n",
);
/// The lines of [`VERIFY_FIXTURE`] the rule must refuse, and how many of its
/// jobs sign.
const VERIFY_FIXTURE_REFUSES: [usize; 7] = [11, 11, 18, 22, 26, 28, 31];
const VERIFY_FIXTURE_SIGNERS: usize = 4;

/// What puts a token on a command line wherever a command holds it,
/// lower-cased and matched with the command's blanks taken out (so
/// `Authorization:Bearer` and `Authorization: Bearer` are one header), and
/// why each does ([`tokens_on_command_lines`]).
const TOKEN_ARGUMENTS: &[(&str, &str)] = &[
    (
        "-dev-root-token-id",
        "gives the development server its root token as an argument: give it as `BAO_DEV_ROOT_TOKEN_ID` in the \
         server's environment",
    ),
    (
        "x-vault-token",
        "passes a token to a command as a header argument: give the client the token in its environment \
         (`BAO_TOKEN`), or the header from a file (`curl -H @file`)",
    ),
    (
        "authorization:",
        "passes a credential to a command as a header argument, whatever its scheme (`Bearer`, `token`, \
         `Basic`): read the header from a file (`curl -H @file`)",
    ),
];

/// The flags that give a command its token as an argument, lower-cased: as a
/// word of their own (`--token "$T"`) or with their value (`-token=$T`).
/// OpenBao's CLI takes `-token` on every command, and curl takes
/// `--oauth2-bearer`. A flag naming a file (`--token-file`) is another word.
const TOKEN_FLAGS: &[&str] = &["-token", "--token", "--oauth2-bearer"];

/// A workflow's run steps for the token rule ([`tokens_on_command_lines`]).
/// Refused: lines 6 (the development server's root token as a flag), 7 (a
/// token as a header, in capitals), 8 (a bearer token), 12 (a bearer token
/// with no space after the header's colon), 13 (an authorization header of
/// another scheme), 14 (`bao login` given the token), 15 (`bao token lookup`
/// given one, through a variable naming the binary), 16 (a `--token` flag),
/// 17 (a `-token=` flag), 18 (curl's own bearer flag), 19 (`token=` as a
/// `bao write` argument) and 20 (`bao login` given the token on the line a
/// `\` continues it onto). Passed: line 9 gives the server the token in its
/// environment, 10 a header from a file, 11 is a comment, 22 logs in from
/// standard input, 23 looks up the token in the environment, 24 a token by
/// its accessor, 25 reads `token=` from a file, 26 names a token file, and 28
/// sets a job's environment.
const TOKEN_FIXTURE: &str = concat!(
    "jobs:\n",
    "  live:\n",
    "    steps:\n",
    "      - run: |\n",
    "          token=\"ci-$(openssl rand -hex 16)\"\n",
    "          bao server -dev -dev-root-token-id=\"$token\" &\n",
    "          curl -fsS -H \"X-VAULT-TOKEN: $BAO_TOKEN\" \"$BAO_ADDR/v1/sys/health\"\n",
    "          curl --header \"Authorization: Bearer $T\" https://example.invalid\n",
    "          BAO_DEV_ROOT_TOKEN_ID=\"$token\" bao server -dev -dev-no-store-token &\n",
    "          curl -fsS -H @\"$RUNNER_TEMP/header\" \"$BAO_ADDR/v1/sys/health\"\n",
    "          # not `bao server -dev -dev-root-token-id`, which any process reads\n",
    "          curl -fsS -H \"Authorization:Bearer $T\" https://example.invalid\n",
    "          curl -fsS -H \"authorization: token $T\" https://example.invalid\n",
    "          bao login \"$token\"\n",
    "          \"$bao\" token lookup \"$t\"\n",
    "          tool --token \"$T\" https://example.invalid\n",
    "          \"$bao\" status -token=\"$T\"\n",
    "          curl --oauth2-bearer \"$T\" https://example.invalid\n",
    "          bao write auth/token/lookup token=\"$T\"\n",
    "          bao login \\\n",
    "            \"$token\"\n",
    "          bao login - < \"$RUNNER_TEMP/token\"\n",
    "          bao token lookup\n",
    "          bao token lookup -accessor \"$accessor\"\n",
    "          bao write auth/token/lookup token=@\"$RUNNER_TEMP/token\"\n",
    "          tool --token-file \"$RUNNER_TEMP/token\" https://example.invalid\n",
    "        env:\n",
    "          BAO_TOKEN: ${{ secrets.BAO_TOKEN }}\n",
);
/// The lines of [`TOKEN_FIXTURE`] the rule must refuse.
const TOKEN_FIXTURE_REFUSES: [usize; 12] = [6, 7, 8, 12, 13, 14, 15, 16, 17, 18, 19, 20];

/// A workflow's npm commands for the npm rule ([`npm_installs`]). Refused:
/// lines 4 (`npm install`, one package pinned and its dependencies not), 5
/// (`npm i`), 6 (`npx`), 7 (`npm ci` running its packages' install scripts),
/// 8 (`npm update`, after a flag's value), 13 (`npm exec`) and 15 (`npm add`
/// by a path to npm). Passed: line 10 installs from the lock file with the
/// scripts off, 11 (a script named `ci`) and 14 install nothing, and 12 is a
/// comment.
const NPM_FIXTURE: &str = concat!(
    "jobs:\n",
    "  test:\n",
    "    steps:\n",
    "      - run: npm install --prefix \"$driver\" --no-save --ignore-scripts neo4j-driver@6.2.0\n",
    "      - run: npm i neo4j-driver\n",
    "      - run: npx some-tool@1.2.3 --check\n",
    "      - run: npm ci --prefix \"$driver\"\n",
    "      - run: npm --prefix \"$driver\" update\n",
    "      - run: |\n",
    "          npm ci --prefix \"$driver\" --ignore-scripts --no-audit --no-fund\n",
    "          npm run ci\n",
    "          # not `npm install`, which resolves the tree afresh\n",
    "          npm exec -- eslint .\n",
    "          npm --version\n",
    "          \"$RUNNER_TEMP/node/bin/npm\" add left-pad\n",
);
/// The lines of [`NPM_FIXTURE`] the rule must refuse, and how many npm
/// commands in it install.
const NPM_FIXTURE_REFUSES: [usize; 7] = [4, 5, 6, 7, 8, 13, 15];
const NPM_FIXTURE_INSTALLS: usize = 8;

pub(crate) fn gate(root: &Path) -> GateResult {
    gate_with(root, FIXTURE)
}

/// The gate, with the rule proving itself on `fixture` ([`FIXTURE`]) first.
fn gate_with(root: &Path, fixture: &str) -> GateResult {
    let mut findings = Vec::new();

    let canary = scan(fixture);
    let refused: Vec<usize> = canary.unpinned.iter().map(|u| u.line).collect();
    let canary_exact = refused == FIXTURE_REFUSES && (canary.uses, canary.local) == FIXTURE_USES;
    if !canary_exact {
        findings.push(format!(
            "SELF-TEST FAILED: the pinned-actions rule refused lines {refused:?} of {} `uses` \
             ({} local) in its fixture, where it must refuse lines {FIXTURE_REFUSES:?} of {} ({} \
             local). The rule cannot tell a pin from a tag, or no longer finds every spelling of \
             the key, so its verdict on the workflows means nothing",
            canary.uses, canary.local, FIXTURE_USES.0, FIXTURE_USES.1
        ));
    }

    // The three structural rules prove themselves the same way, each on its
    // own fixture.
    let structural = structural_canaries(CARGO_FIXTURE, CHECKOUT_FIXTURE, SIGNING_FIXTURE);
    let structural_exact = structural.is_empty();
    findings.extend(structural);
    let yaml_exact = match yaml_canary(YAML_FIXTURE) {
        Some(wrong) => {
            findings.push(wrong);
            false
        }
        None => true,
    };
    let verify_exact = match verify_canary(VERIFY_FIXTURE) {
        Some(wrong) => {
            findings.push(wrong);
            false
        }
        None => true,
    };
    let token_exact = match token_canary(TOKEN_FIXTURE) {
        Some(wrong) => {
            findings.push(wrong);
            false
        }
        None => true,
    };
    let npm_exact = match npm_canary(NPM_FIXTURE) {
        Some(wrong) => {
            findings.push(wrong);
            false
        }
        None => true,
    };

    let mut files = Vec::new();
    yaml_files(&root.join(GITHUB_DIR), &mut files);
    files.sort();

    let (mut uses, mut local, mut unpinned) = (0usize, 0usize, 0usize);
    let (mut installs, mut loose_installs) = (0usize, 0usize);
    let (mut checkout_count, mut kept_tokens) = (0usize, 0usize);
    let (mut signers, mut unattested) = (0usize, 0usize);
    let (mut yaml_nodes, mut unloadable) = (0usize, 0usize);
    let mut unverified = 0usize;
    let mut tokens_on_lines = 0usize;
    let (mut npm_count, mut npm_loose) = (0usize, 0usize);
    // Every tool a workflow installs at one version: (tool, version) and the
    // place that installs it.
    let mut installed: Vec<(String, String, String)> = Vec::new();
    for f in &files {
        let Ok(text) = fs::read_to_string(f) else {
            findings.push(format!(
                "{}: unreadable — a workflow this gate cannot read is one it cannot clear",
                rel(root, f)
            ));
            continue;
        };
        let name = rel(root, f);
        let (nodes, refused) = yaml_refusals(&text);
        yaml_nodes += nodes;
        unloadable += refused.len();
        findings.extend(refused.into_iter().map(|r| format!("{name}:{}: {}", r.line, r.why)));
        let s = scan(&text);
        uses += s.uses;
        local += s.local;
        unpinned += s.unpinned.len();
        for u in s.unpinned {
            findings.push(format!(
                "{}:{}: `uses: {}` {}",
                name,
                u.line,
                u.reference,
                u.why
            ));
        }

        for i in cargo_installs(&text) {
            installs += 1;
            match install_refusal(&i) {
                Some(why) => {
                    loose_installs += 1;
                    findings.push(format!("{name}:{}: {why}", i.line));
                }
                None => installed.extend(i.versions().into_iter().map(|(krate, version)| {
                    (
                        krate.to_string(),
                        exact_version(version.unwrap_or("")),
                        format!("{name}:{}", i.line),
                    )
                })),
            }
        }

        let (n, kept) = checkouts(&text, &pushing_jobs(&name));
        checkout_count += n;
        kept_tokens += kept.len();
        findings.extend(kept.into_iter().map(|r| format!("{name}:{}: {}", r.line, r.why)));

        let (n, refused) = signing(&text);
        signers += n;
        unattested += refused.len();
        findings.extend(refused.into_iter().map(|r| format!("{name}:{}: {}", r.line, r.why)));

        let (_, refused) = verifying(&text);
        unverified += refused.len();
        findings.extend(refused.into_iter().map(|r| format!("{name}:{}: {}", r.line, r.why)));

        let refused = tokens_on_command_lines(&text);
        tokens_on_lines += refused.len();
        findings.extend(refused.into_iter().map(|r| format!("{name}:{}: {}", r.line, r.why)));

        let (n, refused) = npm_installs(&text);
        npm_count += n;
        npm_loose += refused.len();
        findings.extend(refused.into_iter().map(|r| format!("{name}:{}: {}", r.line, r.why)));
    }

    // The one place the tools' versions are written down, which must say
    // what the workflows install: a version moved in a workflow and not in
    // the table, or the other way about, is a finding.
    let listed = fs::read_to_string(root.join(TOOLS_PAGE)).ok().and_then(|p| tools_listed(&p));
    let tools = match &listed {
        Some(rows) => {
            let in_table: BTreeSet<(&str, &str)> =
                rows.iter().map(|(_, t, v)| (t.as_str(), v.as_str())).collect();
            let in_workflows: BTreeSet<(&str, &str)> =
                installed.iter().map(|(t, v, _)| (t.as_str(), v.as_str())).collect();
            for (tool, version, at) in &installed {
                if !in_table.contains(&(tool.as_str(), version.as_str())) {
                    findings.push(format!(
                        "{at}: installs `{tool}` {version}, which the table under `{TOOLS_HEADING}` \
                         in {TOOLS_PAGE} does not list at that version — the one list of what the \
                         workflows install must say so"
                    ));
                }
            }
            for (line, tool, version) in rows {
                if !in_workflows.contains(&(tool.as_str(), version.as_str())) {
                    findings.push(format!(
                        "{TOOLS_PAGE}:{line}: lists `{tool}` {version}, which no workflow \
                         installs at that version — the table must say what the workflows run"
                    ));
                }
            }
            format!("{} tool(s) listed in {TOOLS_PAGE}", rows.len())
        }
        None if installed.is_empty() => format!("no tools table in {TOOLS_PAGE}, none needed"),
        None => {
            findings.push(format!(
                "{TOOLS_PAGE} has no table under `{TOOLS_HEADING}`, so the versions of the {} \
                 tool(s) the workflows install are written down nowhere a reader looks; Dependabot \
                 does not see a `cargo install`, so nothing else says when one moves",
                installed.len()
            ));
            format!("NO tools table in {TOOLS_PAGE}")
        }
    };

    // The reach floor. A `.github` that moved, or a matcher that stopped
    // matching, reads "0 unpinned" exactly like a tree where every action is
    // pinned.
    if uses == 0 {
        findings.push(format!(
            "SCANNED NOTHING: no `uses:` in {} YAML file(s) under {GITHUB_DIR}/. Either no \
             workflow runs an action, or this gate has stopped matching — and those two print \
             identically unless one of them is made an error",
            files.len()
        ));
    }

    // What the canary did, not how many lines it happened to refuse: the wrong
    // lines, as many of them, would otherwise print exactly like the right ones.
    let canary = if canary_exact {
        format!("canary refused exactly the {} lines it must", FIXTURE_REFUSES.len())
    } else {
        format!("canary WRONG (refused lines {refused:?})")
    };
    let structural = if structural_exact && yaml_exact && verify_exact && token_exact && npm_exact {
        "their canaries refused exactly the lines they must"
    } else {
        "their canaries WRONG"
    };
    GateResult {
        name: "pinned-actions",
        passed: findings.is_empty(),
        scanned: format!(
            "{} YAML file(s) under {GITHUB_DIR}/, {uses} `uses:` ({local} local), {unpinned} not \
             pinned to a commit, {canary}; {installs} `cargo install` ({loose_installs} not one \
             version built --locked), {tools}, {npm_count} npm install(s) ({npm_loose} not `npm ci \
             --ignore-scripts` from a lock file), {checkout_count} checkout(s) ({kept_tokens} keep \
             the job's token), {signers} signing job(s) ({unattested} refusal(s) of their \
             attestation, {unverified} of their checks as a reader would make them), {yaml_nodes} YAML \
             node(s) read ({unloadable} the runner would not load), {tokens_on_lines} token(s) on a command \
             line, {structural}",
            files.len(),
        ),
        findings,
    }
}

/// The structural rules' self-tests: each must refuse exactly its fixture's
/// lines, and count what it holds. A finding for each one that does not.
fn structural_canaries(cargo: &str, checkout: &str, signing_fixture: &str) -> Vec<String> {
    let mut wrong = Vec::new();

    let installs = cargo_installs(cargo);
    let refused: Vec<usize> =
        installs.iter().filter(|i| install_refusal(i).is_some()).map(|i| i.line).collect();
    if refused != CARGO_FIXTURE_REFUSES || installs.len() != CARGO_FIXTURE_INSTALLS {
        wrong.push(format!(
            "SELF-TEST FAILED: the cargo-install rule refused lines {refused:?} of {} \
             `cargo install` in its fixture, where it must refuse lines {CARGO_FIXTURE_REFUSES:?} \
             of {CARGO_FIXTURE_INSTALLS}. It cannot tell one version from a range, or no longer \
             finds every command, so its verdict on the workflows means nothing",
            installs.len()
        ));
    }

    let (n, kept) = checkouts(checkout, CHECKOUT_FIXTURE_PUSHING);
    let refused: Vec<usize> = kept.iter().map(|r| r.line).collect();
    if refused != CHECKOUT_FIXTURE_REFUSES || n != CHECKOUT_FIXTURE_CHECKOUTS {
        wrong.push(format!(
            "SELF-TEST FAILED: the checkout rule refused lines {refused:?} of {n} checkout(s) in \
             its fixture, where it must refuse lines {CHECKOUT_FIXTURE_REFUSES:?} of \
             {CHECKOUT_FIXTURE_CHECKOUTS}. It cannot tell a checkout that drops the job's token \
             from one that keeps it, so its verdict on the workflows means nothing"
        ));
    }

    let (n, refused) = signing(signing_fixture);
    let refused: Vec<usize> = refused.iter().map(|r| r.line).collect();
    if refused != SIGNING_FIXTURE_REFUSES || n != SIGNING_FIXTURE_SIGNERS {
        wrong.push(format!(
            "SELF-TEST FAILED: the attestation rule refused lines {refused:?} of {n} signing \
             job(s) in its fixture, where it must refuse lines {SIGNING_FIXTURE_REFUSES:?} of \
             {SIGNING_FIXTURE_SIGNERS}. It cannot tell a job that attests every asset it signs \
             from one that does not, so its verdict on the workflows means nothing"
        ));
    }
    wrong
}

/// Every `.yml`/`.yaml` beneath `dir`: workflows, composite actions, and
/// anything else a runner might read an action reference from.
fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            yaml_files(&p, out);
        } else if p
            .extension()
            .is_some_and(|x| x == "yml" || x == "yaml")
        {
            out.push(p);
        }
    }
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

/// The rule, over one file's text. Pure, so the gate can run it against its own
/// fixture as well as against the workflows.
fn scan(text: &str) -> Scan {
    let mut s = Scan::default();
    each_uses(text, |line, reference, comment| {
        s.uses += 1;
        match verdict(&reference, comment) {
            Verdict::Local => s.local += 1,
            Verdict::Pinned => {}
            Verdict::Refused(why) => s.unpinned.push(Unpinned {
                line,
                reference,
                why,
            }),
        }
    });
    s
}

/// Every `uses` in one file's text, as `(1-based line, reference)`.
fn uses_in(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    each_uses(text, |line, reference, _| out.push((line, reference)));
    out
}

/// Hands `judge` every `uses` in one file's text: its 1-based line, its
/// reference, and the trailing comment of the line its value is on.
fn each_uses(text: &str, mut judge: impl FnMut(usize, String, &str)) {
    // The line of an explicit `? uses` key whose `:` line is still to come.
    let mut explicit: Option<usize> = None;
    for (i, line) in text.lines().enumerate() {
        let read = read_line(line);
        if let Some(key_line) = explicit {
            let body = line.trim_start();
            // Blank lines and comments may stand between a key and its value.
            if !body.is_empty() && !body.starts_with('#') {
                explicit = None;
                match body
                    .strip_prefix(':')
                    .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
                {
                    Some(rest) => judge(i + 1, value_at(rest), read.comment),
                    // A key with no `:` line: nothing here this gate can read.
                    None => judge(key_line, String::new(), ""),
                }
            }
        }
        for reference in read.values {
            judge(i + 1, reference, read.comment);
        }
        if read.explicit_key {
            explicit = Some(i + 1);
        }
    }
    if let Some(key_line) = explicit {
        judge(key_line, String::new(), "");
    }
}

/// What one line holds, as this gate reads it.
struct Line<'a> {
    /// The value of every key on the line that it was read for (`uses`, from
    /// [`read_line`]), quotes removed.
    values: Vec<String>,
    /// The line ends in an explicit key, `? uses`, whose value is on the next
    /// `:` line.
    explicit_key: bool,
    /// The line's trailing comment.
    comment: &'a str,
    /// The line up to its trailing comment.
    code: &'a str,
}

/// Every `uses` key on one line, and the line's trailing comment.
fn read_line(line: &str) -> Line<'_> {
    read_keys(line, "uses")
}

/// Every `name` key on one line, and the line's trailing comment.
///
/// As YAML reads a line: a quote opens a string only where a scalar starts (an
/// apostrophe in `don't` is a letter), a `#` starts a comment only at the head
/// of the line or after whitespace, and neither counts inside a string. A key
/// starts at the head of the line or of a sequence item, after `{`, `[` or `,`
/// in a flow collection, or after an explicit key's `?` — never inside a word.
/// It is spelled as YAML allows: bare, or in either quote with a double-quoted
/// key's escapes decoded, and with blanks before its colon.
fn read_keys<'a>(line: &'a str, name: &str) -> Line<'a> {
    let mut read = Line {
        values: Vec::new(),
        explicit_key: false,
        comment: "",
        code: line,
    };
    let mut quote: Option<char> = None;
    // The character before this one, and the last one that was not blank.
    let (mut prev, mut last_mark): (Option<char>, Option<char>) = (None, None);
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                chars.next();
            } else if c == q {
                quote = None;
            }
            prev = Some(c);
            last_mark = Some(c);
            continue;
        }
        let after_gap = prev.is_none_or(|p| p.is_whitespace() || matches!(p, '[' | '{' | ','));
        let at_scalar = after_gap
            && last_mark.is_none_or(|m| matches!(m, ':' | '-' | '[' | '{' | ',' | '?'));
        let at_key =
            after_gap && last_mark.is_none_or(|m| matches!(m, '-' | '[' | '{' | ',' | '?'));
        if at_key {
            if let Some((_, rest)) = key_at(&line[i..]).filter(|(key, _)| key == name) {
                let rest = rest.trim_start_matches([' ', '\t']);
                if let Some(value) = rest.strip_prefix(':') {
                    read.values.push(value_at(value));
                } else if last_mark == Some('?') && (rest.is_empty() || rest.starts_with('#')) {
                    read.explicit_key = true;
                }
            }
        }
        match c {
            '\'' | '"' if at_scalar => quote = Some(c),
            '#' if prev.is_none_or(char::is_whitespace) => {
                read.comment = &line[i + 1..];
                read.code = &line[..i];
                return read;
            }
            _ => {}
        }
        prev = Some(c);
        if !c.is_whitespace() {
            last_mark = Some(c);
        }
    }
    read
}

/// The key a line holds from here, as YAML reads it, and the text after it: a
/// quoted key decoded, or a bare one up to a blank, a colon or a flow indicator.
fn key_at(s: &str) -> Option<(String, &str)> {
    if let Some(quoted) = quoted_at(s) {
        return Some(quoted);
    }
    let end = s
        .find(|c: char| c.is_whitespace() || matches!(c, ':' | ',' | '[' | ']' | '{' | '}'))
        .unwrap_or(s.len());
    (end > 0).then(|| (s[..end].to_string(), &s[end..]))
}

/// A quoted scalar starting at `s`, decoded, and the text after its closing
/// quote. `None` if `s` does not start with a quote, or the string does not
/// close on this line.
fn quoted_at(s: &str) -> Option<(String, &str)> {
    let q = s.chars().next().filter(|q| *q == '"' || *q == '\'')?;
    let body = &s[1..];
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if q == '"' => {
                let (_, e) = chars.next()?;
                let digits = match e {
                    'x' => 2,
                    'u' => 4,
                    'U' => 8,
                    '"' | '\\' | '/' => {
                        out.push(e);
                        continue;
                    }
                    // Every other escape stands for a control character, a
                    // blank or a line break, none of which is a letter of a key.
                    _ => {
                        out.push('\0');
                        continue;
                    }
                };
                let hex: String = chars.by_ref().take(digits).map(|(_, h)| h).collect();
                let decoded = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32);
                out.push(decoded.unwrap_or('\0'));
            }
            // `''` is a single-quoted string's one escape: an apostrophe.
            '\'' if q == '\'' && body[i + 1..].starts_with('\'') => {
                out.push('\'');
                chars.next();
            }
            c if c == q => return Some((out, &body[i + 1..])),
            c => out.push(c),
        }
    }
    None
}

/// The scalar a `uses` key holds: quoted, or up to whitespace or the end of a
/// flow-collection entry.
fn value_at(rest: &str) -> String {
    let rest = rest.trim_start();
    if let Some((value, _)) = quoted_at(rest) {
        return value;
    }
    rest.split(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']'))
        .next()
        .unwrap_or("")
        .to_string()
}

enum Verdict {
    Local,
    Pinned,
    Refused(&'static str),
}

fn verdict(reference: &str, comment: &str) -> Verdict {
    // Nothing on the key's line, or a value that only stands for one: YAML
    // would read on (a later line, a block scalar, an anchor, an alias, a
    // tag), and this gate does not.
    if reference.is_empty() || reference.starts_with(['|', '>', '&', '*', '!']) {
        return Verdict::Refused(
            "has a value this gate cannot read on the key's line (none, a later line, a block \
             scalar, an anchor, an alias or a tag) — write the reference itself right after \
             the `uses:` key",
        );
    }
    if reference.starts_with("./") {
        return Verdict::Local;
    }
    if let Some(image) = reference.strip_prefix("docker://") {
        return match image.rsplit_once("@sha256:") {
            Some((_, digest)) if is_lower_hex(digest, 64) => Verdict::Pinned,
            _ => Verdict::Refused(
                "names an image by tag, which its publisher can move — pin it by digest \
                 (`docker://image@sha256:<64 hex>`)",
            ),
        };
    }
    let Some((_, git_ref)) = reference.rsplit_once('@') else {
        return Verdict::Refused(
            "names no ref at all, so it runs the default branch — pin it to a 40-hex commit hash",
        );
    };
    if !is_lower_hex(git_ref, 40) {
        return Verdict::Refused(
            "is pinned to a tag, a branch or a short hash, which its owner can move — pin it to \
             the full 40-hex commit hash, with the version in a trailing comment \
             (`@<hash> # v1.2.3`)",
        );
    }
    if !names_a_version(comment) {
        return Verdict::Refused(
            "is pinned to a hash but names no version in a trailing comment (`@<hash> # v1.2.3`), \
             so neither a reviewer nor Dependabot can tell which release it is",
        );
    }
    Verdict::Pinned
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether a trailing comment's first word is a version: `v4.4.0`, `3.20`.
fn names_a_version(comment: &str) -> bool {
    let word = comment.split_whitespace().next().unwrap_or("");
    let digits = word.strip_prefix('v').unwrap_or(word);
    digits.starts_with(|c: char| c.is_ascii_digit())
}

// ─── The structural rules ───────────────────────────────────────────────────

/// One command or step a structural rule refuses, and why.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    /// 1-based.
    line: usize,
    why: String,
}

/// A line's leading spaces: YAML indents with spaces and nothing else.
fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// A line that neither opens nor closes a block: blank, or only a comment.
fn is_filler(line: &str) -> bool {
    let body = line.trim();
    body.is_empty() || body.starts_with('#')
}

/// A line up to its trailing comment, as [`read_line`] finds the comment.
fn code_of(line: &str) -> &str {
    read_line(line).code
}

/// The key a line opens with, if it is a `key:` line (`jobs:`, `  build:`).
fn key_of(line: &str) -> Option<String> {
    let (key, rest) = key_at(code_of(line).trim_start())?;
    rest.trim_start_matches([' ', '\t']).starts_with(':').then_some(key)
}

/// The whole scalar a `name:` line holds, quotes removed and commas kept,
/// where [`value_at`] stops at a comma as a flow collection would. `None`
/// unless the line opens with that key, as a mapping's line or a sequence
/// item's.
fn scalar_of(line: &str, name: &str) -> Option<String> {
    let body = code_of(line).trim_start();
    let body = body
        .strip_prefix('-')
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map_or(body, str::trim_start);
    let (_, rest) = key_at(body).filter(|(key, _)| key == name)?;
    let value = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?.trim();
    Some(quoted_at(value).map_or_else(|| value.to_string(), |(v, _)| v))
}

/// A word with one pair of matching quotes around it removed.
fn unquote(word: &str) -> String {
    for q in ['"', '\''] {
        if let Some(inner) = word.strip_prefix(q).and_then(|w| w.strip_suffix(q)) {
            return inner.to_string();
        }
    }
    word.to_string()
}

/// A workflow's jobs, block style: each job's id and the 0-based lines
/// `[start, end)` it spans, from its id's line. A workflow written otherwise
/// has no jobs here, and a rule that needs a job then refuses rather than
/// passes.
fn jobs(lines: &[&str]) -> Vec<(String, Range<usize>)> {
    let mut out = Vec::new();
    let Some(head) =
        lines.iter().position(|l| indent(l) == 0 && key_of(l).as_deref() == Some("jobs"))
    else {
        return out;
    };
    let (mut level, mut open, mut end) = (None, None::<(String, usize)>, lines.len());
    for (i, line) in lines.iter().enumerate().skip(head + 1) {
        if is_filler(line) {
            continue;
        }
        let at = indent(line);
        if at == 0 {
            end = i;
            break;
        }
        if at <= *level.get_or_insert(at) {
            if let Some((id, start)) = open.take() {
                out.push((id, start..i));
            }
            open = key_of(line).map(|id| (id, i));
        }
    }
    if let Some((id, start)) = open {
        out.push((id, start..end));
    }
    out
}

/// The 0-based lines `[start, end)` of the step, a sequence item, that holds
/// line `at`: from the `-` that opens it, on that line or on the nearest line
/// above it that is less indented than everything between, to the next line
/// indented no deeper than that `-`. A line in no sequence item is a step of
/// its own, with what is indented beneath it.
fn step_at(lines: &[&str], at: usize) -> Range<usize> {
    let opens = |l: &str| l.trim_start().starts_with('-');
    let mut start = at;
    if !opens(lines[at]) {
        let mut own = indent(lines[at]);
        for k in (0..at).rev() {
            if is_filler(lines[k]) || indent(lines[k]) >= own {
                continue;
            }
            if opens(lines[k]) {
                start = k;
                break;
            }
            own = indent(lines[k]);
        }
    }
    let dash = indent(lines[start]);
    let end = (start + 1..lines.len())
        .find(|&k| !is_filler(lines[k]) && indent(lines[k]) <= dash)
        .unwrap_or(lines.len());
    start..end
}

/// An input a step gives its action under its `with:`, as (0-based line,
/// value): in the block beneath the `with:` key, or in a flow mapping on that
/// key's line. A block scalar's value is its indicator (`|`); its text is the
/// lines beneath.
fn input_of(lines: &[&str], step: Range<usize>, name: &str) -> Option<(usize, String)> {
    for w in step.clone() {
        if read_keys(lines[w], "with").values.is_empty() {
            continue;
        }
        if let Some(v) = read_keys(lines[w], name).values.into_iter().next() {
            return Some((w, v));
        }
        let depth = indent(lines[w]);
        for (k, line) in (w + 1..).zip(&lines[w + 1..step.end]) {
            if is_filler(line) {
                continue;
            }
            if indent(line) <= depth {
                break;
            }
            if let Some(v) = read_keys(line, name).values.into_iter().next() {
                return Some((k, v));
            }
        }
    }
    None
}

/// The jobs of `workflow` (a path relative to the root) that [`PUSHING_JOBS`]
/// lets keep their token.
fn pushing_jobs(workflow: &str) -> Vec<&'static str> {
    PUSHING_JOBS.iter().filter(|(w, _)| *w == workflow).map(|(_, job)| *job).collect()
}

/// Every `actions/checkout` in one file's text that keeps the job's token,
/// unless its job is one of `pushing`, and how many checkouts the file holds.
fn checkouts(text: &str, pushing: &[&str]) -> (usize, Vec<Refusal>) {
    let lines: Vec<&str> = text.lines().collect();
    let jobs = jobs(&lines);
    let (mut count, mut kept) = (0usize, Vec::new());
    for (line, reference) in uses_in(text) {
        // GitHub reads an action's owner and name in any case.
        if !reference.to_ascii_lowercase().starts_with("actions/checkout@") {
            continue;
        }
        count += 1;
        let at = line - 1;
        let job = jobs.iter().find(|(_, span)| span.contains(&at)).map(|(id, _)| id.as_str());
        if job.is_some_and(|id| pushing.contains(&id)) {
            continue;
        }
        let why = match input_of(&lines, step_at(&lines, at), "persist-credentials") {
            Some((_, v)) if v.eq_ignore_ascii_case("false") => continue,
            Some((_, v)) => format!(
                "`actions/checkout` sets `persist-credentials: {v}`, so the job's token stays in \
                 the clone's git configuration, where every later step can read it. No job here \
                 pushes with git: set it to `false`, or name a job that does push in \
                 PUSHING_JOBS (xtask/src/pinned_actions.rs)"
            ),
            None => "`actions/checkout` keeps the job's token in the clone's git configuration \
                     unless told not to, and every later step (a build script, a test, a tool \
                     just installed) can read it there. No job here pushes with git: give it \
                     `with: persist-credentials: false`, or name a job that does push in \
                     PUSHING_JOBS (xtask/src/pinned_actions.rs)"
                .to_string(),
        };
        kept.push(Refusal { line, why });
    }
    (count, kept)
}

/// One `cargo install` a workflow runs.
#[derive(Debug, PartialEq, Eq)]
struct Install {
    /// 1-based: the line the command starts on.
    line: usize,
    /// Every crate it installs, as named, each with the version its own
    /// `crate@version` names, as written, if it names one.
    crates: Vec<(String, Option<String>)>,
    /// The version `--version` names, as written, if it is given.
    version: Option<String>,
    /// Whether it builds from the tool's own lock file.
    locked: bool,
}

impl Install {
    /// Each crate with the version it is installed at, as written: its own
    /// `crate@version`, or `--version` when it is the only crate named. One
    /// `--version` beside several crates names none of them a version here,
    /// and [`install_refusal`] refuses it.
    fn versions(&self) -> Vec<(&str, Option<&str>)> {
        let shared = self.version.as_deref().filter(|_| self.crates.len() == 1);
        self.crates
            .iter()
            .map(|(krate, own)| (krate.as_str(), own.as_deref().or(shared)))
            .collect()
    }
}

/// Every `cargo install` in one file's text, `cargo +<toolchain> install`
/// included, outside a comment, with a command that a `\` continues read
/// whole. Over-collects: the words in a string (`echo "cargo install x"`) are
/// read as a command too, which is a findable line.
fn cargo_installs(text: &str) -> Vec<Install> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let mut command = code_of(lines[i]).trim_end().to_string();
        while command.ends_with('\\') && i + 1 < lines.len() {
            command.pop();
            i += 1;
            command.push(' ');
            command.push_str(code_of(lines[i]).trim_end());
        }
        i += 1;
        out.extend(installs_in(&command, start + 1));
    }
    out
}

/// The `cargo install` commands in one shell command line.
fn installs_in(command: &str, line: usize) -> Vec<Install> {
    let tokens: Vec<&str> = command.split_whitespace().collect();
    // `cargo`, however it is reached: `$(cargo`, `"cargo`, `~/.cargo/bin/cargo`.
    let is_cargo = |t: &str| {
        let t = t.trim_start_matches(['$', '(', '"', '\'', '`']);
        t == "cargo" || t.ends_with("/cargo")
    };
    let mut out = Vec::new();
    let mut t = 0;
    while t < tokens.len() {
        if !is_cargo(tokens[t]) {
            t += 1;
            continue;
        }
        // A toolchain (`+nightly`) or a global flag may stand before the
        // subcommand.
        let mut u = t + 1;
        while u < tokens.len() && tokens[u].starts_with(['+', '-']) {
            u += 1;
        }
        if tokens.get(u) != Some(&"install") {
            t += 1;
            continue;
        }
        // Its arguments, to the end of this command.
        let mut args = Vec::new();
        let mut v = u + 1;
        while v < tokens.len() {
            let tok = tokens[v];
            v += 1;
            if matches!(tok, ";" | "&&" | "||" | "|" | "&") {
                break;
            }
            if let Some(last) = tok.strip_suffix(';') {
                args.push(last);
                break;
            }
            args.push(tok);
        }
        out.push(install_of(&args, line));
        t = v;
    }
    out
}

/// What one `cargo install`'s arguments name.
fn install_of(args: &[&str], line: usize) -> Install {
    // The flags of `cargo install` that take a value, so that the value is
    // not read as the crate's name.
    const TAKES_A_VALUE: &[&str] = &[
        "--git", "--branch", "--tag", "--rev", "--path", "--root", "--index", "--registry",
        "--features", "-F", "--target", "--target-dir", "--profile", "--bin", "--example",
        "--jobs", "-j", "--config", "-Z", "--color", "--message-format",
    ];
    let mut install = Install {
        line,
        crates: Vec::new(),
        version: None,
        locked: false,
    };
    let mut a = 0;
    while a < args.len() {
        let arg = unquote(args[a]);
        if arg == "--locked" {
            install.locked = true;
        } else if let Some(v) = arg.strip_prefix("--version=").or_else(|| arg.strip_prefix("--vers=")) {
            install.version = Some(unquote(v));
        } else if arg == "--version" || arg == "--vers" {
            install.version = args.get(a + 1).map(|v| unquote(v));
            a += 1;
        } else if TAKES_A_VALUE.contains(&arg.as_str()) {
            a += 1;
        } else if !arg.starts_with('-') {
            // Every word that is not a flag is a crate: `cargo install a b@1.2.3`
            // installs both.
            install.crates.push(match arg.split_once('@') {
                Some((krate, version)) => (krate.to_string(), Some(version.to_string())),
                None => (arg, None),
            });
        }
        a += 1;
    }
    install
}

/// Why a `cargo install` is refused, if it is: it must name one version for
/// each crate it installs and build `--locked`.
fn install_refusal(install: &Install) -> Option<String> {
    let mut wrong = Vec::new();
    let several = install.crates.len() > 1;
    if install.crates.is_empty() {
        wrong.push("names no crate this gate can read, and so no version of one".to_string());
    }
    if several && install.version.is_some() {
        wrong.push(format!(
            "gives one `--version` for {} crates: name each crate's own version as \
             `crate@x.y.z`",
            install.crates.len()
        ));
    }
    for (krate, own) in &install.crates {
        if own.is_some() && install.version.is_some() {
            wrong.push(format!(
                "names `{krate}`'s version twice, as `@` and by `--version`: give it once"
            ));
        }
    }
    // Which crate a fault is about, when the command names more than one.
    let of = |krate: &str| if several { format!(" for `{krate}`") } else { String::new() };
    for (krate, version) in install.versions() {
        match version {
            // One `--version` for several crates is refused above, and names
            // none of them a version of its own.
            None if several && install.version.is_some() => {}
            None => wrong.push(format!(
                "names no version{}, so it installs whatever crates.io serves newest on the day \
                 the job runs",
                of(krate)
            )),
            Some(v) if !is_exact_version(v) => wrong.push(format!(
                "names `{v}`{}, which is not one version: cargo installs the newest release it \
                 admits on the day the job runs",
                of(krate)
            )),
            Some(_) => {}
        }
    }
    if !install.locked {
        wrong.push(
            "omits `--locked`, so the tool's own dependencies are resolved afresh on the day the \
             job runs rather than from its lock file"
                .to_string(),
        );
    }
    (!wrong.is_empty()).then(|| {
        let crates: Vec<&str> = install.crates.iter().map(|(krate, _)| krate.as_str()).collect();
        format!(
            "`cargo install {}` {}. Dependabot cannot see a `cargo install`: pin it as \
             `--version <x.y.z> --locked` (or `crate@x.y.z`, one for each crate), and list it \
             under `{TOOLS_HEADING}` in {TOOLS_PAGE}",
            crates.join(" "),
            wrong.join(", and ")
        )
    })
}

/// One release, `x.y.z` or `=x.y.z`, with an optional pre-release and build:
/// what `cargo install --version` installs exactly, and never a range.
fn is_exact_version(v: &str) -> bool {
    let v = v.strip_prefix('=').unwrap_or(v);
    let core = v.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && v[core.len()..].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// A version as the tools table writes it: without cargo's `=`.
fn exact_version(v: &str) -> String {
    v.strip_prefix('=').unwrap_or(v).to_string()
}

/// The rows of the table under [`TOOLS_HEADING`]: each row's 1-based line,
/// tool and version, from its first two cells' code spans. `None` when the
/// heading is gone.
fn tools_listed(page: &str) -> Option<Vec<(usize, String, String)>> {
    let mut lines = page.lines().enumerate().skip_while(|(_, l)| l.trim_end() != TOOLS_HEADING);
    lines.next()?;
    let code_span = |cell: Option<&&str>| {
        let cell = cell?;
        cell.strip_prefix('`')?.strip_suffix('`').map(str::to_string)
    };
    let mut rows = Vec::new();
    for (i, line) in lines {
        if line.starts_with("# ") || line.starts_with("## ") {
            break;
        }
        let Some(row) = line.trim().strip_prefix('|') else {
            continue;
        };
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        if let (Some(tool), Some(version)) = (code_span(cells.first()), code_span(cells.get(1))) {
            rows.push((i + 1, tool, version));
        }
    }
    Some(rows)
}

/// Every job in one file's text that signs with cosign and does not attest
/// every asset it signs, and how many jobs sign.
fn signing(text: &str) -> (usize, Vec<Refusal>) {
    let lines: Vec<&str> = text.lines().collect();
    let jobs = jobs(&lines);
    let uses = uses_in(text);
    let signs: Vec<usize> =
        (0..lines.len()).filter(|&i| code_of(lines[i]).contains("cosign sign-blob")).collect();
    let mut refused = Vec::new();
    for &s in &signs {
        if !jobs.iter().any(|(_, span)| span.contains(&s)) {
            refused.push(Refusal {
                line: s + 1,
                why: "signs outside any job this gate can read, so it cannot tell whether what \
                      is signed is attested — write the workflow's jobs in block style"
                    .into(),
            });
        }
    }
    let mut signers = 0;
    for (id, span) in &jobs {
        let mine: Vec<usize> = signs.iter().copied().filter(|s| span.contains(s)).collect();
        if !mine.is_empty() {
            signers += 1;
            refused.extend(attests_what_it_signs(&lines, &uses, id, span.clone(), &mine));
        }
    }
    refused.sort_by_key(|r| r.line);
    (signers, refused)
}

/// What job `id`, spanning `span` and signing on lines `signs` (0-based), gets
/// wrong about attesting what it signs.
fn attests_what_it_signs(
    lines: &[&str],
    uses: &[(usize, String)],
    id: &str,
    span: Range<usize>,
    signs: &[usize],
) -> Vec<Refusal> {
    let mut refused = Vec::new();

    // What it signs: the glob of the loop each signature is made in.
    let mut signed = Vec::new();
    for &s in signs {
        match signed_glob(lines, s) {
            Some(globs) => signed.extend(globs),
            None => refused.push(Refusal {
                line: s + 1,
                why: format!(
                    "job `{id}` signs files this gate cannot list: sign in a `for f in <glob>; \
                     do` loop, so the attestation can be held to the same glob"
                ),
            }),
        }
    }

    let attests: Vec<usize> = uses
        .iter()
        .filter(|(line, reference)| {
            let reference = reference.to_ascii_lowercase();
            span.contains(&(line - 1)) && ATTEST_ACTIONS.iter().any(|a| reference.starts_with(a))
        })
        .map(|(line, _)| line - 1)
        .collect();
    let Some(&first) = attests.first() else {
        refused.push(Refusal {
            line: signs[0] + 1,
            why: format!(
                "job `{id}` signs the release's assets and no step of it attests their build \
                 provenance: run `actions/attest`, pinned by hash, over the files it signs, so a \
                 reader can check which repository, workflow and commit built each one"
            ),
        });
        return refused;
    };

    let publishes = span.clone().find(|&k| {
        let code = code_of(lines[k]);
        code.contains("gh release upload") || code.contains("gh release create")
    });
    // `signs` is never empty: a job is held to this rule because it signs.
    let last_sign = signs.iter().copied().max().unwrap_or(0);
    let (mut covered, mut every_subject_read) = (BTreeSet::new(), true);
    for &a in &attests {
        // The `subject-path` glob is expanded when the step runs, so an
        // attestation made before the last signature leaves out whatever was
        // written or signed after it, and nothing else would say so.
        if a < last_sign {
            refused.push(Refusal {
                line: a + 1,
                why: format!(
                    "job `{id}` attests before line {} signs, and its `subject-path` is read when \
                     the attestation runs, so a file written or signed after it (the SBOM, say) \
                     is signed and never attested: attest after the job's last signature, \
                     before it publishes",
                    last_sign + 1
                ),
            });
        }
        for (k, key) in may_skip_or_fail(lines, step_at(lines, a)) {
            refused.push(Refusal {
                line: k + 1,
                why: format!(
                    "job `{id}`'s attestation step has {key}, so the job can go on to publish \
                     the release with no attestation of what it signed: attest unconditionally, \
                     and let a failed attestation fail the job"
                ),
            });
        }
        match input_of(lines, step_at(lines, a), "subject-path") {
            None => {
                every_subject_read = false;
                refused.push(Refusal {
                    line: a + 1,
                    why: format!(
                        "job `{id}` attests with no `subject-path`, so this gate cannot tell \
                         which files the attestation covers (`subject-digest` and \
                         `subject-checksums` name files it cannot see): give the signing \
                         loop's glob as its `subject-path`"
                    ),
                });
            }
            Some((k, value)) => {
                for entry in subject_entries(lines, k, &value) {
                    match entry.strip_prefix('!') {
                        Some(left_out) if !left_out.ends_with(".sigstore.json") => {
                            refused.push(Refusal {
                                line: a + 1,
                                why: format!(
                                    "job `{id}`'s attestation leaves out `{left_out}`, which is \
                                     not a signature bundle: every asset it signs must be \
                                     attested, and only the `*.sigstore.json` bundles may be \
                                     left out"
                                ),
                            });
                        }
                        Some(_) => {}
                        None => {
                            covered.insert(entry);
                        }
                    }
                }
            }
        }
        if let Some(p) = publishes.filter(|&p| p < a) {
            refused.push(Refusal {
                line: a + 1,
                why: format!(
                    "job `{id}` attests after line {} publishes the release, so an asset is \
                     published before its attestation exists, and stays published if the \
                     attestation fails: attest before publishing",
                    p + 1
                ),
            });
        }
    }
    if every_subject_read {
        for glob in signed.iter().filter(|g| !covered.contains(*g)) {
            refused.push(Refusal {
                line: first + 1,
                why: format!(
                    "job `{id}` signs `{glob}`, and no attestation's `subject-path` names it: \
                     give `{glob}` itself, leaving out only the `*.sigstore.json` bundles, so \
                     every asset that is signed is attested"
                ),
            });
        }
    }

    // A job's own permissions replace the workflow's whole.
    let grants = job_permissions(lines, span.clone())
        .or_else(|| permissions_at(lines, 0..lines.len(), 0))
        .unwrap_or_default();
    let grants_write = |scope: &str| grants.iter().any(|(s, access)| s == scope && access == "write");
    if !(grants_write("attestations") && grants_write("id-token")) {
        refused.push(Refusal {
            line: span.start + 1,
            why: format!(
                "job `{id}` signs and attests, but its permissions do not grant \
                 `attestations: write` and `id-token: write` by name: without the first the \
                 attestation cannot be stored, without the second it cannot be signed"
            ),
        });
    }
    refused
}

/// The keys of the step spanning `step` that let it be skipped, or fail and
/// its job go on, as (0-based line, the key as it reads): any `if:`, and a
/// `continue-on-error:` that is not `false`. A key of either name anywhere in
/// the step counts, its inputs included: the scan over-collects rather than
/// passes a step that may not run.
fn may_skip_or_fail(lines: &[&str], step: Range<usize>) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for k in step {
        if !read_keys(lines[k], "if").values.is_empty() {
            found.push((k, "an `if:` of its own".to_string()));
        }
        if let Some(value) = read_keys(lines[k], "continue-on-error").values.into_iter().next() {
            // The whole scalar where the key opens the line (`${{ true }}`),
            // which a flow mapping's value stops short of.
            let value = scalar_of(lines[k], "continue-on-error").unwrap_or(value);
            if !value.eq_ignore_ascii_case("false") {
                found.push((k, format!("`continue-on-error: {value}`")));
            }
        }
    }
    found
}

/// The files a `cosign sign-blob` on line `s` (0-based) signs: the words of
/// the nearest `for … in …` loop its step opens before it, beneath the step's
/// `working-directory`. `None` when no loop names them.
fn signed_glob(lines: &[&str], s: usize) -> Option<Vec<String>> {
    let step = step_at(lines, s);
    let words = (step.start..=s).rev().find_map(|k| loop_words(code_of(lines[k])))?;
    let dir = step.clone().find_map(|k| scalar_of(lines[k], "working-directory"));
    Some(
        words
            .into_iter()
            .map(|w| match &dir {
                Some(d) => normal_path(&format!("{}/{w}", d.trim_end_matches('/'))),
                None => normal_path(&w),
            })
            .collect(),
    )
}

/// The words a shell `for <name> in <words>; do` loop on one line runs over.
fn loop_words(code: &str) -> Option<Vec<String>> {
    let tokens: Vec<&str> = code.split_whitespace().collect();
    let f = tokens.windows(3).position(|w| w[0] == "for" && w[2] == "in")?;
    let mut words = Vec::new();
    for t in &tokens[f + 3..] {
        if *t == "do" || *t == ";" {
            break;
        }
        if let Some(last) = t.strip_suffix(';') {
            if !last.is_empty() {
                words.push(last.to_string());
            }
            break;
        }
        words.push(t.to_string());
    }
    (!words.is_empty()).then_some(words)
}

/// A path without a leading `./`, so `./dist/*` and `dist/*` compare equal.
fn normal_path(p: &str) -> String {
    p.strip_prefix("./").unwrap_or(p).to_string()
}

/// The patterns a `subject-path` on line `k` (0-based) names, separated by
/// commas or lines: on the line itself, or in the block scalar beneath it.
fn subject_entries(lines: &[&str], k: usize, value: &str) -> Vec<String> {
    let text = if value.starts_with(['|', '>']) {
        let depth = indent(lines[k]);
        lines[k + 1..]
            .iter()
            .take_while(|l| l.trim().is_empty() || indent(l) > depth)
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        scalar_of(lines[k], "subject-path").unwrap_or_else(|| value.to_string())
    };
    text.split([',', '\n'])
        .map(|e| normal_path(&unquote(e.trim())))
        .filter(|e| !e.is_empty())
        .collect()
}

/// What a job's own `permissions:` grants, or `None` if it has none: the key
/// one level beneath the job's id.
fn job_permissions(lines: &[&str], span: Range<usize>) -> Option<Vec<(String, String)>> {
    let body = span.start + 1..span.end;
    let depth = body.clone().find(|&k| !is_filler(lines[k])).map(|k| indent(lines[k]))?;
    permissions_at(lines, body, depth)
}

/// The grants of the `permissions:` key at indentation `depth` within
/// `range`, as (scope, access) pairs: from a flow mapping on its line or the
/// block beneath it. One word (`write-all`) names no scope and grants none
/// here. `None` if there is no such key.
fn permissions_at(
    lines: &[&str],
    range: Range<usize>,
    depth: usize,
) -> Option<Vec<(String, String)>> {
    let p = range.clone().find(|&k| {
        !is_filler(lines[k])
            && indent(lines[k]) == depth
            && key_of(lines[k]).as_deref() == Some("permissions")
    })?;
    let pairs = |text: &str| -> Vec<(String, String)> {
        text.split(',')
            .filter_map(|grant| grant.split_once(':'))
            .map(|(scope, access)| (unquote(scope.trim()), unquote(access.trim())))
            .collect()
    };
    let inline = code_of(lines[p]).split_once(':').map_or("", |(_, v)| v).trim();
    if !inline.is_empty() {
        return Some(pairs(inline.trim_start_matches('{').trim_end_matches('}')));
    }
    let mut grants = Vec::new();
    for line in &lines[p + 1..range.end] {
        if is_filler(line) {
            continue;
        }
        if indent(line) <= depth {
            break;
        }
        grants.extend(pairs(code_of(line)));
    }
    Some(grants)
}


/// Every job that signs with cosign and does not check what it signs as a
/// reader would, and how many jobs sign (the owner's decision, 2026-10-17,
/// item 44; ledger L-934).
///
/// A reader is told to run two commands on every asset (`SECURITY.md`, the
/// book's security page): the signature's, `cosign verify-blob`, and the
/// attestation's, `gh attestation verify`. A job that signs runs both the same
/// way before anything is published: the signature's after its last
/// signature, the attestation's after its attestation, each before the job
/// publishes, and neither in a step with an `if:` or a `continue-on-error:`
/// but `false`, which would let the release go out unchecked. Missing, early,
/// late or skippable, each is refused by its line.
fn verifying(text: &str) -> (usize, Vec<Refusal>) {
    let lines: Vec<&str> = text.lines().collect();
    let uses = uses_in(text);
    let at = |k: usize, needles: &[&str]| needles.iter().any(|n| code_of(lines[k]).contains(n));
    let mut refused = Vec::new();
    let mut signers = 0;
    for (id, span) in jobs(&lines) {
        let signs: Vec<usize> = span.clone().filter(|&k| at(k, &["cosign sign-blob"])).collect();
        let (Some(&first_sign), Some(&last_sign)) = (signs.first(), signs.last()) else {
            continue;
        };
        signers += 1;
        let attests: Vec<usize> = uses
            .iter()
            .filter(|(line, reference)| {
                let reference = reference.to_ascii_lowercase();
                span.contains(&(line - 1)) && ATTEST_ACTIONS.iter().any(|a| reference.starts_with(a))
            })
            .map(|(line, _)| line - 1)
            .collect();
        let publishes = span.clone().find(|&k| at(k, &["gh release upload", "gh release create"]));
        for (command, needles, after, what) in [
            ("cosign verify-blob", &["cosign verify-blob"][..], Some(last_sign), "its last signature"),
            (
                "gh attestation verify",
                &["gh attestation verify", "gh at verify"][..],
                attests.first().copied(),
                "its attestation",
            ),
        ] {
            let checks: Vec<usize> = span.clone().filter(|&k| at(k, needles)).collect();
            if checks.is_empty() {
                refused.push(Refusal {
                    line: first_sign + 1,
                    why: format!(
                        "job `{id}` signs the release's assets and never runs `{command}` on them, the \
                         command a reader is told to run: run it on every asset, as the reader would, \
                         before the job publishes"
                    ),
                });
                continue;
            }
            for k in checks {
                if after.is_none_or(|a| k < a) {
                    refused.push(Refusal {
                        line: k + 1,
                        why: format!(
                            "job `{id}` runs `{command}` before {what}, so it checks nothing the release \
                             publishes: run it after"
                        ),
                    });
                } else if let Some(p) = publishes.filter(|&p| p < k) {
                    refused.push(Refusal {
                        line: k + 1,
                        why: format!(
                            "job `{id}` runs `{command}` after line {} publishes the release, so an asset \
                             that fails it is already out: check before publishing",
                            p + 1
                        ),
                    });
                }
                for (key_line, key) in may_skip_or_fail(&lines, step_at(&lines, k)) {
                    refused.push(Refusal {
                        line: key_line + 1,
                        why: format!(
                            "job `{id}`'s `{command}` step has {key}, so the release can go out with it \
                             unrun or failed: run it unconditionally, and let a failure fail the job"
                        ),
                    });
                }
            }
        }
    }
    refused.sort_by_key(|r| r.line);
    (signers, refused)
}

// ─── A token stays off a command line ───────────────────────────────────────

/// Every command of `text` (comments aside, a command that a `\` continues
/// read whole and refused by its first line) that puts a token on a command
/// line, which any process on the runner can read in `/proc/<pid>/cmdline`
/// while the command runs (ledger L-1599): the throwaway OpenBao's root token
/// was once a flag of `bao server -dev`. Refused: a header or flag of
/// [`TOKEN_ARGUMENTS`] anywhere in the command, a flag of [`TOKEN_FLAGS`],
/// and an OpenBao (or Vault) command given a token as an argument
/// ([`bao_token_argument`]). A token given in a process's environment, on
/// standard input, by its accessor, or read from a file is not on its
/// command line. The rule reads those forms and no others: it is a list of
/// the ways a token reaches an argument, not a proof that none does.
fn tokens_on_command_lines(text: &str) -> Vec<Refusal> {
    let refusal = |what: &str, why: &str| {
        format!("`{what}` puts a token on a command line, which any process on the runner can read: it {why}")
    };
    commands(text)
        .into_iter()
        .filter_map(|(line, command)| {
            let squashed: String = command.to_ascii_lowercase().split_whitespace().collect();
            if let Some((needle, why)) = TOKEN_ARGUMENTS.iter().find(|(needle, _)| squashed.contains(needle)) {
                return Some(Refusal { line, why: refusal(needle, why) });
            }
            let words: Vec<&str> = command.split_whitespace().collect();
            let flag = words.iter().map(|w| unquote(w).to_ascii_lowercase()).find(|w| {
                TOKEN_FLAGS.iter().any(|f| w == f || w.strip_prefix(f).is_some_and(|v| v.starts_with('=')))
            });
            if let Some(flag) = flag {
                let flag = flag.split('=').next().unwrap_or_default().to_string();
                return Some(Refusal {
                    line,
                    why: refusal(
                        &flag,
                        "gives a command its token as a flag: give it in the command's environment (`BAO_TOKEN`), \
                         or from a file",
                    ),
                });
            }
            (0..words.len())
                .filter(|&k| matches!(program(words[k]).as_str(), "bao" | "vault"))
                .find_map(|k| bao_token_argument(&arguments(&words[k + 1..])))
                .map(|(what, why)| Refusal { line, why: refusal(&what, why) })
        })
        .collect()
}

/// What an OpenBao (or Vault) command given `args` puts on its command line,
/// and why it is refused: `token=` as an argument (`bao write
/// auth/token/lookup token=$T`) unless read from a file (`token=@file`) or
/// standard input (`token=-`); `bao login` given any argument but `-`, which
/// is the token or a credential; and `bao token lookup`, `renew` or `revoke`
/// given a token rather than an accessor (`-accessor`).
fn bao_token_argument(args: &[String]) -> Option<(String, &'static str)> {
    let given = args.iter().any(|a| {
        a.to_ascii_lowercase()
            .strip_prefix("token=")
            .is_some_and(|v| !v.starts_with('@') && v != "-")
    });
    if given {
        return Some((
            "token=".into(),
            "gives an OpenBao command a token as an argument: read it from a file (`token=@file`) or standard \
             input (`token=-`)",
        ));
    }
    let positional: Vec<&str> = args.iter().map(String::as_str).filter(|a| !a.starts_with('-')).collect();
    match positional.as_slice() {
        ["login", _, ..] => Some((
            "bao login".into(),
            "gives `bao login` the token, or a credential, as an argument: give the token in `BAO_TOKEN`, or on \
             standard input (`bao login -`)",
        )),
        ["token", "lookup" | "renew" | "revoke", _, ..]
            if !args.iter().any(|a| a.trim_start_matches('-').split('=').next() == Some("accessor")) =>
        {
            Some((
                format!("bao token {}", positional[1]),
                "gives `bao token` a token as an argument: name none, for the token in `BAO_TOKEN`, or give its \
                 accessor (`-accessor`)",
            ))
        }
        _ => None,
    }
}

/// Every command of one file's text, comments aside, each with the 1-based
/// line it starts on: a command that a `\` continues is read whole, as the
/// shell reads it.
fn commands(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let mut command = code_of(lines[i]).trim_end().to_string();
        while command.ends_with('\\') && i + 1 < lines.len() {
            command.pop();
            i += 1;
            command.push(' ');
            command.push_str(code_of(lines[i]).trim_end());
        }
        i += 1;
        out.push((start + 1, command));
    }
    out
}

/// The program a shell word runs, however it is reached: `bao`, `"$bao"`,
/// `${bao}`, `$(npm`, `"$RUNNER_TEMP/node/bin/npm"` — its last path component,
/// with quotes, `$`, braces and parentheses taken off.
fn program(word: &str) -> String {
    let word = word
        .trim_start_matches(['$', '(', '{', '"', '\'', '`'])
        .trim_end_matches(['"', '\'', '}', ')', '`', ';']);
    word.rsplit('/').next().unwrap_or(word).to_string()
}

/// The arguments of the command whose words follow its program, quotes
/// taken off each: to the end of the command (`;`, `&&`, `||`, `|`, `&`, a
/// closing `)`) or its first redirection (`<`, `>`, `2>&1`).
fn arguments(words: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for w in words {
        let redirect = w.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&').starts_with(['<', '>']);
        if matches!(*w, ";" | "&&" | "||" | "|" | "&" | ")") || redirect {
            break;
        }
        if let Some(last) = w.strip_suffix(';').or_else(|| w.strip_suffix(')')) {
            if !last.is_empty() {
                out.push(unquote(last));
            }
            break;
        }
        out.push(unquote(w));
    }
    out
}

// ─── A package from npm comes from a committed lock file ────────────────────

/// The npm subcommands that install from a lock file and nothing else, in
/// every spelling npm takes.
const NPM_FROM_A_LOCK_FILE: &[&str] = &["ci", "clean-install", "ic", "install-clean", "isntall-clean", "cit", "install-ci-test"];
/// The npm subcommands that resolve a package, or its dependencies, from the
/// registry on the day they run, in every spelling npm takes.
const NPM_RESOLVING: &[&str] = &[
    "install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "update",
    "up", "upgrade", "udpate", "exec", "x", "install-test", "it", "link", "ln",
];

/// Every npm command in one file's text that installs a package (`npx`
/// included), and those of them refused: one that resolves from the
/// registry rather than a committed lock file (`npm install`, `npm update`,
/// `npm exec`, `npx`), and an `npm ci` that runs its packages' install
/// scripts. A `cargo install` without `--locked` is refused for the same
/// reason ([`install_refusal`]): a pinned top-level package whose own
/// dependencies are resolved afresh on the day is not one program.
fn npm_installs(text: &str) -> (usize, Vec<Refusal>) {
    let mut installs = 0;
    let mut refused = Vec::new();
    for (line, command) in commands(text) {
        let words: Vec<&str> = command.split_whitespace().collect();
        for k in 0..words.len() {
            let why = match program(words[k]).as_str() {
                "npx" => {
                    installs += 1;
                    Some(
                        "`npx` fetches a package that is not installed at whatever version the registry serves on \
                         the day the job runs: install it with `npm ci --ignore-scripts` from a committed lock file, \
                         and run it from `node_modules/.bin`"
                            .to_string(),
                    )
                }
                "npm" => {
                    let args = arguments(&words[k + 1..]);
                    match npm_subcommand(&args).filter(|v| NPM_FROM_A_LOCK_FILE.contains(v) || NPM_RESOLVING.contains(v)) {
                        Some(verb) if NPM_RESOLVING.contains(&verb) => {
                            installs += 1;
                            Some(format!(
                                "`npm {verb}` resolves its packages' dependencies afresh from whatever the registry \
                                 serves on the day the job runs, whatever version it names at the top: install from \
                                 a committed lock file with `npm ci --ignore-scripts`"
                            ))
                        }
                        Some(verb) => {
                            installs += 1;
                            (!args.iter().any(|a| a == "--ignore-scripts" || a == "--ignore-scripts=true")).then(|| {
                                format!(
                                    "`npm {verb}` without `--ignore-scripts` runs its packages' install scripts in \
                                     the job: install from the lock file with them off"
                                )
                            })
                        }
                        None => None,
                    }
                }
                _ => None,
            };
            if let Some(why) = why {
                refused.push(Refusal { line, why });
            }
        }
    }
    (installs, refused)
}

/// The subcommand of an npm command whose arguments are `args`: its first
/// word that is neither a flag nor the value of a global flag that takes
/// one (`npm --prefix "$d" ci`), so `npm run ci` runs a script named `ci`
/// and installs nothing.
fn npm_subcommand(args: &[String]) -> Option<&str> {
    const TAKES_A_VALUE: &[&str] =
        &["--prefix", "-C", "--registry", "--cache", "--userconfig", "--globalconfig", "--workspace", "-w", "--loglevel", "--location"];
    let mut a = 0;
    while a < args.len() {
        let arg = args[a].as_str();
        if TAKES_A_VALUE.contains(&arg) {
            a += 2;
        } else if arg.starts_with('-') {
            a += 1;
        } else {
            return Some(arg);
        }
    }
    None
}

/// The token rule's self-test: it must refuse exactly
/// [`TOKEN_FIXTURE_REFUSES`] of [`TOKEN_FIXTURE`]; `Some` says what it got
/// wrong.
fn token_canary(fixture: &str) -> Option<String> {
    let lines: Vec<usize> = tokens_on_command_lines(fixture).iter().map(|r| r.line).collect();
    (lines != TOKEN_FIXTURE_REFUSES).then(|| {
        format!(
            "SELF-TEST FAILED: the token rule refused lines {lines:?} of its fixture, where it must refuse lines \
             {TOKEN_FIXTURE_REFUSES:?}. It cannot tell a token on a command line from one in a process's \
             environment, so its verdict on the workflows means nothing"
        )
    })
}

/// The npm rule's self-test: it must refuse exactly [`NPM_FIXTURE_REFUSES`]
/// of [`NPM_FIXTURE`] and count [`NPM_FIXTURE_INSTALLS`] installs; `Some`
/// says what it got wrong.
fn npm_canary(fixture: &str) -> Option<String> {
    let (installs, refused) = npm_installs(fixture);
    let lines: Vec<usize> = refused.iter().map(|r| r.line).collect();
    (lines != NPM_FIXTURE_REFUSES || installs != NPM_FIXTURE_INSTALLS).then(|| {
        format!(
            "SELF-TEST FAILED: the npm rule refused lines {lines:?} of {installs} npm install(s) in its fixture, \
             where it must refuse lines {NPM_FIXTURE_REFUSES:?} of {NPM_FIXTURE_INSTALLS}. It cannot tell an \
             install from a committed lock file from one the registry resolves on the day, so its verdict on \
             the workflows means nothing"
        )
    })
}

/// The verification rule's self-test: it must refuse exactly
/// [`VERIFY_FIXTURE_REFUSES`] of [`VERIFY_FIXTURE`] and count
/// [`VERIFY_FIXTURE_SIGNERS`] signing jobs; `Some` says what it got wrong.
fn verify_canary(fixture: &str) -> Option<String> {
    let (signers, refused) = verifying(fixture);
    let lines: Vec<usize> = refused.iter().map(|r| r.line).collect();
    (lines != VERIFY_FIXTURE_REFUSES || signers != VERIFY_FIXTURE_SIGNERS).then(|| {
        format!(
            "SELF-TEST FAILED: the verification rule refused lines {lines:?} of {signers} signing job(s) in \
             its fixture, where it must refuse lines {VERIFY_FIXTURE_REFUSES:?} of {VERIFY_FIXTURE_SIGNERS}. \
             It cannot tell a job that checks what it signs from one that does not, so its verdict on the \
             workflows means nothing"
        )
    })
}

/// The YAML rule's self-test: it must refuse exactly [`YAML_FIXTURE_REFUSES`]
/// of [`YAML_FIXTURE`] and read [`YAML_FIXTURE_NODES`] nodes; `Some` says
/// what it got wrong.
fn yaml_canary(fixture: &str) -> Option<String> {
    let (nodes, refused) = yaml_refusals(fixture);
    let lines: Vec<usize> = refused.iter().map(|r| r.line).collect();
    (lines != YAML_FIXTURE_REFUSES || nodes != YAML_FIXTURE_NODES).then(|| {
        format!(
            "SELF-TEST FAILED: the YAML rule refused lines {lines:?} of {nodes} node(s) in its fixture, \
             where it must refuse lines {YAML_FIXTURE_REFUSES:?} of {YAML_FIXTURE_NODES}. It cannot tell a \
             workflow the runner loads from one it refuses, so its verdict on the workflows means nothing"
        )
    })
}

// ─── Every workflow is YAML the runner loads ────────────────────────────────

/// A workflow that does not parse never runs: GitHub refuses the file and
/// every job in it with it, and no gate that reads it line by line, as the
/// rules above do, notices. An unquoted `run: cargo test --lib console::` did
/// that once (ledger L-1232): a plain scalar may not hold `: ` or end in `:`,
/// which YAML reads as a mapping inside the value.
///
/// xtask takes no dependencies, so this is not a YAML parser. It reads the
/// block style the workflows are written in, and refuses by name what that
/// style does not take and what it cannot read: a tab in an indentation, a
/// key or a sequence item where no mapping or sequence is open, a key given
/// twice in one mapping, a plain scalar holding `: `, ending in `:` or
/// beginning with an indicator YAML reserves (`*` an alias, `&` an anchor,
/// `!` a tag, `@`, `` ` ``, `%`, `,`), a quoted scalar never closed or
/// followed by more than a comment, a flow collection (`[main]`) not closed
/// on its line, and a plain scalar continued onto another line or an
/// explicit key (`? `), neither of which the workflows use. A block scalar's
/// lines (`run: |`) are its text, read as nothing else. Fail closed: a file
/// this reader cannot read is refused, and is rewritten in the style it can.
fn yaml_refusals(text: &str) -> (usize, Vec<Refusal>) {
    /// One open block: a mapping or a sequence at its indentation, with the
    /// keys a mapping has been given.
    struct Block {
        indent: usize,
        seq: bool,
        keys: BTreeSet<String>,
    }
    let mut refused = Vec::new();
    let mut refuse = |line: usize, why: String| refused.push(Refusal { line, why });
    let mut stack: Vec<Block> = Vec::new();
    // The indentation of a key or an item whose value is the block below it,
    // and whether the next node is the document's first, which opens it.
    let mut opener: Option<usize> = None;
    let mut root = true;
    // A block scalar's parent indentation, while its lines are read.
    let mut block_scalar: Option<usize> = None;
    // A quoted scalar that runs on: its quote and the line it opened on.
    let mut quoted: Option<(char, usize)> = None;
    let mut read = 0usize;
    for (k, raw) in text.lines().enumerate() {
        let n = k + 1;
        let line = raw.trim_end_matches('\r');
        if let Some(parent) = block_scalar {
            if line.trim().is_empty() || indent(line) > parent {
                continue;
            }
            block_scalar = None;
        }
        if let Some((q, opened)) = quoted {
            if let Some(end) = close_quote(line, 0, q) {
                quoted = None;
                if !rest_is_comment(&line[end..]) {
                    refuse(n, format!("text after the quoted scalar opened on line {opened}: only a comment may follow it"));
                }
            }
            continue;
        }
        let lead = &line[..line.len() - line.trim_start().len()];
        if lead.contains('\t') {
            refuse(n, "a tab in the indentation, which YAML refuses: indent with spaces".into());
            continue;
        }
        let content = line.trim_start();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if indent(line) == 0 && (content == "---" || content.starts_with("--- ")) {
            stack.clear();
            opener = None;
            root = true;
            continue;
        }
        read += 1;
        let at = indent(line);
        // An item or a key whose value is the block below takes a more
        // indented line, or a sequence at its own indentation (`steps:` then
        // `- uses:` beneath it).
        let opened = opener.take();
        let is_item = content == "-" || content.starts_with("- ");
        let deeper = std::mem::take(&mut root) || opened.is_some_and(|o| at > o || (is_item && at == o));
        // The blocks this line closes: every one more indented, and a
        // sequence at its own indentation when it is not an item of it.
        while stack.last().is_some_and(|b| b.indent > at || (b.seq && b.indent == at && !is_item)) {
            stack.pop();
        }
        // The node this line holds: past each `- ` of a sequence item, at
        // the column it begins.
        let (mut node, mut col) = (content, at);
        if is_item {
            let continues = stack.last().is_some_and(|b| b.seq && b.indent == at);
            if !deeper && !continues {
                refuse(n, "a sequence item where no sequence is open at its indentation: the lines above do not take one".into());
                continue;
            }
            if deeper {
                stack.push(Block { indent: at, seq: true, keys: BTreeSet::new() });
            }
            node = content[1..].trim_start();
            col = at + (content.len() - node.len());
            if node.is_empty() || node.starts_with('#') {
                opener = Some(at);
                continue;
            }
            if node.starts_with("- ") || node == "-" {
                refuse(n, "a sequence item that opens another on its line, which this reader does not take: put the inner item on a line of its own".into());
                continue;
            }
        }
        if node.starts_with("? ") || node == "?" {
            refuse(n, "an explicit key (`? `), which the workflows do not use and this reader does not take".into());
            continue;
        }
        let Some((key, value_at)) = yaml_key(node) else {
            if is_item {
                check_value(node, n, &mut quoted, &mut block_scalar, at, &mut refuse);
            } else {
                refuse(n, "a line that is neither a key, a sequence item nor a block scalar's text: a plain scalar continued from the line above, which this reader does not take — write it on one line, or as a block scalar (`|`)".into());
            }
            continue;
        };
        // The mapping this key belongs to: the one open at its column, or a
        // new one where an item or a key opened a block.
        let same = stack.last().is_some_and(|b| !b.seq && b.indent == col);
        if !same {
            if !(is_item || deeper) {
                refuse(n, format!("the key `{key}` is indented where no mapping is open: the lines above do not take it at this indentation"));
                continue;
            }
            stack.push(Block { indent: col, seq: false, keys: BTreeSet::new() });
        }
        if let Some(block) = stack.last_mut() {
            if !block.keys.insert(key.clone()) {
                refuse(n, format!("the key `{key}` is given twice in one mapping, which the runner refuses"));
            }
        }
        let value = node[value_at..].trim_start();
        if value.is_empty() || value.starts_with('#') {
            opener = Some(col);
            continue;
        }
        check_value(value, n, &mut quoted, &mut block_scalar, col, &mut refuse);
    }
    if let Some((_, opened)) = quoted {
        refused.push(Refusal { line: opened, why: "a quoted scalar never closed: the rest of the file is read as its text".into() });
    }
    (read, refused)
}

/// A key at the start of `node` and where its value begins: a plain key up
/// to its `: ` (or a `:` ending the line), or a quoted one and its `:`.
fn yaml_key(node: &str) -> Option<(String, usize)> {
    if let Some(q @ ('"' | '\'')) = node.chars().next() {
        let end = close_quote(node, 1, q)?;
        let after = node[end..].trim_start();
        let gap = node.len() - end - after.len();
        return after
            .strip_prefix(':')
            .filter(|r| r.is_empty() || r.starts_with(' '))
            .map(|_| (node[1..end - 1].to_string(), end + gap + 1));
    }
    let colon = node.match_indices(':').map(|(i, _)| i).find(|&i| {
        node[i + 1..].is_empty() || node[i + 1..].starts_with(' ')
    })?;
    let key = node[..colon].trim_end();
    // A `#` after a blank opens a comment, so a colon past it is not a key's.
    if key.is_empty() || key.contains(" #") || key.starts_with(['[', '{', '&', '*', '!', '|', '>', '%', '@', '`']) {
        return None;
    }
    Some((key.to_string(), colon + 1))
}

/// Holds one value written on its key's or its item's line to the rules of
/// [`yaml_refusals`], and opens a block scalar or a quoted scalar that runs
/// on.
fn check_value(
    value: &str,
    n: usize,
    quoted: &mut Option<(char, usize)>,
    block_scalar: &mut Option<usize>,
    parent: usize,
    refuse: &mut impl FnMut(usize, String),
) {
    match value.chars().next() {
        Some(q @ ('"' | '\'')) => match close_quote(value, 1, q) {
            Some(end) if rest_is_comment(&value[end..]) => {}
            Some(_) => refuse(n, "text after a quoted scalar: only a comment may follow it".into()),
            None => *quoted = Some((q, n)),
        },
        Some('|' | '>') => {
            let header = value[1..].split(" #").next().unwrap_or("").trim_end();
            if header.chars().all(|c| matches!(c, '+' | '-' | '1'..='9')) && header.len() <= 2 {
                *block_scalar = Some(parent);
            } else {
                refuse(n, format!("`{value}` is not a block scalar's header (`|`, `>`, with `-`, `+` or an indentation)"));
            }
        }
        Some('[' | '{') => {
            if let Some(why) = flow_fault(value) {
                refuse(n, why);
            }
        }
        Some(c @ ('*' | '&' | '!' | '@' | '`' | '%' | ',')) => refuse(
            n,
            format!(
                "a plain scalar beginning with `{c}`, which YAML reads as {}: quote it",
                match c {
                    '*' => "an alias",
                    '&' => "an anchor",
                    '!' => "a tag",
                    _ => "an indicator it reserves",
                }
            ),
        ),
        Some('-' | '?' | ':') if value.len() == 1 || value[1..].starts_with(' ') => {
            refuse(n, format!("`{value}` begins with an indicator YAML reads as structure here: quote it"));
        }
        _ => {
            let plain = strip_comment(value).trim_end();
            if plain.ends_with(':') || plain.contains(": ") {
                refuse(
                    n,
                    format!(
                        "the plain scalar `{plain}` holds `: ` or ends in `:`, which YAML reads as a mapping \
                         inside the value and refuses, so the runner would not load the workflow: quote it"
                    ),
                );
            }
        }
    }
}

/// Where the quoted scalar whose `q` opens at `from - 1` in `s` closes (the
/// byte after its closing quote), or `None` when it runs past the line. A
/// double-quoted scalar's `\` escapes the next character; a single-quoted
/// one writes its quote twice.
fn close_quote(s: &str, from: usize, q: char) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = from;
    while i < b.len() {
        match b[i] {
            b'\\' if q == '"' => i += 2,
            c if c == q as u8 => {
                if q == '\'' && b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                } else {
                    return Some(i + 1);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Whether what follows a closed scalar is blank or a comment.
fn rest_is_comment(rest: &str) -> bool {
    let t = rest.trim_start();
    t.is_empty() || (t.starts_with('#') && rest.len() > t.len())
}

/// A plain scalar without its comment: from a `#` after a blank.
fn strip_comment(value: &str) -> &str {
    value.find(" #").map_or(value, |i| &value[..i])
}

/// Why a flow collection written on one line is not one, if it is not: its
/// brackets and quotes unbalanced, or text after it.
fn flow_fault(value: &str) -> Option<String> {
    let b = value.as_bytes();
    let mut depth: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'') => match close_quote(value, i + 1, q as char) {
                Some(end) => {
                    i = end;
                    continue;
                }
                None => return Some("a quoted scalar in a flow collection, never closed on its line".into()),
            },
            b'[' => depth.push(b']'),
            b'{' => depth.push(b'}'),
            c @ (b']' | b'}') => {
                if depth.pop() != Some(c) {
                    return Some(format!("`{value}`: its brackets do not match"));
                }
                if depth.is_empty() {
                    return (!rest_is_comment(&value[i + 1..]))
                        .then(|| format!("`{value}`: text after the flow collection, where only a comment may follow"));
                }
            }
            _ => {}
        }
        i += 1;
    }
    Some(format!(
        "`{value}`: a flow collection not closed on its line, which this reader does not take — close it, or write it as a block"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINNED: &str = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262";

    #[test]
    fn a_tag_a_branch_or_a_short_hash_is_refused_and_a_full_hash_with_its_version_passes() {
        let text = format!(
            "steps:\n\
             \x20 - uses: actions/checkout@v4\n\
             \x20 - uses: actions/checkout@main\n\
             \x20 - uses: actions/checkout@11d5960\n\
             \x20 - uses: {PINNED} # v4.4.0\n"
        );
        let s = scan(&text);
        assert_eq!(s.uses, 4);
        let refused: Vec<_> = s.unpinned.iter().map(|u| (u.line, u.reference.as_str())).collect();
        assert_eq!(
            refused,
            vec![
                (2, "actions/checkout@v4"),
                (3, "actions/checkout@main"),
                (4, "actions/checkout@11d5960"),
            ]
        );
    }

    #[test]
    fn a_hash_with_no_version_beside_it_is_refused() {
        let s = scan(&format!("- uses: {PINNED}\n- uses: {PINNED} # not a version\n"));
        assert_eq!(s.unpinned.iter().map(|u| u.line).collect::<Vec<_>>(), vec![1, 2]);
        assert!(s.unpinned[0].why.contains("names no version"), "{:?}", s.unpinned[0]);
    }

    #[test]
    fn a_commented_out_or_quoted_uses_is_not_an_action() {
        let s = scan("# - uses: actions/checkout@v4\n- run: echo \"uses: x@v1\" # uses: y@v1\n");
        assert_eq!(s, Scan::default());
    }

    /// The runner reads each of these as the key `uses`, so each is an action
    /// that runs, and a gate that skipped them would pass an unpinned one.
    #[test]
    fn a_quoted_or_spaced_uses_key_is_still_an_action() {
        let s = scan(
            "- \"uses\": a/b@v4\n\
             - 'uses': a/b@v4\n\
             - uses : a/b@v4\n\
             - uses\t: a/b@v4\n\
             - {\"uses\": a/b@v4}\n\
             - { 'uses' : a/b@v4, with: {} }\n\
             steps: [uses: a/b@v4]\n\
             \x20 \"uses\": a/b@v4\n",
        );
        assert_eq!(s.uses, 8, "{s:?}");
        assert_eq!(
            s.unpinned.iter().map(|u| u.line).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(s.unpinned.iter().all(|u| u.reference == "a/b@v4"), "{s:?}");
        let pinned = scan(&format!("- \"uses\": {PINNED} # v4.4.0\n- 'uses' : '{PINNED}' # v4.4.0\n"));
        assert_eq!((pinned.uses, pinned.unpinned.len()), (2, 0), "{pinned:?}");
    }

    /// A double-quoted key may spell any letter as an escape; it is still the
    /// key the runner reads.
    #[test]
    fn a_uses_key_spelled_with_escapes_is_still_an_action() {
        let s = scan(
            "- \"\\x75ses\": a/b@v4\n\
             - \"u\\u0073es\": a/b@v4\n\
             - \"use\\U00000073\": a/b@v4\n",
        );
        assert_eq!(s.unpinned.iter().map(|u| u.line).collect::<Vec<_>>(), vec![1, 2, 3], "{s:?}");
    }

    /// YAML's explicit key puts the key and its value on separate lines.
    #[test]
    fn an_explicit_uses_key_is_still_an_action() {
        let s = scan(
            "- ? uses\n\
             \x20 : a/b@v4\n\
             - ? 'uses'  # the key\n\
             \n\
             \x20 # a comment between\n\
             \x20 : a/b@v4\n\
             - { ? uses : a/b@v4 }\n",
        );
        assert_eq!(s.unpinned.iter().map(|u| u.line).collect::<Vec<_>>(), vec![2, 6, 7], "{s:?}");
        assert!(s.unpinned.iter().all(|u| u.reference == "a/b@v4"), "{s:?}");
        let pinned = scan(&format!("- ? uses\n  : {PINNED} # v4.4.0\n"));
        assert_eq!((pinned.uses, pinned.unpinned.len()), (1, 0), "{pinned:?}");
    }

    /// A `uses:` whose value is not on its own line — an explicit key with no
    /// `:` line after it, a value on the next line, a block scalar — is one
    /// this gate cannot read, so it is refused rather than passed.
    #[test]
    fn a_uses_whose_value_this_gate_cannot_read_is_refused() {
        let s = scan("- ? uses\n- run: x\n- uses:\n    a/b@v4\n- ? uses\n");
        assert_eq!(s.unpinned.iter().map(|u| u.line).collect::<Vec<_>>(), vec![1, 3, 5], "{s:?}");
        assert!(s.unpinned.iter().all(|u| u.why.contains("cannot read")), "{s:?}");
    }

    #[test]
    fn a_key_that_only_resembles_uses_is_not_an_action() {
        let s = scan(
            "- \"user\": a/b@v4\n\
             - usesx: a/b@v4\n\
             - 'uses x': a/b@v4\n\
             - \"uses\\n\": a/b@v4\n\
             - name: \"uses\"\n\
             - run: echo \"uses\": a/b@v4\n",
        );
        assert_eq!(s, Scan::default());
    }

    #[test]
    fn a_reusable_workflow_and_a_flow_mapping_are_held_to_the_same_rule() {
        let s = scan(
            "jobs:\n  call:\n    uses: org/repo/.github/workflows/w.yml@v2\n\
             steps: [ { uses: actions/cache@v4, with: {} } ]\n",
        );
        assert_eq!(s.unpinned.iter().map(|u| u.line).collect::<Vec<_>>(), vec![3, 4]);
        assert_eq!(s.unpinned[1].reference, "actions/cache@v4");
    }

    #[test]
    fn a_tree_whose_every_action_is_pinned_passes_its_own_self_test() {
        // The gate's self-test must be satisfied by the rule as written, or the
        // gate fails on every tree — including one where every action is pinned.
        let dir = std::env::temp_dir()
            .join(format!("engram-pinned-actions-{}", std::process::id()));
        let wf = dir.join(".github").join("workflows");
        fs::create_dir_all(&wf).unwrap();
        // The checkout drops the job's token, as every checkout here must.
        fs::write(
            wf.join("ci.yml"),
            format!("steps:\n  - uses: {PINNED} # v4.4.0\n    with:\n      persist-credentials: false\n"),
        )
        .unwrap();
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(r.passed, "{:?}", r.findings);
        assert!(r.scanned.contains("1 `uses:`"), "{}", r.scanned);
        assert!(r.scanned.contains("canary refused exactly"), "{}", r.scanned);
    }

    /// A release job checks what it signs as a reader would, with both of the
    /// reader's commands (the owner's decision, 2026-10-17, item 44; ledger
    /// L-934): `cosign verify-blob` after its last signature and `gh
    /// attestation verify` after its attestation, each before it publishes,
    /// and neither a step that can be skipped or fail and let the job go on.
    /// A job with neither, with one able to be skipped, or with one run
    /// before what it checks exists or after the release is out, is refused
    /// by its line; the release workflow passes.
    #[test]
    fn a_release_job_that_does_not_verify_what_it_signs_is_refused() {
        let (jobs, refused) = verifying(VERIFY_FIXTURE);
        assert_eq!(jobs, VERIFY_FIXTURE_SIGNERS);
        assert_eq!(refused.iter().map(|r| r.line).collect::<Vec<_>>(), VERIFY_FIXTURE_REFUSES, "{refused:#?}");
        let release = fs::read_to_string(crate::repo_root().join(".github/workflows/release.yml")).unwrap();
        assert_eq!(verifying(&release), (1, vec![]));
        // Its verify steps taken out, the release workflow is refused.
        let unverified: String = release
            .lines()
            .filter(|l| !l.contains("cosign verify-blob") && !l.contains("gh attestation verify"))
            .map(|l| format!("{l}\n"))
            .collect();
        let (_, refused) = verifying(&unverified);
        assert_eq!(refused.len(), 2, "{refused:#?}");
    }

    /// A workflow GitHub would not load: an unquoted `run: cargo test --lib
    /// console::` is a plain scalar ending in `:`, which YAML refuses, so the
    /// runner refuses the file and every job in it (ledger L-1232). The rules
    /// above read it line by line and passed it. The gate refuses it by its
    /// line, and passes it quoted.
    #[test]
    fn a_workflow_the_runner_cannot_load_is_refused() {
        let workflow = format!(
            "name: unit\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      \
             - uses: {PINNED} # v4.4.0\n        with:\n          persist-credentials: false\n      \
             - run: cargo test -p engram-server --lib console::\n"
        );
        let dir = tree("yaml-unloadable", &workflow, None);
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(!r.passed, "a workflow YAML refuses passed the gate: {}", r.scanned);
        assert!(
            r.findings
                .iter()
                .any(|f| f.starts_with(".github/workflows/docs.yml:10:") && f.contains("holds `: ` or ends in `:`")),
            "{:?}",
            r.findings
        );
        let quoted = workflow.replace(
            "run: cargo test -p engram-server --lib console::",
            "run: \"cargo test -p engram-server --lib console::\"",
        );
        let dir = tree("yaml-quoted", &quoted, None);
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(r.passed, "{:?}", r.findings);
    }

    /// A token on a command line can be read by any process on the runner, in
    /// `/proc/<pid>/cmdline`, for as long as its process runs (ledger
    /// L-1599): the throwaway OpenBao's root token was a flag of `bao server
    /// -dev`, and a token passed to `curl` as a header is the same. Each is
    /// refused by its line; the token in the server's environment and a
    /// header read from a file pass.
    #[test]
    fn a_token_on_a_command_line_is_refused() {
        let workflow = format!(
            "name: unit\non: [push]\njobs:\n  live:\n    runs-on: ubuntu-latest\n    steps:\n      \
             - uses: {PINNED} # v4.4.0\n        with:\n          persist-credentials: false\n      \
             - run: |\n          \
             bao server -dev -dev-root-token-id=\"$token\" &\n          \
             curl -fsS -H \"X-Vault-Token: $BAO_TOKEN\" https://127.0.0.1:8200/v1/sys/health\n          \
             BAO_DEV_ROOT_TOKEN_ID=\"$token\" bao server -dev -dev-no-store-token &\n          \
             curl -fsS -H @\"$RUNNER_TEMP/header\" https://127.0.0.1:8200/v1/sys/health\n"
        );
        let dir = tree("token-argument", &workflow, None);
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        for line in [11, 12] {
            assert!(
                r.findings.iter().any(|f| f.starts_with(&format!(".github/workflows/docs.yml:{line}:"))
                    && f.contains("command line")),
                "a token on the command line of line {line} passed: {:?}",
                r.findings
            );
        }
        for line in [13, 14] {
            assert!(
                !r.findings.iter().any(|f| f.starts_with(&format!(".github/workflows/docs.yml:{line}:"))),
                "line {line} keeps its token off the command line: {:?}",
                r.findings
            );
        }
    }

    /// The token rule refuses every form of a token on a command line its
    /// fixture holds, not only the three it was written for: a rule that
    /// matched `-dev-root-token-id`, `X-Vault-Token` and `Authorization:
    /// Bearer` passed `bao login "$token"`, the OpenBao CLI's usual login,
    /// `bao token lookup "$t"`, an authorization header of another scheme or
    /// with no space after its colon, and a `--token` flag, each of which
    /// leaves the token in `/proc/<pid>/cmdline`. The token in the
    /// environment, on standard input, in a file or by its accessor passes.
    #[test]
    fn every_form_of_a_token_on_a_command_line_in_the_fixture_is_refused() {
        assert_eq!(token_canary(TOKEN_FIXTURE), None);
    }

    /// A package from npm is installed from a committed lock file, by `npm
    /// ci`, with its install scripts off: `npm install neo4j-driver@6.2.0`
    /// pins one package and resolves the rest of its tree afresh from the
    /// registry on the day the job runs, and `npx` fetches whatever the
    /// registry serves, as a `cargo install` without `--locked` would.
    #[test]
    fn an_npm_install_no_lock_file_pins_is_refused() {
        assert_eq!(npm_canary(NPM_FIXTURE), None);
        let workflow = format!(
            "name: unit\non: [push]\njobs:\n  live:\n    runs-on: ubuntu-latest\n    steps:\n      \
             - uses: {PINNED} # v4.4.0\n        with:\n          persist-credentials: false\n      \
             - run: |\n          \
             npm install --prefix \"$driver\" --no-save --ignore-scripts neo4j-driver@6.2.0\n          \
             npm ci --prefix \"$driver\" --ignore-scripts --no-audit --no-fund\n"
        );
        let dir = tree("npm-install", &workflow, None);
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            r.findings.iter().any(|f| f.starts_with(".github/workflows/docs.yml:11:") && f.contains("lock file")),
            "an `npm install` that no lock file pins passed: {:?}",
            r.findings
        );
        assert!(
            !r.findings.iter().any(|f| f.starts_with(".github/workflows/docs.yml:12:")),
            "`npm ci --ignore-scripts` installs from its lock file: {:?}",
            r.findings
        );
        assert!(r.scanned.contains("2 npm install(s) (1 not `npm ci --ignore-scripts`"), "{}", r.scanned);
    }

    /// The summary line says whether the canary refused the RIGHT lines, not
    /// merely how many: a rule that refuses the wrong ones fails, and says so
    /// beside the verdict.
    #[test]
    fn a_canary_that_refuses_the_wrong_lines_says_so_on_its_summary_line() {
        // One blank line on top moves every refusal down by one: as many
        // refused, none of them the right line.
        let shifted = format!("\n{FIXTURE}");
        let r = gate_with(Path::new("this-directory-does-not-exist"), &shifted);
        assert!(!r.passed);
        assert!(r.findings.iter().any(|f| f.starts_with("SELF-TEST FAILED")), "{:?}", r.findings);
        assert!(r.scanned.contains("canary WRONG"), "{}", r.scanned);
    }

    /// The same for the structural rules: each fixture moved down a line
    /// fails its own self-test, by name.
    #[test]
    fn a_structural_canary_that_refuses_the_wrong_lines_says_so() {
        assert!(structural_canaries(CARGO_FIXTURE, CHECKOUT_FIXTURE, SIGNING_FIXTURE).is_empty());
        let wrong = structural_canaries(
            &format!("\n{CARGO_FIXTURE}"),
            &format!("\n{CHECKOUT_FIXTURE}"),
            &format!("\n{SIGNING_FIXTURE}"),
        );
        assert_eq!(wrong.len(), 3, "{wrong:#?}");
        for rule in ["cargo-install rule", "checkout rule", "attestation rule"] {
            assert!(
                wrong.iter().any(|f| f.starts_with("SELF-TEST FAILED") && f.contains(rule)),
                "{rule}: {wrong:#?}"
            );
        }
    }

    /// A temporary tree holding one workflow, and optionally the tools page.
    fn tree(name: &str, workflow: &str, tools_page: Option<&str>) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("engram-pinned-actions-{name}-{}", std::process::id()));
        let wf = dir.join(GITHUB_DIR).join("workflows");
        fs::create_dir_all(&wf).unwrap();
        fs::write(wf.join("docs.yml"), workflow).unwrap();
        if let Some(page) = tools_page {
            let path = dir.join(TOOLS_PAGE);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, page).unwrap();
        }
        dir
    }

    /// A tools table naming `mdbook` at `version`.
    fn tools_page(version: &str) -> String {
        format!(
            "# Building\n\n{TOOLS_HEADING}\n\n| tool | version |\n|---|---|\n| `mdbook` | \
             `{version}` |\n\n## Next\n"
        )
    }

    /// A workflow that checks out without its token and installs `install`.
    fn installing(install: &str) -> String {
        format!(
            "jobs:\n  build:\n    steps:\n      - uses: {PINNED} # v4.4.0\n        with:\n          \
             persist-credentials: false\n      - run: {install}\n"
        )
    }

    #[test]
    fn an_unversioned_cargo_install_in_a_workflow_is_refused() {
        let installs = cargo_installs(
            "steps:\n\
             \x20 - run: cargo install mdbook --locked\n\
             \x20 - run: cargo +nightly install cargo-fuzz --locked\n\
             \x20 - run: cargo install cargo-cyclonedx --locked --version 0.5.9\n",
        );
        let refused: Vec<(usize, String)> = installs
            .iter()
            .filter_map(|i| install_refusal(i).map(|why| (i.line, why)))
            .collect();
        assert_eq!(refused.iter().map(|(l, _)| *l).collect::<Vec<_>>(), vec![2, 3], "{refused:?}");
        assert!(refused.iter().all(|(_, why)| why.contains("names no version")), "{refused:?}");

        // And through the gate, which names the file and the line.
        let dir = tree(
            "unversioned",
            &installing("cargo install mdbook --locked"),
            Some(&tools_page("0.5.4")),
        );
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(!r.passed);
        assert!(
            r.findings.iter().any(|f| f.starts_with(".github/workflows/docs.yml:7: `cargo install \
                 mdbook` names no version")),
            "{:#?}",
            r.findings
        );
    }

    #[test]
    fn a_caret_versioned_cargo_install_is_refused() {
        for range in ["^0.5", "~0.17", "0.5", "1", "*", ">=0.21", "0.5.*", "=0.5"] {
            let installs = cargo_installs(&format!("- run: cargo install mdbook --version {range} --locked\n"));
            assert_eq!(installs.len(), 1, "{range}");
            let why = install_refusal(&installs[0]).unwrap_or_default();
            assert!(why.contains(&format!("names `{range}`, which is not one version")), "{range}: {why}");
        }
        for exact in ["0.5.4", "=0.5.4", "1.0.0-rc.1", "'0.13.2'"] {
            let installs = cargo_installs(&format!("- run: cargo install mdbook --version {exact} --locked\n"));
            assert_eq!(install_refusal(&installs[0]), None, "{exact}");
        }
        // Pinned but not built from its own lock file.
        let installs = cargo_installs("- run: cargo install mdbook --version 0.5.4\n");
        assert!(install_refusal(&installs[0]).is_some_and(|why| why.contains("omits `--locked`")));

        // The docs workflow as it was, through the gate.
        let dir = tree(
            "caret",
            &installing("cargo install mdbook --version ^0.5 --locked"),
            Some(&tools_page("0.5.4")),
        );
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(!r.passed);
        assert!(
            r.findings.iter().any(|f| f.contains("docs.yml:7: `cargo install mdbook` names `^0.5`")),
            "{:#?}",
            r.findings
        );
    }

    /// One `cargo install` may name several crates: each is held to one
    /// version of its own, and each is a tool the table must list.
    #[test]
    fn a_cargo_install_of_several_crates_names_one_version_for_each() {
        let refused = |command: &str| {
            let installs = cargo_installs(&format!("- run: {command}\n"));
            assert_eq!(installs.len(), 1, "{command}");
            install_refusal(&installs[0])
        };
        for (command, needle) in [
            ("cargo install mdbook@0.5.4 mdbook-mermaid --locked", "names no version for `mdbook-mermaid`"),
            ("cargo install mdbook mdbook-mermaid@0.17.1 --locked", "names no version for `mdbook`"),
            ("cargo install mdbook@0.5.4 mdbook-mermaid@^0.17 --locked", "names `^0.17` for `mdbook-mermaid`"),
            ("cargo install --version 0.5.4 mdbook mdbook-mermaid --locked", "one `--version` for 2 crates"),
            ("cargo install mdbook@0.5.4 --version 0.5.4 --locked", "names `mdbook`'s version twice"),
        ] {
            let why = refused(command).unwrap_or_default();
            assert!(why.contains(needle), "{command}: {why}");
        }
        assert_eq!(refused("cargo install mdbook@0.5.4 mdbook-mermaid@0.17.1 --locked"), None);
        assert_eq!(refused("cargo install --version 0.5.4 --locked mdbook"), None);

        // Through the gate, the second crate is checked against the table.
        let dir = tree(
            "several",
            &installing("cargo install mdbook@0.5.4 mdbook-mermaid@0.17.1 --locked"),
            Some(&tools_page("0.5.4")),
        );
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            r.findings.iter().any(|f| f.contains("docs.yml:7: installs `mdbook-mermaid` 0.17.1")),
            "{:#?}",
            r.findings
        );
        assert!(!r.findings.iter().any(|f| f.contains("installs `mdbook` 0.5.4")), "{:#?}", r.findings);
    }

    /// The versions are written down in one place, and it must agree with the
    /// workflows in both directions.
    #[test]
    fn the_tools_table_names_exactly_what_the_workflows_install() {
        let workflow = installing("cargo install mdbook --version 0.5.4 --locked");
        let dir = tree("table-agrees", &workflow, Some(&tools_page("0.5.4")));
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(r.passed, "{:#?}", r.findings);
        assert!(r.scanned.contains("1 `cargo install` (0 not one version"), "{}", r.scanned);

        let dir = tree("table-moved", &workflow, Some(&tools_page("0.5.3")));
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(r.findings.iter().any(|f| f.contains("installs `mdbook` 0.5.4")), "{:#?}", r.findings);
        assert!(r.findings.iter().any(|f| f.contains("lists `mdbook` 0.5.3")), "{:#?}", r.findings);

        let dir = tree("table-gone", &workflow, None);
        let r = gate(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(r.findings.iter().any(|f| f.contains("has no table under")), "{:#?}", r.findings);
    }

    #[test]
    fn a_checkout_that_keeps_its_token_is_refused() {
        let (n, kept) = checkouts(CHECKOUT_FIXTURE, CHECKOUT_FIXTURE_PUSHING);
        assert_eq!(n, CHECKOUT_FIXTURE_CHECKOUTS);
        assert_eq!(kept.iter().map(|r| r.line).collect::<Vec<_>>(), CHECKOUT_FIXTURE_REFUSES, "{kept:#?}");
        assert!(kept[0].why.contains("persist-credentials: false"), "{:?}", kept[0]);
        assert!(kept[1].why.contains("sets `persist-credentials: true`"), "{:?}", kept[1]);
        // A job that pushes keeps its token only while it is named as one.
        let (_, kept) = checkouts(CHECKOUT_FIXTURE, &[]);
        assert_eq!(kept.last().map(|r| r.line), Some(27), "{kept:#?}");
    }

    /// This repository's own workflows: no job pushes with git, so no
    /// checkout keeps the job's token.
    #[test]
    fn every_checkout_that_does_not_push_drops_its_token() {
        let without = format!("jobs:\n  a:\n    steps:\n      - uses: {PINNED} # v4.4.0\n");
        let with = format!("{without}        with:\n          persist-credentials: false\n");
        assert_eq!(checkouts(&without, &[]).1.len(), 1);
        assert_eq!(checkouts(&with, &[]), (1, vec![]));

        let root = crate::repo_root();
        let mut files = Vec::new();
        yaml_files(&root.join(GITHUB_DIR), &mut files);
        let (mut total, mut kept) = (0, Vec::new());
        for f in &files {
            let name = rel(&root, f);
            let (n, refused) = checkouts(&fs::read_to_string(f).unwrap(), &pushing_jobs(&name));
            total += n;
            kept.extend(refused.into_iter().map(|r| format!("{name}:{}", r.line)));
        }
        assert!(total > 0, "no checkout found under {GITHUB_DIR}/");
        assert_eq!(kept, Vec::<String>::new(), "checkouts that keep the job's token");
    }

    #[test]
    fn the_release_job_attests_every_asset_it_signs() {
        let (n, refused) = signing(SIGNING_FIXTURE);
        assert_eq!(n, SIGNING_FIXTURE_SIGNERS);
        assert_eq!(
            refused.iter().map(|r| r.line).collect::<Vec<_>>(),
            SIGNING_FIXTURE_REFUSES,
            "{refused:#?}"
        );
        let why = |line: usize| {
            refused.iter().find(|r| r.line == line).map_or("", |r| r.why.as_str())
        };
        assert!(why(26).contains("no step of it attests"), "{}", why(26));
        assert!(why(31).contains("signs `out/*`"), "{}", why(31));
        assert!(why(34).contains("`attestations: write`"), "{}", why(34));
        assert!(why(49).contains("after line 48 publishes"), "{}", why(49));
        assert!(why(59).contains("leaves out `dist/*.cdx.json`"), "{}", why(59));
        assert!(why(67).contains("cannot list"), "{}", why(67));
        assert!(why(71).contains("`id-token: write`"), "{}", why(71));
        assert!(why(74).contains("no `subject-path`"), "{}", why(74));
        assert!(why(82).contains("before line 85 signs"), "{}", why(82));
        assert!(why(93).contains("`continue-on-error: true`"), "{}", why(93));
        assert!(why(103).contains("an `if:` of its own"), "{}", why(103));
    }

    /// The attestation step runs after every signature, cannot be skipped,
    /// and fails the job when it fails, however the step is written.
    #[test]
    fn an_attestation_that_can_be_skipped_fail_or_run_before_the_signing_is_refused() {
        const ATTEST: &str = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6";
        let sign = "      - run: for f in dist/*; do cosign sign-blob \"$f\"; done\n";
        let job = |steps: &str| {
            format!(
                "jobs:\n  r:\n    permissions:\n      id-token: write\n      attestations: write\n    \
                 steps:\n{steps}"
            )
        };
        let attest = |keys: &str| {
            format!("      - uses: {ATTEST} # v4.2.2\n{keys}        with:\n          subject-path: dist/*\n")
        };
        let refused = |text: &str| -> Vec<(usize, String)> {
            signing(text).1.into_iter().map(|r| (r.line, r.why)).collect()
        };

        assert_eq!(refused(&job(&format!("{sign}{}", attest("")))), vec![]);
        // `false` is what a step does when the key is absent.
        assert_eq!(refused(&job(&format!("{sign}{}", attest("        continue-on-error: false\n")))), vec![]);

        for (keys, line, needle) in [
            ("        continue-on-error: ${{ true }}\n", 9, "`continue-on-error: ${{ true }}`"),
            ("        'continue-on-error': true\n", 9, "`continue-on-error: true`"),
            ("        if: success()\n", 9, "an `if:` of its own"),
        ] {
            let r = refused(&job(&format!("{sign}{}", attest(keys))));
            assert_eq!(r.len(), 1, "{keys}: {r:#?}");
            assert_eq!(r[0].0, line, "{keys}: {r:#?}");
            assert!(r[0].1.contains(needle), "{keys}: {r:#?}");
        }
        // A step written as a flow mapping holds its keys on its one line.
        let flow = format!("      - {{ uses: {ATTEST}, if: false, with: {{ subject-path: dist/* }} }}\n");
        let r = refused(&job(&format!("{sign}{flow}")));
        assert!(r.len() == 1 && r[0].0 == 8 && r[0].1.contains("an `if:` of its own"), "{r:#?}");

        // Before the job's last signature: the files signed after it was made
        // are not in it.
        let r = refused(&job(&format!("{sign}{}{sign}", attest(""))));
        assert!(r.len() == 1 && r[0].0 == 8 && r[0].1.contains("before line 11 signs"), "{r:#?}");
    }

    /// This repository's own release workflow, held to the rule above.
    #[test]
    fn the_release_workflow_attests_every_asset() {
        let path = crate::repo_root().join(GITHUB_DIR).join("workflows").join("release.yml");
        let (n, refused) = signing(&fs::read_to_string(path).unwrap());
        assert_eq!(n, 1, "the release workflow has no signing job this rule reads");
        assert_eq!(refused, vec![], "the release job does not attest every asset it signs");
    }
}
