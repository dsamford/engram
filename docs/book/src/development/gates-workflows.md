# Workflow gates

Two gates read `.github/`. `pinned-actions` holds what the workflows run to fixed
versions and keeps tokens out of reach. `fuzz-matrix` checks that no fuzz target is
left out. Read this page when you edit a workflow or add a fuzz target.

## `pinned-actions`

The release job holds the identity that signs releases, so whatever a workflow runs
matters. Each rule below is checked on every file, and each proves itself on a fixture
first.

| rule | write | not |
|---|---|---|
| an action names one commit, with its version in a comment | `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0` | `@v4`, a branch, a short hash, or a hash with no version |
| a `cargo install` names one version for each crate, and uses its lock file | `cargo install mdbook --version 0.5.4 --locked` | a range, no version, or no `--locked` |
| the [tools table](./building.md#tools-the-workflows-install-with-cargo-install) matches the workflows | move both together | a table that says otherwise |
| an npm package comes from a lock file | `npm ci --ignore-scripts` | `npm install`, `npm update`, `npm exec`, `npx`, or `npm ci` that runs install scripts |
| a checkout drops the job's token | `persist-credentials: false` | the default, which leaves the token in the clone. A job that must push with git is listed in `PUSHING_JOBS`, which is empty |
| a token is not on a command line | an environment variable, standard input or a file | `--token X`, an `Authorization:` header argument, `bao login X`, `-dev-root-token-id` |
| a file is YAML the runner loads | the block style the workflows use | a plain `run:` value holding `: ` or ending in `:`; quote it |

A local action (`./path`) and an image by digest (`docker://image@sha256:...`) pass.

**A job that signs a release** must also, in this order:

1. sign with `cosign sign-blob` in a loop over a glob;
2. run `cosign verify-blob` on what it signed;
3. attest the same glob with `actions/attest`, leaving out only the `*.sigstore.json`
   bundles, with `attestations: write` and `id-token: write`;
4. run `gh attestation verify`;
5. publish.

None of the checking and attesting steps may have an `if:`, or a
`continue-on-error:` other than `false`.

**What it does not see:**

- The gate has no YAML parser. It reads the style the workflows are written in and
  refuses what it cannot read: a tab in an indentation, a key given twice, a plain value
  continued on a second line, an explicit `? ` key, a `[...]` or `{...}` not closed on its
  line, and a `uses:` whose value is on another line. Rewrite the file in the style it reads.
- It cannot see inside an action. A composite action runs others, at whatever its own
  `action.yml` names, so read that file at the new hash before you move one.
- It knows the token forms in the table and a few like them, not every way a token
  could reach an argument.

Dependabot proposes new action hashes weekly. It does not see `cargo install` or
`npm ci`, so those versions move by hand.

## `fuzz-matrix`

```text
[PASS] fuzz-matrix  26 target file(s), 26 `[[bin]]`, 26 in the scheduled matrix, every target
                    built on every push by `fuzz-build`, canary found exactly the 6 gaps it must
```

A fuzz target is written in three places: its source in `fuzz/fuzz_targets`, its
`[[bin]]` in `fuzz/Cargo.toml`, and its line in the matrix of the scheduled `fuzz` job.
A source with no `[[bin]]` is never compiled, and one missing from the matrix is never
searched. The gate requires all three to agree.

It also requires a job that builds every target on every push: a step that runs
`cargo +nightly fuzz build` with no target named, in a job with no `if:`, `needs:` or
`continue-on-error:`.

The matrix must be a list under `target:`, in block or flow style. The gate treats any
other shape as no matrix.

## In the source

| What | Where |
|---|---|
| the rules on actions, tools, tokens, YAML and signing, `yaml_refusals`, `tokens_on_command_lines`, `npm_installs` | [`xtask/src/pinned_actions.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/pinned_actions.rs) |
| the fuzz rule | [`xtask/src/fuzz_matrix.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/fuzz_matrix.rs) |
| the workflows | [`.github/workflows/ci.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/ci.yml), [`.github/workflows/docs.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/docs.yml), [`.github/workflows/release.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/release.yml) |
| the update policy | [`.github/dependabot.yml`](https://github.com/dsamford/engram/blob/main/.github/dependabot.yml) |
