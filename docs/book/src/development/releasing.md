# Releasing

A release is made by pushing a tag. This page is for the maintainer who pushes
it: what to prepare, how to try it with a release candidate, and what the
workflow does.

> **No release has been signed or attested yet.** The release workflow has never
> run to its end. Until it does, treat its publish steps as untested, and start
> with a release candidate.

## Cut a release

1. **Pick the commit.** Its CI run passed, `CHANGELOG.md` and the
   [release notes](../release-notes.md) name the version and its date, and
   `version` in the workspace's `Cargo.toml` is the version being released.
   Every internal dependency's version in `[workspace.dependencies]` must match
   it.
2. **Run the gates** on that commit: `cargo xtask all`.
3. **Tag a release candidate and push the tag:**

   ```sh
   git tag -a v0.3.0-rc.1 <commit> -m "Release candidate 0.3.0-rc.1"
   git push origin v0.3.0-rc.1
   ```

   The form is `v<major>.<minor>.<patch>-rc.<n>`.
4. **Read the run** ([what it must show](#read-the-run)).
5. **Check the assets as a reader would** ([below](#check-the-assets-as-a-reader-would)).
6. **Tag the release** on the same commit, as `v0.3.0`, and repeat steps 4 and 5.

**After the first signed release.** These places say that no release is signed yet. Change them once a release's own run
has succeeded and step 5 has passed, and not before:

- `README.md` and [the introduction](../introduction.md), in the note at the top;
- `SECURITY.md`, under "Verifying a release" and in the list of what you may not assume;
- [Security posture](../using/security.md), in three places, and
  [Hardening](../using/security-hardening.md);
- [What Engram is](../intro/what-engram-is.md), [Known limits](../known-limits.md), the
  [Roadmap](../roadmap.md) and the [release notes](../release-notes.md);
- the note at the top of this page.

For a cheaper first try, start the workflow by hand on a branch from the Actions
tab. It does everything but publish, under that branch's identity. Started by
hand on a tag, it publishes, as a pushed tag does.

## What the workflow does

`.github/workflows/release.yml` runs on every tag that starts with `v`, in one
job. The diagram shows its order; a step that fails stops the job.

```mermaid
flowchart TD
    A["Clean checkout, no build cache"] --> B["cargo xtask all"]
    B --> C["Build and package the server"]
    C --> D["Write the SBOM"]
    D --> E["Sign every asset"]
    E --> F["Verify every signature"]
    F --> G["Attest every asset"]
    G --> H["Verify every attestation"]
    H --> I{"Is the ref a tag?"}
    I -->|yes| J["Publish the GitHub release"]
    I -->|no| K["Keep the run's artifact"]
    J --> K
```

| step | detail |
|---|---|
| gates | `cargo xtask all`, over a vendored copy of the lock file |
| build | `cargo build --release --locked -p engram-server`, packed with `LICENSE` and `NOTICE` as `engram-server-x86_64-unknown-linux-gnu.tar.gz` |
| SBOM | `cargo-cyclonedx` 0.5.9 writes `engram-server.cdx.json`, a CycloneDX 1.5 list of every crate compiled into the server for that target |
| sign | `cosign sign-blob`, keylessly, writes `<asset>.sigstore.json` beside each asset |
| verify signatures | `cosign verify-blob` on each asset, against this repository's release workflow at this ref, exactly; the step fails unless it verified at least two |
| attest | `actions/attest` makes a build-provenance attestation of each asset, which GitHub keeps against the asset's digest |
| verify attestations | the GitHub CLI checks each asset with `--repo` and `--cert-identity`; the step fails unless at least two pass |
| publish | a GitHub release named after the tag, with the assets and their bundles; a tag with a suffix, such as `-rc.1`, is a pre-release |

When every step passes, the assets are also kept as the run's artifact,
`release-<ref name>`. The one published binary is for x86-64 Linux with glibc;
build others from source.

GitHub stores attestations for a private repository only on GitHub Enterprise
Cloud. On another plan a private repository's run stops at the attestation and
publishes nothing. A public repository's attestations are stored on any plan.

## Read the run

It must show:

- a `[PASS]` line for each of the eleven gates `cargo xtask all` runs;
- the build, and an SBOM with as many components as the same command gives on a
  local checkout of that commit, each with its licence;
- a signature for each of the two assets, then `Verified OK` for each;
- the attestation step's summary naming both assets;
- both attestation checks passing;
- a pre-release named after the tag, holding four files: the archive, the SBOM,
  and a `.sigstore.json` bundle for each.

To count the SBOM's components locally, run the job's own command in a scratch
copy of the tree, because it writes a file beside every member's manifest:

```sh
cargo install cargo-cyclonedx --version 0.5.9 --locked
cargo cyclonedx --manifest-path crates/engram-server/Cargo.toml --format json \
  --spec-version 1.5 --target x86_64-unknown-linux-gnu \
  --override-filename engram-server.cdx
```

## Check the assets as a reader would

Download the four files, and run both commands in
[Verifying a release](../using/security.md#verifying-a-release) on each asset.
Type the repository and the tag yourself. Every check must pass.

Then run each again with a tag the release does not have, such as `v0.3.0-rc.0`.
Every one must fail. A check that passes both ways checks nothing.

## In the source

| What | Where |
|---|---|
| the release job | [`.github/workflows/release.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/release.yml) |
| the version | [`Cargo.toml`](https://github.com/dsamford/engram/blob/main/Cargo.toml) |
| the gate that requires the job to sign, attest and verify | [`xtask/src/pinned_actions.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/pinned_actions.rs) |
| the gate that holds the documented commands to one identity, `RELEASE_REPOSITORY` | [`xtask/src/docs.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/docs.rs) |
| assembling the public source tree | [`xtask/src/public_tree.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/public_tree.rs) |

## Next

- [The gates](./gates.md): what the job runs first.
- [Publishing the source tree](./gates-publishing.md): how the public repository
  is assembled.
