# Releasing

Publishing runs from `release.yml` on a push to a `v*` tag. It authenticates
with a short-lived crates.io token obtained over OIDC. There is no
`CARGO_REGISTRY_TOKEN` secret in this repository.

## The version rule

The tag is `v` plus the version in `Cargo.toml`. Both `version` and `publish`
require a `push` event and a ref starting with `refs/tags/v`. The `version`
job fails if the tag and manifest version disagree. Publishing requires both
the version check and the pre-publish checks to pass.

## First publish of a new crate

crates.io trusted publishing cannot create a brand-new crate. The OIDC exchange
needs a crate that exists and a trusted publisher configured on it, so a cold
start over OIDC is rejected by crates.io. Do not try to build one.

The first version of a new crate is `0.0.0-alpha.0`. Not `0.0.0-alpha.1` and
not `0.1.0`. The first upload is manual, and a manual upload needs a version
nothing else has claimed.

The first upload uses the shared `publish.sh` helper from the Rust workspace.

1. Set `version = "0.0.0-alpha.0"` in `Cargo.toml`, commit it, and leave the
   working tree clean. Do not publish from a tree with uncommitted changes.
2. From the Rust workspace root, run the helper with the crate directory:

   ```sh
   ./publish.sh <crate-directory>
   ```

   The script reads the token itself and passes it to `cargo` through the
   environment. Do not put a token on the command line, in the repository, or
   in shell history.
3. Add the trusted publisher on crates.io, in the crate's settings:
   owner `neotales`, repository name, workflow filename `release.yml`, and an
   empty environment. Leave the environment field empty. The `publish` job in
   `release.yml` does not set an environment, and crates.io compares the two
   fields: an environment name here that the job does not set, or the reverse,
   fails the token exchange and nothing else fails with it. If someone later
   sets an environment name on crates.io, the job must set that exact name.
4. Bump to the next version and let tags take over. Do not run `publish.sh`
   for this crate again.

The tag records provenance for the first version. The publish job skips a
version that is already on crates.io.

If the crate name is taken on crates.io by someone else, stop. A rename is a
different repository setup, not a flag.

The manifest excludes `.github/`, `AGENTS.md`, and `RELEASE.md` from the
package. Keep `tests/cctv.rs` and its `tests/data/cctv` fixtures together.

## Later releases

1. Bump the version in `Cargo.toml` and commit it. `Cargo.lock` is committed on
   purpose, so run `cargo build` and commit the updated lockfile with it. The
   lockfile is what the scheduled audit checks.
2. Run `cargo publish --dry-run --locked` on the clean commit, then push the commit.
3. Create and push an annotated tag. For example, for `version = "0.1.0"`:

   ```sh
   git tag -a v0.1.0 -m "v0.1.0"
   git push origin v0.1.0
   ```

4. The workflow runs the checks and `cargo publish --dry-run --locked`, then
   publishes with a token minted for that run.

A manual run, `workflow_dispatch`, runs the checks and the dry run only. It
never publishes, including when started from a tag.

After the manual first upload is done, switch the crate to Trusted Publishing
Only mode on crates.io. That rejects token publishes everywhere, so a token
cannot publish this crate later.

## What is not allowed

- `pull_request_target` and `workflow_run` are not used anywhere, and must not
  be added. Both can run untrusted code with publishing credentials in scope.
- No long-lived crates.io token in GitHub secrets for this workflow. The job
  reads `id-token: write` and nothing else.
- No publishing from a branch. The tag check exists so the artifact has a name.
- No republishing a version. crates.io rejects it. If a publish fails after the
  upload was accepted, bump the patch version and release again.

## Failure modes

| Symptom | Cause |
| --- | --- |
| `version` job: tag does not match `vX.Y.Z` | `Cargo.toml` version and the tag disagree. Leave the pushed tag in place and release from a correctly versioned commit and matching tag. |
| Publish job: OIDC exchange fails | The crate does not exist yet, or the trusted publisher does not match: wrong repository, wrong workflow filename, or an environment name that is set on one side and not the other. |
| Publish job: version already uploaded | The version was published before, usually by the manual first release. Bump the version. |
| Publish job: `cargo publish` rejects the token | Trusted Publishing Only mode is on and the crate has no trusted publisher configured. |
