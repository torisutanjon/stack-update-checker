# Releasing

`.github/workflows/release.yml` builds six binaries, packs seven tarballs (six platform packages and `stack-update-checker`), writes `SHA256SUMS` and an SBOM, and attests them. On a `v*` tag with the repository variable `NPM_RELEASE` set to `true` it also stages the tarballs on npm and drafts a GitHub release. Nothing is public until you approve it.

## Before any release

Prerequisite: a `gh` with `gh attestation`; update first.

1. Choose a license: add `LICENSE`, and set `license` in `packages/npm/package.json`.
2. In the same file, remove `private` and set `"repository": { "type": "git", "url": "git+https://github.com/torisutanjon/stack-update-checker.git" }`.
3. Set the same version there and in `crates/cli/Cargo.toml`, then run `cargo build` so `Cargo.lock` follows, and commit.
4. `node scripts/release-check.mjs v<version>` must pass.

## First publish, by hand

Trusted publishing is configured per package, and `npm trust` needs the package to exist.

1. Keep `NPM_RELEASE` unset. Push the tag `v<version>`.
2. From the finished run, download the `dist` artifact into an empty directory (`gh run download <run-id> -n dist -D <dir>`).
3. In it, run `sha256sum -c SHA256SUMS`; verify each tarball as under "Verify".
4. From the repository root, `node scripts/release-check.mjs v<version> <dir>`.
5. `npm login` with 2FA, then `npm publish ./<file>.tgz --access public` for the six platform tarballs, and the main one last. Add `--tag next` for a prerelease.

## Set up trusted publishing

1. GitHub, Settings, Environments: create `npm`, add yourself as a required reviewer, and limit deployment to `v*` tags.
2. GitHub, Settings, Rules: add a tag ruleset for `v*` that restricts creation, update and deletion to you.
3. Only then, for each of the seven packages:

   ```sh
   for pkg in stack-update-checker stack-update-checker-{linux,darwin,win32}-{x64,arm64}; do
     npm trust github "$pkg" --file release.yml --repo torisutanjon/stack-update-checker --env npm --allow-stage-publish
   done
   ```

   Do not add `--allow-publish`: the workflow may only stage.
4. On npmjs.com, set all seven packages to "Require two-factor authentication and disallow tokens".
5. Set the repository variable `NPM_RELEASE` to `true`.

No npm token is stored anywhere. Do not create one.

## Each release after that

1. Do "Before any release", then push the tag.
2. Approve the `npm` environment in the workflow run. This lets the `stage` job run; then `draft` follows.
3. `npm stage list`, and check each staged package (`npm stage view <stage-id>`, `npm stage download <stage-id>`; its checksum must match `SHA256SUMS`).
4. `npm stage approve <stage-id>` for the six platform packages first, then `stack-update-checker`. Approving the main one early publishes a package whose binaries cannot be installed.
5. Verify, then publish the draft release on GitHub.

## Verify

```sh
# in an empty project, after installing the published version
npm install stack-update-checker@<version> && npm audit signatures

# for each tarball from the release
gh attestation verify <file>.tgz --repo torisutanjon/stack-update-checker --signer-workflow torisutanjon/stack-update-checker/.github/workflows/release.yml --source-ref refs/tags/v<version>
gh attestation verify <file>.tgz --repo torisutanjon/stack-update-checker --predicate-type https://cyclonedx.org/bom --signer-workflow torisutanjon/stack-update-checker/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

The hand-published first version has GitHub attestations but no npm provenance.

## A runner was not acquired

If a runner was not acquired, re-run failed jobs.

## Only some packages staged

Do not approve any of them yet. A staged version occupies its version number, so running the job again fails on the packages already staged.

1. Find the cause in the `stage` job log.
2. `npm stage reject <stage-id>` for every package of that version in `npm stage list`.
3. Re-run the failed job. It uses the same tarballs.

If some were already approved, that version cannot be replaced. Publish the rest by hand from the same `dist` (as in "First publish"), or release a new patch version.
