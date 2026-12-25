# Releasing

A push to `main` runs `.github/workflows/release.yml`:

1. `version` computes the next version from the conventional commits (`scripts/version.mjs`): `feat` is a minor release; `fix`, `perf` and `revert` a patch; `!` or `BREAKING CHANGE` a major; anything else releases nothing. The first version is `0.1.0`.
2. The workflow tests, builds six targets, packs seven tarballs (six platform packages and `stack-update-checker`), runs `release-check` and attests them. The version is stamped at build time and never committed: the tree stays `0.0.0`.
3. `publish` runs only on `main` with the repository variable `NPM_RELEASE` set to `true`. It waits for one approval of the GitHub environment `npm`, then publishes through trusted publishing with `npm publish`, the main package last. A package already published with identical integrity is skipped.
4. `github-release` creates the tag `vX.Y.Z` and the GitHub release.

Running the workflow by hand (`workflow_dispatch`) on another branch is a build-only rehearsal. `ci.yml` runs on pushes to `develop` and on pull requests.

Pull request titles decide the version: [CONTRIBUTING.md](../CONTRIBUTING.md#pull-request-titles).

## One-time setup

Prerequisite: a `gh` with `gh attestation` (update first) and npm 11.21.3 or newer (for `npm trust`). Do these in order.

1. Use pull request titles as squash commit subjects, and enable private vulnerability reporting:

   ```sh
   gh api -X PATCH repos/torisutanjon/stack-update-checker -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=COMMIT_MESSAGES
   gh api -X PUT repos/torisutanjon/stack-update-checker/private-vulnerability-reporting
   ```

2. GitHub, Settings, Environments: create `npm`, add the maintainer as a required reviewer, leave "Prevent self-review" off, limit the deployment branch to `main` only, and untick "Allow administrators to bypass configured protection rules".
3. GitHub, Settings, Rules: add a tag ruleset for `v*` that blocks update and deletion but not creation (otherwise the workflow cannot tag), a ruleset for `main` that requires a pull request and blocks force pushes, and a ruleset for `develop` that requires a pull request and the status check `title`.
4. Leave `NPM_RELEASE` unset. Merge into `develop`, then `develop` into `main` with a pull request titled `chore: release`, using a merge commit. The run builds `0.1.0` and skips `publish`.
5. Download the artifact into an empty directory with `gh run download <run-id> -n dist -D <empty-dir>`. In it, run `sha256sum -c SHA256SUMS`, and `gh attestation verify` on each tarball as under "Verify".
6. `npm login` with 2FA, then `npm publish ./<file>.tgz --access public` for the six platform packages first and the main one last.
7. Before the next merge, create the release; otherwise the next run computes `0.1.0` again:

   ```sh
   gh release create v0.1.0 --target <run headSha> --generate-notes <dir>/*
   ```

8. Set up trusted publishing for each of the seven packages:

   ```sh
   for pkg in stack-update-checker stack-update-checker-{linux,darwin,win32}-{x64,arm64}; do
     npm trust github "$pkg" --file release.yml --repo torisutanjon/stack-update-checker --env npm --allow-publish --yes
     sleep 2
   done
   ```

   Then, on npmjs.com, set each of them to "Require two-factor authentication and disallow tokens".
9. Check that the environment exists with its protection, because GitHub auto-creates a missing environment unprotected: `gh api repos/torisutanjon/stack-update-checker/environments/npm` must show the required reviewer and the `main`-only branch policy. Then:

   ```sh
   gh variable set NPM_RELEASE --body true
   ```

No npm token is stored anywhere. Do not create one.

## Each release after that

Merge `develop` into `main` with a pull request titled `chore: release`, using a merge commit, then approve the `npm` environment in the workflow run.

## Verify

```sh
# in an empty project, after installing the published version
npm install stack-update-checker@<version> && npm audit signatures

# for each tarball from the release
gh attestation verify <file>.tgz --repo torisutanjon/stack-update-checker --signer-workflow torisutanjon/stack-update-checker/.github/workflows/release.yml --source-ref refs/heads/main
gh attestation verify <file>.tgz --repo torisutanjon/stack-update-checker --predicate-type https://cyclonedx.org/bom --signer-workflow torisutanjon/stack-update-checker/.github/workflows/release.yml --source-ref refs/heads/main
```

The hand-published first version has GitHub attestations but no npm provenance.

## Recovery

- **A runner was not acquired, or `publish` failed:** use "Re-run failed jobs", and approve again if asked.
- **"Published from another build":** re-run the failed jobs of the original run (GitHub allows this for 30 days). If that is impossible, tag that run's commit with the burnt version, `npm deprecate` the parts that were published, and merge a `fix:`.
- **Only `github-release` failed:** re-run it before the next merge.
- **`gh release create` fails with 403 in `github-release`** (possible when the commit changes workflow files): create the release locally with a `gh` login holding the `workflow` scope, using that run's commit SHA and its `dist`.
