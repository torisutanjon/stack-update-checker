# Stack Update Checker

A development dependency that runs next to your `dev` script and tells you which of your npm dependencies have newer releases or known security advisories. It prints to the terminal (stderr beside your app), changes no dependency, runs no daemon and sends no telemetry. A failing check never changes your app's exit status.

Not published yet, so do not install these names from the npm registry.

MAINTAINER: the package name `stack-update-checker` (and `stack-check`) is a placeholder.

MAINTAINER: no license has been chosen; the packages say `UNLICENSED`.

## Install and init

Add it as a dev dependency, then run `init` once to wrap your `dev` script. There is no `postinstall` hook: nothing is activated until you run `init`.

| package manager | install | init |
| --- | --- | --- |
| npm | `npm install -D stack-update-checker` | `npm exec -- stack-check init` |
| Yarn 1 | `yarn add -D stack-update-checker` | `yarn stack-check init` |
| pnpm (untested) | `pnpm add -D stack-update-checker` | `pnpm exec stack-check init` |
| Bun | `bun add -d stack-update-checker` | `bunx stack-check init` |

`stack-check` is not on your `PATH`. Put your package manager's prefix before every command below (`npm exec --`, `yarn`, `pnpm exec`, `bunx`), and run them only in a project where the package is installed: otherwise `npm exec` or `bunx` may fetch an unrelated package called `stack-check`.

`init` copies the launcher to `.stack-check/run.mjs`, changes `dev` to `node .stack-check/run.mjs run dev` and keeps your original command in `package.json`. `init <script>` wraps another script.

## Commands

| command | does |
| --- | --- |
| `stack-check init [script]` | wraps a script (default `dev`) |
| `stack-check remove [script]` | restores it |
| `stack-check disable`, `enable` | turns the automatic check off and on |
| `stack-check doctor` | checks the installation |
| `stack-check --help`, `--version` | prints the usage or the version |
| `stack-check check` | the full report; the saved one while it is still fresh |
| `stack-check check --force` | fetches again, within the same budgets and GitHub's limit |
| `stack-check status` | the last report and its age, offline |
| `stack-check security` | advisories only; does not count as a check |
| `stack-check sources` | official sources known for direct dependencies, offline |
| `stack-check cache clear` | forgets the saved results of every project |
| `stack-check run <script> [args...]` | runs a wrapped script with the check beside it |
| `stack-check run -- <command...>` | runs any command with the check beside it, without `init` |

In a project with an npm lockfile, `check` and `security` must be started through npm (`npm exec -- stack-check check`).

The automatic check is silent while the saved result is fresh. It is not started when `CI` is set, `NODE_ENV` is `production` or checks are disabled, and it is stopped when your app exits, so a short-lived script may show no report.

### Exit codes

| status | meaning |
| --- | --- |
| 0 | done, with or without findings |
| 1 | could not run: for example no `package.json` or no such script (`init`), a failed `doctor` line, no cache directory, unreadable `package.json`, another check running, `check` or `security` on an npm lockfile outside npm, or no checker for this platform |
| 2 | wrong usage |

`run` exits with your app's status or signal.

## Configuration

All settings are optional and live under `stackUpdateChecker` in the project's `package.json` (the workspace root's, in a workspace). A setting with the wrong type or out of range keeps its default, and the report says how many were ignored.

| key | default | range |
| --- | --- | --- |
| `enabled` | `true` | `false` turns the automatic check off; manual commands still run. It counts in the workspace member and in the workspace root: run `enable` where it was set |
| `cacheHours` | `6` | whole number, 1 to 24 |
| `minimumUrgency` | `"low"` | `"low"`, `"mid"` or `"high"` |
| `npmRegistry` | `false` | see [npmRegistry](#npmregistry) |
| `scan.directDependencies` | `true` | `false`: no update lookups for dependencies outside `devDependencies` |
| `scan.devDependencies` | `true` | `false`: no update lookups for `devDependencies` |
| `scan.transitiveSecurity` | `true` | `false`: advisories for direct dependencies only |
| `scan.prereleases` | `false` | `true`: prereleases count as updates |
| `scan.websiteCrawling` | `true` | `false`: official websites are not read |
| `network.maxConcurrency` | `8` | whole number, 1 to 8 |
| `network.maxRequests` | `150` | whole number, 1 to 150 |
| `network.timeoutSeconds` | `5` | whole number, 1 to 30 |
| `network.maxScanSeconds` | `60` | whole number, 1 to 60 |
| `output.colors` | `true` | colors on a terminal only; none on Windows, with `NO_COLOR` or `TERM=dumb` |
| `output.silentOnCacheHit` | `true` | `false`: the automatic check repeats the saved report while it is fresh |
| `output.showSources` | `true` | `false` hides release links; advisory links are always shown |
| `ignore` | `[]` | package names |

`minimumUrgency` and `ignore` hide routine findings only. A HIGH finding or a finding with an advisory is always shown; the report counts what was hidden.

### npmRegistry

pnpm, Yarn Berry and similar lockfiles do not name the host a package came from. By default such packages are not looked up. `"npmRegistry": true` is your promise that they all come from `registry.npmjs.org`. Their names are then sent to the npm registry, and to the advisory providers as described under Privacy. **If the promise is wrong, private package names leak.** The setting is ignored when a package manager config that the checker reads names another registry, but it cannot see every place a registry can be set.

## Support

| package manager | lockfile read | launcher tested |
| --- | --- | --- |
| npm | `package-lock.json`, `npm-shrinkwrap.json`: `lockfileVersion` 1, 2, 3 | 11.21.3 |
| Yarn 1 | `yarn.lock` v1 | 1.22.22 |
| Yarn 2 and later | `yarn.lock` with `__metadata` | no (PnP included) |
| pnpm | `pnpm-lock.yaml`: `lockfileVersion` 9.0 only | no |
| Bun | `bun.lock`: `lockfileVersion` 0, 1, 2; the binary `bun.lockb` is not read | 1.4.5 |

| platform | x64 | arm64 |
| --- | --- | --- |
| Linux, glibc | tested (WSL2) | built, not yet tested |
| macOS | built, not yet tested | built, not yet tested |
| Windows | built, not yet tested | built, not yet tested |

musl Linux (Alpine) is not supported. "Built" means the release workflow is set up to build that platform; the workflow and CI have not run yet. On Windows the launcher alone has had a partial local test run ([docs/test-matrix.md](docs/test-matrix.md)).

Each platform needs its own platform package; `node scripts/build-packages.mjs` builds only the one for the machine it runs on.

## Privacy

Advisory checks send OSV (`api.osv.dev`) and the GitHub Advisory Database (`api.github.com`) installed versions with their package names: unscoped npm names, and scoped names that the npm registry shows without credentials. Private and unknown-origin packages are never sent there. The known exploited list is downloaded from CISA; nothing about the project is sent to it.

Who else sees what:

- **npm registry** (`registry.npmjs.org`): names of packages the lockfile or your config attributes to npmjs, including scoped names it may turn out not to show publicly.
- **GitHub and GitLab**: the repository of a package, when its releases are looked up.
- **Official websites** of packages: the pages requested there.
- Each of these, and OSV and CISA, sees your IP address and the user agent `stack-update-checker/<version>`.

Requests carry no registry credentials. With a proxy variable set (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `PROXY`, `npm_config_proxy`, `npm_config_https_proxy`) the checker makes no request at all.

The [`npmRegistry`](#npmregistry) setting is a promise from you: if it is false, private package names are sent to these providers.

## Limits

- One scan: at most 150 requests and 60 seconds; 5 seconds per request by default; 2 requests per host at once; 3 redirects. What does not fit is reported as partial coverage.
- GitHub allows 60 unauthenticated requests per hour per address, shared by advisories and release notes.
- A complete result is fresh for 6 hours. An incomplete check is retried after a delay, such as 15 minutes.
- The report shows every HIGH finding and every finding with an advisory, and up to 20 others.
- Installed versions are verified only for npm; other package managers report "installed versions not verified".
- Cache: `$XDG_CACHE_HOME/stack-update-checker` or `~/.cache/stack-update-checker` (Linux), `~/Library/Caches/stack-update-checker` (macOS), `%LOCALAPPDATA%\stack-update-checker` (Windows).
- No finding does not mean there is no vulnerability.
- On Windows, arguments containing `"`, `%` or a line break cannot be passed through the wrapper.

## Uninstall

Run `remove` **first**, then uninstall:

| package manager | remove | uninstall |
| --- | --- | --- |
| npm | `npm exec -- stack-check remove` | `npm uninstall stack-update-checker` |
| Yarn 1 | `yarn stack-check remove` | `yarn remove stack-update-checker` |
| pnpm (untested) | `pnpm exec stack-check remove` | `pnpm remove stack-update-checker` |
| Bun | `bunx stack-check remove` | `bun remove stack-update-checker` |

If you uninstalled first, `.stack-check/run.mjs`, the wrapped script and the `stackUpdateChecker` key in `package.json` stay; the script still runs your app, and `node .stack-check/run.mjs remove` restores it.

## Benchmarks

Measured on Linux (WSL2) only: [docs/benchmark.md](docs/benchmark.md).

## Data attribution

Advisory data: [OSV](https://osv.dev) and the [GitHub Advisory Database](https://github.com/advisories) ([CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/)). Known exploited vulnerabilities: the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Versions and package metadata: the npm registry. GitHub requests stay within its [Acceptable Use Policies](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies).

See also [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
