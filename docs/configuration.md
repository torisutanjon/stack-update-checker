# Configuration

All settings are optional and live under `stackUpdateChecker` in the project's `package.json` (the workspace root's, in a workspace). A setting with the wrong type or out of range keeps its default, and the report says how many were ignored. A broken setting never stops the app.

| key | default | limit |
| --- | --- | --- |
| `enabled` | `true` | `false` turns the automatic check off; manual commands still run. It counts in the workspace member and in the workspace root: run `enable` where it was set |
| `cacheHours` | `6` | whole number, 1 to 24 |
| `minimumUrgency` | `"low"` | `"low"`, `"mid"` or `"high"` |
| `npmRegistry` | `false` | see below |
| `scan.directDependencies` | `true` | `false`: no update lookups for dependencies outside `devDependencies` |
| `scan.devDependencies` | `true` | `false`: no update lookups for `devDependencies` |
| `scan.transitiveSecurity` | `true` | `false`: advisories for direct dependencies only |
| `scan.prereleases` | `false` | `true`: prereleases count as updates |
| `scan.websiteCrawling` | `true` | `false`: official websites are not read |
| `network.maxConcurrency` | `8` | 1 to 8 |
| `network.maxRequests` | `150` | 1 to 150 |
| `network.timeoutSeconds` | `5` | 1 to 30 |
| `network.maxScanSeconds` | `60` | 1 to 60 |
| `output.colors` | `true` | colors are used on a terminal only |
| `output.silentOnCacheHit` | `true` | `false`: the automatic check repeats the saved report while it is fresh |
| `output.showSources` | `true` | `false` hides release links; advisory links are always shown |
| `ignore` | `[]` | package names |

`minimumUrgency` and `ignore` hide routine findings only. A HIGH finding or a finding with an advisory is always shown; the report counts what was hidden.

## npmRegistry

pnpm, Yarn Berry and similar lockfiles do not name the host a package came from. By default such packages are not looked up. `"npmRegistry": true` is your promise that they all come from `registry.npmjs.org`. Their names are then sent to the npm registry, and to the advisory providers as described in the README. **If the promise is wrong, private package names leak.** The setting is ignored when a package manager config that the checker reads names another registry, but it cannot see every place a registry can be set.

## Exit status of manual commands

| status | meaning |
| --- | --- |
| 0 | done, with or without findings |
| 1 | could not run: no cache directory, unreadable `package.json`, another check running, `check` or `security` on an npm lockfile outside npm (run `npm exec -- stack-check check`), or no checker for this platform |
| 2 | wrong usage |

The automatic check never changes the exit status of your app.
