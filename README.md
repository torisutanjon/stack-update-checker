# Stack Update Checker

Not published yet. The package name `stack-update-checker` and the license (`UNLICENSED`) are placeholders.

## Use

Install it as a dev dependency, then wrap your `dev` script:

| manager | init |
| --- | --- |
| npm | `npm exec -- stack-check init` |
| Yarn 1 | `yarn stack-check init` |
| pnpm (untested) | `pnpm exec stack-check init` |
| Bun | `bunx stack-check init` |

`stack-check doctor` checks the installation. `stack-check disable` and `enable` turn the checks off and on.

## Commands

| command | does |
| --- | --- |
| `stack-check check` | the full report; the saved one while it is still fresh |
| `stack-check check --force` | fetches again, within the same budgets and GitHub's limit |
| `stack-check status` | the last report and its age, offline |
| `stack-check security` | advisories only; does not count as a check |
| `stack-check sources` | official sources known for direct dependencies, offline |
| `stack-check cache clear` | forgets every saved result |
| `stack-check run -- <command>` | runs a command with the check beside it, without `init` |

Exit status: 0 done (findings included), 1 could not run, 2 wrong usage. Settings are optional: see [docs/configuration.md](docs/configuration.md).

Run `stack-check remove` **before** uninstalling. If you forget, `.stack-check/run.mjs`, the wrapped script and the `stackUpdateChecker` key in `package.json` stay; the script still runs your app, and `node .stack-check/run.mjs remove` restores it. There is no `postinstall` hook.

## Platforms

| OS | x64 | arm64 |
| --- | --- | --- |
| Linux (glibc only, not musl) | yes | yes |
| macOS | yes | yes |
| Windows | yes | yes |

Each needs its own platform package; `node scripts/build-packages.mjs` builds only the one for the machine it runs on.

## Privacy

Advisory checks send OSV (`api.osv.dev`) and the GitHub Advisory Database (`api.github.com`) installed versions with their package names: unscoped npm names, and scoped names that the npm registry shows without credentials. Private and unknown-origin packages are never sent there. The known exploited list is downloaded from CISA; nothing about the project is sent to it.

Advisory data: [OSV](https://osv.dev) and the [GitHub Advisory Database](https://github.com/advisories) ([CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/)). GitHub requests stay within its [Acceptable Use Policies](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies); advisories and release notes share one quota of 60 requests per hour per address.
