# Install-hook feasibility matrix (SUC-001)

Source for every result: `scripts/probe-install-hooks.mjs`, one run, Linux (WSL2), Node 26.15.1. The probe's dummy package has a `postinstall` that prefixes the consumer's `dev` script with a marker. It does not test a real launcher.

## Results

- **add**: `<pm> add -D <tarball>` on a fresh project.
- **reinstall**: `node_modules`, `.pnp.cjs` and the hook record are deleted, then plain `<pm> install` runs. `package.json` is not reset.
- **survived**: the final `dev` is exactly marker + original.
- **result** grades the add phase only: `blocked` = non-zero exit or hook did not run; `fail` = hook ran but the wrap did not survive.

| manager | linker | mode | add exit | add ran | add survived | result | reinstall exit | reinstall ran | reinstall survived |
|---|---|---|---|---|---|---|---|---|---|
| npm 11.21.3 | - | default | 0 | yes | yes | pass | 0 | yes | yes |
| npm 11.21.3 | - | approved | 0 | yes | yes | pass | 0 | yes | yes |
| npm 12.2.3 | - | default | 0 | no | no | blocked | 0 | no | no |
| npm 12.2.3 | - | approved | 0 | yes | yes | pass | 0 | yes | yes |
| yarn 1.22.22 | - | default | 0 | yes | yes | pass | 0 | yes | yes |
| yarn 1.22.22 | - | approved | 0 | yes | yes | pass | 0 | yes | yes |
| yarn 4.13.0 | node-modules | default | 0 | yes | yes | pass | 0 | yes | yes |
| yarn 4.13.0 | node-modules | approved | 0 | yes | yes | pass | 0 | yes | yes |
| yarn 4.13.0 | pnp | default | 0 | yes | yes | pass | 0 | no | yes |
| yarn 4.13.0 | pnp | approved | 0 | yes | yes | pass | 0 | no | yes |
| yarn 4.19.0 | node-modules | default | 0 | no | no | blocked | 0 | no | no |
| yarn 4.19.0 | node-modules | approved | 0 | yes | yes | pass | 0 | yes | yes |
| yarn 4.19.0 | pnp | default | 0 | no | no | blocked | 0 | no | no |
| yarn 4.19.0 | pnp | approved | 0 | yes | yes | pass | 0 | no | yes |
| pnpm 9.15.9 | - | default | 0 | yes | no | fail | 0 | no | no |
| pnpm 9.15.9 | - | approved | 0 | yes | no | fail | 0 | no | no |
| pnpm 10.34.10 | - | default | 0 | no | no | blocked | 0 | no | no |
| pnpm 10.34.10 | - | approved | 0 | yes | no | fail | 0 | no | no |
| pnpm 11.29.1 | - | default | 1 | no | no | blocked | 1 | no | no |
| pnpm 11.29.1 | - | approved | 0 | yes | no | fail | 0 | yes | yes |
| pnpm 12.30.1 | - | default | 1 | no | no | blocked | 1 | no | no |
| pnpm 12.30.1 | - | approved | 0 | yes | no | fail | 0 | yes | yes |
| bun 1.4.5 | - | default | 0 | no | no | blocked | 0 | no | no |
| bun 1.4.5 | - | approved | 0 | yes | no | fail | 0 | yes | yes |

## Reading the reinstall columns

- **pnpm 11.29.1, pnpm 12.30.1, Bun 1.4.5 (approved)**: the wrap is lost on add and survives on reinstall. The hook reported writing on add (`hookWrote` in the JSON), so something overwrote `package.json` afterwards. Inferred: the manager saves the manifest after lifecycle scripts.
- **pnpm 9.15.9 and 10.34.10**: the hook did not run again on reinstall. A one-off diagnostic rerun with `npm_config_side_effects_cache=false` made it run and the wrap survive (9.15.9 both modes, 10.34.10 approved). So the side-effects cache is the cause of the skip. With default settings, do not count on a reinstall to fix these.
- **Yarn PnP, "ran no, survived yes"**: the wrap is left over from add; the hook did not run again. A diagnostic rerun that also deleted `.yarn/install-state.gz` made it run.
- The diagnostic reruns used a temporary edit of the script and are not part of it.
- **pnpm 11.29.1 and 12.30.1 (default)**: `add` and `install` exit 1 with `ERR_PNPM_IGNORED_BUILDS`. Shipping any `postinstall` makes the install command fail for these users until they approve or deny it.

## What "approved" means

The config the script writes before `add`. `<name>` is `sc-probe-dummy`, `<tgz>` is `sc-probe-dummy-0.0.0.tgz`.

| manager | exact config |
|---|---|
| npm 11.21.3, Yarn 1.22.22, pnpm 9.15.9 | none; approved is identical to default |
| npm 12.2.3 | `package.json`: `"allowScripts": { "file:<tgz>": true }` |
| Yarn 4.13.0, 4.19.0 | `.yarnrc.yml`: `enableScripts: true`; `package.json`: `"dependenciesMeta": { "<name>": { "built": true } }` |
| pnpm 10.34.10 | `package.json`: `"pnpm": { "onlyBuiltDependencies": ["<name>", "<name>@file:<tgz>"] }` |
| pnpm 11.29.1, 12.30.1 | `pnpm-workspace.yaml`: `allowBuilds:` with `<name>: true` and `"<name>@file:<tgz>": true` |
| Bun 1.4.5 | `package.json`: `"trustedDependencies": ["<name>"]` |

`enableScripts: true` enables scripts for all dependencies. [Spec §4.3](stack-update-checker-spec.md) says not to ask users to do that, so do not recommend this Yarn config to users.

## Fallback for every non-passing cell

The commands come from spec §4.3 (the Bun one does not). `packages/npm/launcher.pm.test.mjs` proves `npm exec -- stack-check init` (npm 11.21.3), `yarn stack-check init` (Yarn 1.22.22) and `bunx stack-check init` (Bun 1.4.5), each after `add -D` of a local tarball. **The other cells are untested**: npm 12, Yarn 4 and every pnpm version.

| cell | fallback |
|---|---|
| npm 12.2.3 default | approval step above, or `npm exec -- stack-check init` |
| Yarn 4.19.0 default, both linkers | `yarn stack-check init` |
| pnpm 9.15.9, default and approved | `pnpm exec stack-check init` |
| pnpm 10.34.10, 11.29.1, 12.30.1, default | `pnpm exec stack-check init` (approval alone does not pass on add) |
| pnpm 10.34.10, 11.29.1, 12.30.1, approved | `pnpm exec stack-check init` |
| Bun 1.4.5, default and approved | `bunx stack-check init` |

## Limits

- Only a local `file:` tarball was installed. Registry installs are untested, including how approval keys look for them.
- The pnpm, Yarn and Bun approval settings were not checked against vendor documentation.
- Yarn's `dependenciesMeta` was not isolated from `enableScripts`, so it is unknown which one does the work.
- Linux only.
- Approval was set before `add`. Approving after a blocked install was not tested.
- Reinstall was tested only with `node_modules` deleted, not as a no-op `install` over an existing tree.
- Only the listed versions were probed.

## How to rerun

Needs network, plus `npm` 11.21.3, `yarn` 1.22.22 and `bun` 1.4.5 on `PATH` (other versions are fetched through `npm exec`).

```sh
node --test scripts/*.test.mjs
node scripts/probe-install-hooks.mjs --out results.json
node scripts/probe-install-hooks.mjs --only pnpm
```

The three local-binary cells are labelled with the versions above but the script does not verify them.

## Gate verdict (spec Phase 0)

- **Install-only activation on at least one configuration, no manual script edits: met.** npm 11.21.3, Yarn 1.22.22 and Yarn 4.13.0 (both linkers) pass with default settings; npm 12.2.3 and Yarn 4.19.0 pass with the approval above.
- **Unsupported cases reported with a one-command fallback: partly proven** (tested on npm 11.21.3, Yarn 1.22.22 and Bun 1.4.5 only).
- **Application launches even when the checker fails: met on Linux** with a fake checker, absent or exiting 1 (`launcher.test.mjs`, test 11). Not tested by this probe.
- **Overall: not yet passed.** The install-hook part is feasible; universal install-only activation is not.
