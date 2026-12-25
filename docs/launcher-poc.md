# Launcher PoC (SUC-002)

Code: `packages/npm/launcher.mjs`. Tests: `launcher.test.mjs` and `launcher.pm.test.mjs` beside it.

## CLI

- `stack-check init [script]`: wrap a `package.json` script (default `dev`).
- `stack-check remove [script]`: restore it.
- `stack-check disable` / `enable`: turn the checker off (`stackUpdateChecker.enabled: false`) or back on.
- `stack-check doctor`: check the installation; exits 1 if any line fails.
- `stack-check run <script> [args...]`: run the stored original. The wrapper calls this.

Script names may use letters, digits, `_ : . -`.

## Storage

- `init` copies the launcher to `.stack-check/run.mjs`, so the wrapper still works after the package is uninstalled.
- The script becomes `node .stack-check/run.mjs run <script>`.
- The original is kept in `package.json` under `stackUpdateChecker.originalScripts`.
- A symlinked `package.json` stays a symlink; its target is rewritten.
- Indentation, CRLF, BOM and the final newline are preserved. The file is replaced by atomic rename.

## Running and shell choice

The stored command runs through a shell with extra arguments quoted and appended. stdio is inherited. The launcher exits with that shell's exit code or signal. The shell is:

1. `npm_config_script_shell`, if set.
2. On Windows, Node's default shell (`cmd.exe`). Arguments containing `"`, `%`, CR or LF cannot be passed and are refused.
3. Under Bun (`npm_config_user_agent` starts with `bun/`), the first `bash` on `PATH`, else `sh`.
4. Under Yarn (`npm_config_user_agent` starts with `yarn/`), `/bin/sh`, as Yarn 1 does.
5. Otherwise `sh`.

## Signals

SIGINT, SIGTERM and SIGHUP are forwarded to the shell and all its descendants. When stdin is a TTY, SIGINT is not forwarded: Ctrl+C already reaches the whole terminal group.

After a signal, the launcher waits for every process it saw below the shell to exit before it exits itself, so the app can finish its cleanup. There is no deadline.

On Windows nothing is forwarded: the console delivers Ctrl+C to every process itself.

## Fail-open

`stack-check-scan` from the installed platform package (`stack-update-checker-<platform>-<arch>`) is started beside the app, with its output sent to stderr. `PATH` is never searched. If it is absent or fails, the app is unaffected. It is killed when the app exits, and is not started when `CI` is set, `NODE_ENV` is `production`, or checks are disabled.

This covers the checker only. If the stored original or `.stack-check/run.mjs` is missing, the script fails.

## Unwrap rules

- No stored original: nothing changes in `package.json`.
- Script still equals the wrapper: the original is restored.
- Script edited after `init` but still calling `.stack-check/run.mjs` (e.g. `--port 3` appended): nothing changes, the stored original and `.stack-check/` are kept, and the warning names the original to restore by hand.
- Script replaced after `init` (no longer calls `.stack-check/run.mjs`): your version is kept, the stored original is dropped, and a warning is printed.
- `init` on an edited wrapper fails and writes nothing: restore the script to the wrapper, then run `remove`.
- `.stack-check/` is deleted once no stored original remains.

## Packages

`node scripts/build-packages.mjs [--out dist]` packs two tarballs: `stack-update-checker-<platform>-<arch>` with the binary built on this machine, and `stack-update-checker` with the launcher, which lists all six platform packages as `optionalDependencies`. There is no `postinstall` hook. Nothing is published.

## Results

Linux (WSL2), Node 26.

| check | npm 11.21.3 | Yarn 1.22.22 | Bun 1.4.5 |
|---|---|---|---|
| wrapped output equals baseline | pass | pass | pass |
| second `init` changes nothing | pass | pass | pass |
| after uninstall, output equals baseline | pass | pass | pass |
| `init` run as fallback command | pass | pass | pass |
| vendored `remove` restores | pass | pass | pass |

Fallback commands: `npm exec -- stack-check init`, `yarn stack-check init`, `bunx stack-check init`.

## Limits

- The checker is killed on app exit, but its own child processes are not.
- Tested on Linux/WSL (dash, Node 26) and, for `init`, arguments, exit code and `remove`, on Windows (Node 24). macOS only in CI; busybox, Node 18 untested. Yarn 2+, pnpm, npm 12 untested.
- SIGTERM sent to the package manager orphans the app, with or without the wrapper.
- The app's exit code is lost when a shell between it and the launcher dies of the signal first.
- A process below the shell that ignores the signal keeps the launcher waiting.
- Signal forwarding finds descendants with `ps`. Without it, and on Windows, only the shell is signalled.
- With a TTY, SIGINT sent to the launcher pid alone is not forwarded.
- No workspace or root detection: commands act on the current directory.
- No `postinstall` auto-wrap.
- Concurrent `package.json` writers: last write wins.
- `remove` deletes `.stack-check/` even if its contents were edited.
