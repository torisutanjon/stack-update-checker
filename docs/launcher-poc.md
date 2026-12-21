# Launcher PoC (SUC-002)

Code: `packages/npm/launcher.mjs`. Tests: `launcher.test.mjs` and `launcher.pm.test.mjs` beside it.

## CLI

- `stack-check init [script]`: wrap a `package.json` script (default `dev`).
- `stack-check remove [script]`: restore it.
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
2. On Windows, Node's default shell.
3. Under Bun (`npm_config_user_agent` starts with `bun/`), the first `bash` on `PATH`, else `sh`.
4. Under Yarn (`npm_config_user_agent` starts with `yarn/`), `/bin/sh`, as Yarn 1 does.
5. Otherwise `sh`.

## Signals

SIGINT, SIGTERM and SIGHUP are forwarded to the shell and all its descendants. When stdin is a TTY, SIGINT is not forwarded: Ctrl+C already reaches the whole terminal group.

## Fail-open

`stack-check-scan` is started beside the app, with its output sent to stderr. If it is absent or fails, the app is unaffected. It is killed when the app exits, and is not started when `CI` is set.

This covers the checker only. If the stored original or `.stack-check/run.mjs` is missing, the script fails.

## Unwrap rules

- No stored original: nothing changes in `package.json`.
- Script still equals the wrapper: the original is restored.
- Script edited after `init` but still calling `.stack-check/run.mjs` (e.g. `--port 3` appended): nothing changes, the stored original and `.stack-check/` are kept, and the warning names the original to restore by hand.
- Script replaced after `init` (no longer calls `.stack-check/run.mjs`): your version is kept, the stored original is dropped, and a warning is printed.
- `init` on an edited wrapper fails and writes nothing: restore the script to the wrapper, then run `remove`.
- `.stack-check/` is deleted once no stored original remains.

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

- `init` refuses to run on Windows: the argument quoting is POSIX and unsafe under `cmd.exe`. `remove` still works.
- The checker is killed on app exit, but its own child processes are not.
- Linux/WSL, dash, Node 26 only. macOS, busybox, Windows, Node 18 untested. Yarn 2+, pnpm, npm 12 untested.
- SIGTERM sent to the package manager orphans the app, with or without the wrapper.
- When a shell stays between the launcher and the app, the launcher can return before the app finishes its shutdown cleanup, because the shell dies first. The app's exit code is then lost (measured for SIGTERM; inferred for Ctrl+C).
- Signal forwarding finds descendants with `ps`. Without it, and on Windows, only the shell is signalled.
- With a TTY, SIGINT sent to the launcher pid alone is not forwarded.
- No workspace or root detection: commands act on the current directory.
- No `postinstall` auto-wrap.
- Concurrent `package.json` writers: last write wins.
- `remove` deletes `.stack-check/` even if its contents were edited.
