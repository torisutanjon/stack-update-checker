#!/usr/bin/env node
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { constants } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

export const NAME = 'stack-update-checker'; // PLACEHOLDER: final name is the maintainer's choice
export const VENDORED = '.stack-check/run.mjs';
export const KEY = 'stackUpdateChecker';
export const CHECKER = 'stack-check-scan';
const MANUAL = ['check', 'status', 'security', 'sources', 'cache']; // answered by the checker itself
const USAGE = 'usage: stack-check init|remove [script] | enable | disable | doctor | check [--force] | status | security | sources | cache clear | run <script> [args...] | run -- <command...> | --help | --version';
const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'];
export const STOP_WAIT_MS = 10000;

export function wrapperFor(script) {
  if (!/^[\w:.-]+$/.test(script)) throw new Error(`unsupported script name "${script}"`);
  return `node ${VENDORED} run ${script}`;
}

export function shellQuote(arg) {
  return /^[\w\-./:=@%^,+]+$/.test(arg) ? arg : `'${arg.replaceAll("'", `'\\''`)}'`;
}

// cmd.exe expands %VAR% even inside quotes, so some arguments cannot be passed at all
export function cmdQuote(arg) {
  if (/["%\r\n]/.test(arg)) throw new Error('this argument cannot be passed on Windows');
  return /^[\w\-./:=@,+\\]+$/.test(arg) ? arg : `"${arg.replace(/\\+$/, '$&$&')}"`;
}

export function wrapPkg(pkg, script = 'dev') {
  const command = pkg.scripts?.[script];
  if (typeof command !== 'string') throw new Error(`no "${script}" script`);
  const wrapper = wrapperFor(script);
  if (command === wrapper) return { pkg, changed: false };
  if (command.includes(VENDORED)) {
    throw new Error(`"${script}" already wrapped and edited; restore the script to \`${wrapper}\` then run remove`);
  }
  return {
    pkg: {
      ...pkg,
      scripts: { ...pkg.scripts, [script]: wrapper },
      [KEY]: { ...pkg[KEY], originalScripts: { ...pkg[KEY]?.originalScripts, [script]: command } },
    },
    changed: true,
  };
}

export function unwrapPkg(pkg, script = 'dev') {
  const command = pkg[KEY]?.originalScripts?.[script];
  if (typeof command !== 'string') return { pkg, changed: false };
  const current = pkg.scripts?.[script];
  const wrapped = current === wrapperFor(script);
  if (!wrapped && current?.includes(VENDORED)) {
    // the record is the only copy of the original, so keep it
    return { pkg, changed: false, warning: `"${script}" still calls ${VENDORED} but was edited; restore it by hand to: ${command}` };
  }
  const out = structuredClone(pkg);
  delete out[KEY].originalScripts[script];
  if (Object.keys(out[KEY].originalScripts).length === 0) delete out[KEY].originalScripts;
  if (Object.keys(out[KEY]).length === 0) delete out[KEY];
  if (!wrapped) {
    return { pkg: out, changed: true, warning: `"${script}" script was edited after init; keeping your version` };
  }
  out.scripts[script] = command;
  return { pkg: out, changed: true };
}

export function setEnabled(pkg, on) {
  if (on ? pkg[KEY]?.enabled === undefined : pkg[KEY]?.enabled === false) return { pkg, changed: false };
  const out = structuredClone(pkg);
  out[KEY] = { ...out[KEY], enabled: false };
  if (on) {
    delete out[KEY].enabled;
    if (Object.keys(out[KEY]).length === 0) delete out[KEY];
  }
  return { pkg: out, changed: true };
}

// only the installed platform package, never PATH
export function checkerPath(dir) {
  try {
    const main = createRequire(join(dir, 'package.json')).resolve(`${NAME}/package.json`);
    const pkg = createRequire(main).resolve(`${NAME}-${process.platform}-${process.arch}/package.json`);
    return join(dirname(pkg), CHECKER + (process.platform === 'win32' ? '.exe' : ''));
  } catch {
    return undefined;
  }
}

export function readPkg(dir) {
  let text = readFileSync(join(dir, 'package.json'), 'utf8');
  const bom = text.startsWith('\uFEFF');
  if (bom) text = text.slice(1);
  return { pkg: JSON.parse(text), indent: text.match(/^[ \t]+/m)?.[0] ?? 2, crlf: text.includes('\r\n'), bom };
}

export function writePkg(dir, pkg, { indent, crlf, bom }) {
  const file = realpathSync(join(dir, 'package.json')); // a symlink must stay a symlink
  let text = JSON.stringify(pkg, null, indent);
  if (readFileSync(file, 'utf8').endsWith('\n')) text += '\n';
  if (crlf) text = text.replaceAll('\n', '\r\n');
  if (bom) text = '\uFEFF' + text;
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(tmp, text, { flag: 'wx', mode: statSync(file).mode });
    renameSync(tmp, file);
  } finally {
    rmSync(tmp, { force: true });
  }
}

// the shell the package manager itself would run the script with
export function scriptShell(env = process.env) {
  if (env.npm_config_script_shell) return env.npm_config_script_shell;
  if (process.platform === 'win32') return true;
  if (env.npm_config_user_agent?.startsWith('bun/')) {
    const dirs = (env.PATH ?? '').split(delimiter).filter(Boolean);
    return dirs.map((dir) => join(dir, 'bash')).find((file) => existsSync(file)) ?? 'sh';
  }
  if (env.npm_config_user_agent?.startsWith('yarn/')) return '/bin/sh'; // Yarn 1
  return 'sh';
}

// every transitive child of pid; [] when ps cannot tell (or on win32).
// ownGroup: only those in this process's group, the ones a terminal's Ctrl+C reached
function descendants(pid, ownGroup = false) {
  if (process.platform === 'win32') return [];
  try {
    const rows = execFileSync('ps', ['-A', '-o', 'pid=,ppid=,pgid='], { encoding: 'utf8' })
      .trim()
      .split('\n')
      .map((line) => line.trim().split(/\s+/).map(Number));
    const found = [pid];
    for (const parent of found) for (const [child, ppid] of rows) if (ppid === parent) found.push(child);
    if (!ownGroup) return found.slice(1);
    const groups = new Map(rows.map(([id, , group]) => [id, group]));
    return found.slice(1).filter((id) => groups.get(id) === groups.get(process.pid));
  } catch {
    return [];
  }
}

// kill(0) also succeeds on a zombie, which nothing may ever reap (a container without an init)
function alive(pid) {
  try {
    process.kill(pid, 0);
  } catch {
    return false; // gone, or the pid now belongs to someone else
  }
  try {
    return !readFileSync(`/proc/${pid}/stat`, 'utf8').includes(') Z ');
  } catch {
    return true; // no /proc
  }
}

// the shell may stay between us and the app, so signal everything below it, now or seen before
function signalTree(app, signal, seen) {
  const below = new Set([...seen, ...descendants(app.pid)]); // before any kill: orphans get reparented
  app.kill(signal);
  for (const pid of below) {
    try {
      process.kill(pid, signal);
    } catch (error) {
      if (error.code !== 'ESRCH' && error.code !== 'EPERM') throw error;
    }
  }
  return below;
}

// script '--': args are the command itself
export function run(dir, script, args, stopWaitMs = STOP_WAIT_MS) {
  const { pkg } = readPkg(dir);
  const shell = scriptShell();
  const quote = shell === true ? cmdQuote : shellQuote; // true: cmd.exe
  const given = script === '--';
  const original = given ? args.map(quote).join(' ') : pkg[KEY]?.originalScripts?.[script];
  if (typeof original !== 'string') {
    console.error(`stack-check: no stored "${script}" script; run \`stack-check init\``);
    process.exit(1);
  }
  const rest = given ? [] : args;
  const app = spawn(original + rest.map((a) => ' ' + quote(a)).join(''), { stdio: 'inherit', shell });
  let checker;
  const binary = checkerPath(dir);
  if (binary && !process.env.CI && process.env.NODE_ENV !== 'production' && pkg[KEY]?.enabled !== false) {
    try {
      checker = spawn(binary, [], { stdio: ['pipe', 2, 2] });
      checker.on('error', () => {});
    } catch {
      // the checker must never affect the app
    }
  }
  const seen = new Set();
  let signalled = false;
  const forwards = SIGNALS.map((signal) => [
    signal,
    () => {
      // Windows delivers Ctrl+C to the whole console itself; kill() there would end the app outright
      if (process.platform === 'win32') return;
      signalled = true;
      // Ctrl+C already reached the whole terminal group; only note who has to finish
      const direct = signal !== 'SIGINT' || !process.stdin.isTTY;
      for (const pid of direct ? signalTree(app, signal, seen) : descendants(app.pid, true)) seen.add(pid);
    },
  ]);
  for (const [signal, forward] of forwards) process.on(signal, forward);
  const finish = (code, signal) => {
    if (!signal) process.exit(code);
    for (const [name, forward] of forwards) process.off(name, forward);
    process.exitCode = 128 + constants.signals[signal]; // used only if the signal does not end us
    process.kill(process.pid, signal);
  };
  app.on('exit', (code, signal) => {
    checker?.kill();
    // bounded: a descendant may ignore the signal
    const deadline = Date.now() + stopWaitMs;
    const wait = () => {
      if (signalled && Date.now() < deadline && [...seen].some(alive)) setTimeout(wait, 50);
      else finish(code, signal);
    };
    wait();
  });
  app.on('error', (error) => {
    console.error(`stack-check: ${error.message}`);
    process.exit(1);
  });
}

// the exit status is the checker's: 0 done, 1 could not run, 2 usage
function manual(dir, argv) {
  const binary = checkerPath(dir);
  if (!binary) {
    try {
      readPkg(dir); // a broken package.json also stops the lookup
    } catch (error) {
      if (error.code !== 'ENOENT') {
        console.error(`stack-check: package.json is not readable: ${error.message}`);
        process.exitCode = 1;
        return;
      }
    }
    console.error(`stack-check: checker not installed for ${process.platform}-${process.arch}; run stack-check doctor`);
    process.exitCode = 1;
    return;
  }
  const { status, error } = spawnSync(binary, argv, { cwd: dir, stdio: 'inherit' });
  if (error) console.error(`stack-check: ${error.message}`);
  process.exitCode = status ?? 1;
}

export function doctor(dir) {
  const lines = [];
  const check = (ok, text) => lines.push({ ok, text });
  let pkg;
  try {
    pkg = readPkg(dir).pkg;
    check(true, 'package.json is readable');
  } catch (error) {
    check(false, `package.json is not readable: ${error.message}`);
    return lines;
  }
  const scripts = Object.keys(pkg[KEY]?.originalScripts ?? {});
  const wrapped = scripts.length > 0 && scripts.every((script) => pkg.scripts?.[script] === wrapperFor(script));
  check(wrapped, wrapped ? `wrapped: ${scripts.join(', ')}` : 'no wrapped script; run stack-check init');
  const copy = join(dir, VENDORED);
  const same = existsSync(copy) && readFileSync(fileURLToPath(import.meta.url)).equals(readFileSync(copy));
  check(same, same ? `${VENDORED} is current` : `${VENDORED} is missing or differs from this launcher; run stack-check init`);
  const enabled = pkg[KEY]?.enabled !== false;
  check(enabled, enabled ? 'checks are enabled' : 'checks are disabled; run stack-check enable');

  const name = `${NAME}-${process.platform}-${process.arch}`;
  const binary = checkerPath(dir);
  if (!binary) {
    const musl = process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime;
    check(false, `platform package ${name} not found${musl ? ' (musl Linux is not supported)' : ''}`);
    return lines;
  }
  check(true, `platform package ${name} found`);
  try {
    const { version } = JSON.parse(readFileSync(join(dirname(binary), 'package.json'), 'utf8'));
    const out = execFileSync(binary, ['--version'], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    const ok = out === `${CHECKER} ${version}`;
    check(ok, ok ? out : `checker reports "${out}", its package is ${version}`);
  } catch (error) {
    check(false, `checker does not run: ${error.message}`);
  }
  return lines;
}

export function main(argv, dir = process.cwd()) {
  const [command, script] = argv;
  if (command === 'init') {
    if (!existsSync(join(dir, 'package.json'))) throw new Error('no package.json here');
    const fmt = readPkg(dir);
    const { pkg, changed } = wrapPkg(fmt.pkg, script); // throws before anything is created
    mkdirSync(join(dir, '.stack-check'), { recursive: true });
    const self = readFileSync(fileURLToPath(import.meta.url));
    const copy = join(dir, VENDORED);
    if (!existsSync(copy) || !self.equals(readFileSync(copy))) writeFileSync(copy, self);
    if (changed) writePkg(dir, pkg, fmt);
    console.log(changed ? 'stack-check: initialized' : 'stack-check: already initialized');
  } else if (command === 'remove') {
    const fmt = readPkg(dir);
    const { pkg, changed, warning } = unwrapPkg(fmt.pkg, script);
    if (changed) writePkg(dir, pkg, fmt);
    if (warning) console.error(`stack-check: ${warning}`);
    if (!pkg[KEY]?.originalScripts) rmSync(join(dir, '.stack-check'), { recursive: true, force: true });
    if (changed || !warning) console.log(changed ? 'stack-check: removed' : 'stack-check: nothing to remove');
  } else if (command === 'enable' || command === 'disable') {
    const fmt = readPkg(dir);
    const { pkg, changed } = setEnabled(fmt.pkg, command === 'enable');
    if (changed) writePkg(dir, pkg, fmt);
    console.log(`stack-check: ${changed ? '' : 'already '}${command}d`);
  } else if (command === 'doctor') {
    const lines = doctor(dir);
    for (const { ok, text } of lines) console.log(`${ok ? 'ok  ' : 'FAIL'} ${text}`);
    if (lines.some((line) => !line.ok)) process.exitCode = 1;
  } else if (command === '--help') {
    console.log(USAGE);
  } else if (command === '--version') {
    console.log(`${NAME} ${JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version}`);
  } else if (MANUAL.includes(command) && (command !== 'cache' || script === 'clear')) {
    manual(dir, argv);
  } else if (command === 'run' && script && (script !== '--' || argv.length > 2)) {
    run(dir, script, argv.slice(2));
  } else {
    console.error(USAGE);
    process.exitCode = 2;
  }
}

// .bin entries are symlinks, so compare real paths
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`stack-check: ${error.message}`);
    process.exit(1);
  }
}
