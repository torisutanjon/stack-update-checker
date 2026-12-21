#!/usr/bin/env node
// Probes whether a dependency's postinstall can wrap the consumer's dev script, per package manager.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const MARKER = 'SC_PROBE_WRAPPED ';
export const DUMMY = 'sc-probe-dummy';

const TARBALL = `${DUMMY}-0.0.0.tgz`;
// pnpm matches file: dependencies by this id, not by bare name (see its ERR_PNPM_IGNORED_BUILDS output).
const FILE_ID = `${DUMMY}@file:${TARBALL}`;
const RECORD = '.sc-probe-record.json';
const ORIGINAL_DEV = `node -e "console.log('a b')" && echo "x y" $FOO`;

export function wrapDev(pkg) {
  const dev = pkg?.scripts?.dev;
  if (typeof dev !== 'string' || dev.startsWith(MARKER)) return pkg;
  return { ...pkg, scripts: { ...pkg.scripts, dev: MARKER + dev } };
}

export function classify(record, finalPkg, originalDev) {
  return {
    hookRan: !!record,
    hookWrote: record?.wrote === true,
    survived: finalPkg?.scripts?.dev === MARKER + originalDev,
  };
}

export function isolatedEnv(base, tmp) {
  const env = { ...base };
  for (const key of Object.keys(env)) {
    if (/^npm_(config|package|lifecycle)_/i.test(key) || key === 'CI') delete env[key];
  }
  return {
    ...env,
    HOME: join(tmp, 'home'),
    XDG_CONFIG_HOME: join(tmp, 'xdg-config'),
    XDG_CACHE_HOME: join(tmp, 'xdg-cache'),
    XDG_DATA_HOME: join(tmp, 'xdg-data'),
    npm_config_cache: join(tmp, 'npm-cache'),
    BUN_INSTALL_CACHE_DIR: join(tmp, 'bun-cache'),
    npm_config_userconfig: join(tmp, '.npmrc'),
  };
}

export function hookSource() {
  return `const fs = require('node:fs');
const path = require('node:path');
const MARKER = ${JSON.stringify(MARKER)};
${wrapDev}
try {
  const cwd = process.cwd();
  const parts = cwd.split(path.sep);
  const at = parts.indexOf('node_modules');
  const root = process.env.INIT_CWD || (at > 0 ? parts.slice(0, at).join(path.sep) : cwd);
  let wrote = false;
  try {
    const file = path.join(root, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    const next = wrapDev(pkg);
    if (next !== pkg) {
      fs.writeFileSync(file + '.sc-probe-tmp', JSON.stringify(next, null, 2) + '\\n');
      fs.renameSync(file + '.sc-probe-tmp', file);
      wrote = true;
    }
  } catch {}
  const { INIT_CWD, npm_config_user_agent, npm_lifecycle_event } = process.env;
  fs.writeFileSync(path.join(root, ${JSON.stringify(RECORD)}), JSON.stringify({ wrote, root, cwd, INIT_CWD, npm_config_user_agent, npm_lifecycle_event }));
} catch {}
`;
}

const projectDir = (tmp) => join(tmp, 'project');
const SPEC = `file:./${TARBALL}`;
const local = (bin) => (args) => [bin, args];
const viaExec = (pkg, bin) => (args) => ['npm', ['exec', '--yes', `--package=${pkg}`, '--', bin, ...args]];

function editPackage(tmp, extra) {
  const file = join(projectDir(tmp), 'package.json');
  writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), ...extra }, null, 2) + '\n');
}

const noSetup = () => {};
// npm matches file: tarballs by resolved spec, not by package name (arborist lib/script-allowed.js).
const npmApprove = (tmp, mode) => {
  if (mode === 'approved') editPackage(tmp, { allowScripts: { [`file:${TARBALL}`]: true } });
};
const pnpm10Approve = (tmp, mode) => {
  if (mode === 'approved') editPackage(tmp, { pnpm: { onlyBuiltDependencies: [DUMMY, FILE_ID] } });
};
const pnpmAllowBuilds = (tmp, mode) => {
  if (mode === 'approved') writeFileSync(join(projectDir(tmp), 'pnpm-workspace.yaml'), `allowBuilds:\n  ${DUMMY}: true\n  "${FILE_ID}": true\n`);
};
const bunApprove = (tmp, mode) => {
  if (mode === 'approved') editPackage(tmp, { trustedDependencies: [DUMMY] });
};
const yarnBerry = (linker) => (tmp, mode) => {
  const approved = mode === 'approved';
  writeFileSync(join(projectDir(tmp), 'yarn.lock'), '');
  writeFileSync(
    join(projectDir(tmp), '.yarnrc.yml'),
    `nodeLinker: ${linker}\nenableTelemetry: false\n${approved ? 'enableScripts: true\n' : ''}`,
  );
  if (approved) editPackage(tmp, { dependenciesMeta: { [DUMMY]: { built: true } } });
};

export const MATRIX = [
  { pm: 'npm', version: '11.21.3', cmd: local('npm'), setup: noSetup },
  { pm: 'npm', version: '12.2.3', cmd: viaExec('npm@12.2.3', 'npm'), setup: npmApprove },
  { pm: 'yarn', version: '1.22.22', cmd: local('yarn'), setup: noSetup },
  ...['4.13.0', '4.19.0'].flatMap((version) =>
    ['node-modules', 'pnp'].map((linker) => ({
      pm: 'yarn', version, linker, cmd: viaExec(`@yarnpkg/cli-dist@${version}`, 'yarn'), spec: `${DUMMY}@${SPEC}`, setup: yarnBerry(linker),
    })),
  ),
  { pm: 'pnpm', version: '9.15.9', cmd: viaExec('pnpm@9.15.9', 'pnpm'), setup: noSetup },
  { pm: 'pnpm', version: '10.34.10', cmd: viaExec('pnpm@10.34.10', 'pnpm'), setup: pnpm10Approve },
  { pm: 'pnpm', version: '11.29.1', cmd: viaExec('pnpm@11.29.1', 'pnpm'), setup: pnpmAllowBuilds },
  { pm: 'pnpm', version: '12.30.1', cmd: viaExec('pnpm@12.30.1', 'pnpm'), setup: pnpmAllowBuilds },
  { pm: 'bun', version: '1.4.5', cmd: local('bun'), setup: bunApprove },
];

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function tail(result) {
  const text = result.stderr?.trim() || result.stdout?.trim() || result.error?.message || '';
  return text.split('\n').slice(-5).join('\n');
}

async function runCell(cell, mode) {
  const tmp = mkdtempSync(join(tmpdir(), 'sc-probe-'));
  try {
    const project = projectDir(tmp);
    const dummy = join(tmp, 'dummy');
    for (const dir of [project, dummy, join(tmp, 'home')]) mkdirSync(dir);
    writeFileSync(join(tmp, '.npmrc'), '');
    writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'sc-probe-fixture', version: '1.0.0', private: true, scripts: { dev: ORIGINAL_DEV } }, null, 2) + '\n');
    writeFileSync(join(dummy, 'package.json'), JSON.stringify({ name: DUMMY, version: '0.0.0', scripts: { postinstall: 'node postinstall.js' } }));
    writeFileSync(join(dummy, 'postinstall.js'), hookSource());
    const env = isolatedEnv(process.env, tmp);
    const pack = spawnSync('npm', ['pack', '--pack-destination', project], { cwd: dummy, env, encoding: 'utf8', timeout: 180_000 });
    if (pack.status !== 0) throw new Error(`npm pack failed: ${tail(pack)}`);
    cell.setup(tmp, mode);
    const phase = (args) => {
      const [bin, argv] = cell.cmd(args);
      const result = spawnSync(bin, argv, { cwd: project, env, encoding: 'utf8', timeout: 180_000 });
      const record = readJson(join(project, RECORD));
      const outcome = classify(record, readJson(join(project, 'package.json')), ORIGINAL_DEV);
      return { exit: result.status, stderrTail: tail(result), ...outcome, record };
    };
    const added = phase(['add', '-D', cell.spec ?? SPEC]);
    for (const name of ['node_modules', '.pnp.cjs', RECORD]) rmSync(join(project, name), { recursive: true, force: true });
    const again = phase(['install']);
    return {
      pm: cell.pm, version: cell.version, linker: cell.linker ?? '-', mode, ...added,
      reinstallExit: again.exit, reinstallRan: again.hookRan, reinstallSurvived: again.survived,
      reinstallStderrTail: again.stderrTail, reinstallRecord: again.record,
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function verdict(row) {
  if (row.exit !== 0 || !row.hookRan) return 'blocked';
  return row.survived ? 'pass' : 'fail';
}

async function main(argv) {
  const option = (name) => {
    const at = argv.indexOf(name);
    if (at === -1) return undefined;
    if (!argv[at + 1]) throw new Error(`${name} needs a value`);
    return argv[at + 1];
  };
  const only = option('--only');
  const out = option('--out');
  const cells = MATRIX.filter((cell) => !only || cell.pm === only);
  if (cells.length === 0) throw new Error(`no matrix cells for --only ${only}`);
  const columns = ['pm', 'version', 'linker', 'mode', 'exit', 'hookRan', 'hookWrote', 'survived', 'result', 'reinstallExit', 'reinstallRan', 'reinstallSurvived'];
  console.log(`| ${columns.join(' | ')} |\n|${columns.map(() => '---').join('|')}|`);
  const rows = [];
  for (const cell of cells) {
    for (const mode of ['default', 'approved']) {
      const row = await runCell(cell, mode);
      row.result = verdict(row);
      rows.push(row);
      console.log(`| ${columns.map((column) => row[column]).join(' | ')} |`);
    }
  }
  if (out) writeFileSync(out, JSON.stringify(rows, null, 2) + '\n');
}

if (import.meta.main) await main(process.argv.slice(2));
