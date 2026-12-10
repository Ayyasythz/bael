'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const readline = require('node:readline');
const { spawn, spawnSync } = require('node:child_process');
const { scan, rank } = require('./scan');
const { formatReport } = require('./report');
const { checkOnline } = require('./online');
const { findReal } = require('./shim');
const state = require('./state');

const NPM_INSTALL = new Set([
  'install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'add',
  'ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean', 'install-test', 'it', 'install-ci-test', 'cit',
  'update', 'up', 'upgrade', 'udpate', 'rebuild', 'rb', 'link', 'ln',
]);
const NPM_RUN = new Set(['run', 'run-script', 'rum', 'urn', 'start', 'test', 't', 'tst', 'restart', 'stop', 'exec', 'x']);
const YARN_INSTALL = new Set(['install', 'add', 'upgrade', 'up', 'import']);
const YARN_RUN = new Set(['run', 'start', 'test', 'exec', 'node']);
const PNPM_INSTALL = new Set(['install', 'i', 'add', 'update', 'up', 'upgrade', 'rebuild', 'rb', 'import', 'link', 'ln', 'install-test', 'it']);
const PNPM_RUN = new Set(['run', 'run-script', 'start', 'test', 't', 'exec']);
const BUN_INSTALL = new Set(['install', 'i', 'add', 'a', 'update']);
const BUN_RUN = new Set(['run', 'test', 'start']);

function findProjectRoot(cwd) {
  let dir = path.resolve(cwd);
  const stop = new Set([path.parse(dir).root, os.homedir()]);
  while (true) {
    if (fs.existsSync(path.join(dir, 'package.json'))) return dir;
    if (stop.has(dir)) return null;
    dir = path.dirname(dir);
  }
}

function scriptNames(root) {
  try {
    return new Set(Object.keys(JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).scripts || {}));
  } catch {
    return new Set();
  }
}

function classify(pm, args, root) {
  if (args.some((a) => a === '-g' || a === '--global' || a === '--version' || a === '-v' || a === '--help' || a === '-h')) return null;
  const sub = args.find((a) => !a.startsWith('-'));
  const scripts = () => scriptNames(root);
  switch (pm) {
    case 'npm':
      if (NPM_INSTALL.has(sub)) return 'install';
      if (NPM_RUN.has(sub)) return 'run';
      return null;
    case 'yarn':
      if (sub === undefined || YARN_INSTALL.has(sub)) return 'install';
      if (YARN_RUN.has(sub) || scripts().has(sub)) return 'run';
      return null;
    case 'pnpm':
      if (PNPM_INSTALL.has(sub)) return 'install';
      if (PNPM_RUN.has(sub) || (sub && scripts().has(sub))) return 'run';
      return null;
    case 'bun':
      if (BUN_INSTALL.has(sub)) return 'install';
      if (BUN_RUN.has(sub) || (sub && scripts().has(sub)) || /\.[cm]?[jt]sx?$/.test(sub || '')) return 'run';
      return null;
    default:
      return null;
  }
}

function isYarnBerry(real, root) {
  if (fs.existsSync(path.join(root, '.yarnrc.yml'))) return true;
  const r = spawnSync(real, ['--version'], { encoding: 'utf8', env: { ...process.env, BAEL_ACTIVE: '1' }, cwd: os.tmpdir() });
  return /^[2-9]\./.test((r.stdout || '').trim());
}

function safeInvocation(pm, real, args, root) {
  const env = { npm_config_ignore_scripts: 'true', npm_config_node_options: '', npm_config_git: 'git' };
  let extra = ['--ignore-scripts'];
  if (pm === 'pnpm') extra.push('--ignore-pnpmfile');
  if (pm === 'yarn') {
    if (isYarnBerry(real, root)) {
      extra = [];
      env.YARN_ENABLE_SCRIPTS = 'false';
    } else {
      env.YARN_IGNORE_PATH = '1';
    }
  }
  return { args: [...args, ...extra], env };
}

function run(real, args, extraEnv = {}) {
  const child = spawn(real, args, { stdio: 'inherit', env: { ...process.env, ...extraEnv, BAEL_ACTIVE: '1' } });
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => child.kill(sig));
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    else process.exit(code ?? 1);
  });
  child.on('error', (e) => {
    console.error(`bael: failed to run ${real}: ${e.message}`);
    process.exit(127);
  });
}

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((resolve) => rl.question(question, (a) => {
    rl.close();
    resolve(a.trim().toLowerCase());
  }));
}

async function guard(pm, args) {
  const real = findReal(pm);
  if (!real) {
    console.error(`bael: real ${pm} not found on PATH`);
    process.exit(127);
  }
  if (process.env.BAEL_ACTIVE || process.env.BAEL_SKIP === '1') return run(real, args);

  const root = findProjectRoot(process.cwd());
  const kind = root && classify(pm, args, root);
  if (!kind || state.isTrusted(root)) return run(real, args);

  const report = await checkOnline(scan(root));
  if (state.isApproved(root, report.fingerprint)) return run(real, args);

  const blocking = report.findings.filter((f) => rank(f.severity) >= rank('high'));
  if (!blocking.length) {
    const medium = report.findings.filter((f) => f.severity === 'medium').length;
    if (medium) console.error(`bael: ${medium} medium-severity finding(s) in this project. Details: bael scan`);
    return run(real, args);
  }

  console.error(formatReport(report, { minSeverity: 'medium' }));
  console.error('');

  const interactive = process.stdin.isTTY && process.stderr.isTTY;
  if (!interactive) {
    console.error(`bael: BLOCKED ${pm} ${args.join(' ')}. Review the findings above; to run it anyway: BAEL_SKIP=1 ${pm} ${args.join(' ')}`);
    process.exit(1);
  }

  const critical = report.max >= rank('critical');
  const uncovered = report.findings.filter((f) => rank(f.severity) >= rank('high') && !f.safeModeCovers);
  const offerSafe = kind === 'install' && !uncovered.length;

  const options = ['[b] abort (default)'];
  if (offerSafe) options.push('[a] safe install: no lifecycle scripts');
  options.push('[l] continue as is', '[p] always trust this project');
  console.error(options.join('   '));
  if (kind === 'install' && uncovered.length) {
    console.error('Safe install unavailable: these findings still execute with scripts disabled:');
    for (const f of uncovered) console.error(`  - ${f.file}: ${f.message}`);
  }
  if (kind === 'run') console.error(`Note: "${pm} ${args.join(' ')}" runs this project's code directly.`);

  const choice = await ask('Choice: ');
  if (offerSafe && choice === 'a') {
    const safe = safeInvocation(pm, real, args, root);
    console.error(`bael: running ${pm} ${safe.args.join(' ')} (lifecycle scripts disabled)`);
    return run(real, safe.args, safe.env);
  }
  if (choice === 'l' || choice === 'p') {
    if (critical) {
      const confirm = await ask('There are CRITICAL findings. Type "yes" to continue: ');
      if (confirm !== 'yes') return abort();
    }
    if (choice === 'p') state.trust(root);
    else state.approve(root, report.fingerprint);
    return run(real, args);
  }
  return abort();
}

function abort() {
  console.error('bael: aborted. Nothing was run.');
  process.exit(1);
}

module.exports = { guard, classify, findProjectRoot, safeInvocation };
