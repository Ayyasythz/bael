'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const readline = require('node:readline');
const { spawn, spawnSync } = require('node:child_process');
const { scan, rank, Report, typosquatOf } = require('./scan');
const { formatReport } = require('./report');
const { checkOnline } = require('./online');
const { isVersion } = require('./lockfile');
const { findReal } = require('./shim');
const sandbox = require('./sandbox');
const state = require('./state');
const ecosystems = require('./ecosystems');

const NPM_INSTALL = new Set([
  'install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'add',
  'ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean', 'install-test', 'it', 'install-ci-test', 'cit',
  'update', 'up', 'upgrade', 'udpate', 'rebuild', 'rb', 'link', 'ln',
]);
const NPM_RUN = new Set(['run', 'run-script', 'rum', 'urn', 'start', 'test', 't', 'tst', 'restart', 'stop']);
const NPM_DLX = new Set(['exec', 'x']);
const YARN_INSTALL = new Set(['install', 'add', 'upgrade', 'up', 'import']);
const YARN_RUN = new Set(['run', 'start', 'test', 'exec', 'node']);
const PNPM_INSTALL = new Set(['install', 'i', 'add', 'update', 'up', 'upgrade', 'rebuild', 'rb', 'import', 'link', 'ln', 'install-test', 'it']);
const PNPM_RUN = new Set(['run', 'run-script', 'start', 'test', 't', 'exec']);
const BUN_INSTALL = new Set(['install', 'i', 'add', 'a', 'update']);
const BUN_RUN = new Set(['run', 'test', 'start']);
const BAEL_ROOT = path.resolve(__dirname, '..');
const NODE_NO_SCRIPT = new Set(['-e', '--eval', '-p', '--print', '-i', '--interactive', '-c', '--check', '-v', '--version', '-h', '--help']);
const NODE_FLAG_WITH_VALUE = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader', '-C', '--conditions', '--env-file', '--inspect-port', '--title', '--input-type', '--stack-size']);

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

function dlxSpecs(args) {
  const specs = [];
  let cmd = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') {
      cmd = cmd || args[i + 1] || null;
      break;
    }
    if (a === '-p' || a === '--package') specs.push(args[++i]);
    else if (a.startsWith('--package=')) specs.push(a.slice('--package='.length));
    else if (!a.startsWith('-')) {
      cmd = a;
      break;
    }
  }
  return (specs.length ? specs : [cmd]).filter(Boolean);
}

function nodeScript(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (NODE_NO_SCRIPT.has(a)) return null;
    if (NODE_FLAG_WITH_VALUE.has(a)) i++;
    else if (!a.startsWith('-')) return a;
  }
  return null;
}

function classify(tool, args, cwd) {
  const eco = ecosystems.forTool(tool);
  if (eco) {
    if (/^(--help|-h|--version|-V)$/.test(args[0] || '')) return null;
    const plan = eco.classify(tool, args, cwd);
    if (!plan || (!plan.root && !plan.specs?.length)) return null;
    return plan;
  }
  if (args.some((a) => a === '-g' || a === '--global' || a === '--version' || a === '-v' || a === '--help' || a === '-h') && tool !== 'node') return null;
  const sub = args.find((a) => !a.startsWith('-'));
  const after = () => args.slice(args.indexOf(sub) + 1);
  const project = (kind) => {
    const root = findProjectRoot(cwd);
    return root ? { kind, root } : null;
  };
  const dlx = (rest) => {
    const specs = dlxSpecs(rest);
    return specs.length ? { kind: 'dlx', root: findProjectRoot(cwd), specs } : null;
  };
  const scripts = () => scriptNames(findProjectRoot(cwd) || cwd);

  switch (tool) {
    case 'npm':
      if (NPM_INSTALL.has(sub)) return project('install');
      if (NPM_RUN.has(sub)) return project('run');
      if (NPM_DLX.has(sub)) return dlx(after());
      return null;
    case 'npx':
    case 'pnpx':
    case 'bunx':
      return dlx(args);
    case 'yarn':
      if (sub === 'dlx') return dlx(after());
      if (sub === undefined || YARN_INSTALL.has(sub)) return project('install');
      if (YARN_RUN.has(sub) || scripts().has(sub)) return project('run');
      return null;
    case 'pnpm':
      if (sub === 'dlx') return dlx(after());
      if (PNPM_INSTALL.has(sub)) return project('install');
      if (PNPM_RUN.has(sub) || (sub && scripts().has(sub))) return project('run');
      return null;
    case 'bun':
      if (sub === 'x') return dlx(after());
      if (BUN_INSTALL.has(sub)) return project('install');
      if (BUN_RUN.has(sub) || (sub && scripts().has(sub)) || /\.[cm]?[jt]sx?$/.test(sub || '')) return project('run');
      return null;
    case 'node': {
      if (args.includes('--run')) return project('run');
      const script = nodeScript(args);
      if (!script) return null;
      const abs = path.resolve(cwd, script);
      if (abs.split(path.sep).includes('node_modules') || abs.startsWith(BAEL_ROOT + path.sep)) return null;
      let base;
      try {
        base = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
      } catch {
        return null;
      }
      const root = findProjectRoot(base);
      return root ? { kind: 'run', root } : null;
    }
    default:
      return null;
  }
}

function parseSpec(spec) {
  if (/^(\.{0,2}\/|~|file:|link:)/.test(spec)) return { local: true };
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:)/.test(spec) || (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec) && !spec.startsWith('@'))) return { remote: spec };
  const at = spec.indexOf('@', spec.startsWith('@') ? 1 : 0);
  const name = at > 0 ? spec.slice(0, at) : spec;
  const version = at > 0 ? spec.slice(at + 1) : null;
  return { name, version: isVersion(version) ? version : null };
}

function addRemotePackages(report, specs, label, eco) {
  for (const spec of specs) {
    const p = eco ? eco.parseSpec(spec) : parseSpec(spec);
    if (!p || p.local) continue;
    if (p.remote) {
      report.add({ rule: `dlx-remote:${spec}`, severity: 'high', file: label, message: `Downloads and runs code straight from ${spec}, outside the ${eco ? eco.osv : 'npm'} registry`, safeModeCovers: false });
      continue;
    }
    report.directDeps.push({ name: p.name, version: p.version, file: label, ...(eco ? { ecosystem: eco.id } : {}) });
    const near = typosquatOf(p.name, eco);
    if (near) report.add({ rule: `typosquat:${p.name}`, severity: 'high', file: label, message: `"${p.name}" looks like "${near}" (possible typosquat), and this command would ${eco ? 'install' : 'run'} it`, safeModeCovers: false });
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

function run(real, args, { env: extraEnv = {}, sandboxRoot = null } = {}) {
  let cmd = real;
  let argv = args;
  let env = { ...process.env, ...extraEnv };
  if (sandboxRoot) {
    const w = sandbox.wrap(real, args, sandboxRoot, env);
    [cmd, argv, env] = [w.cmd, w.args, w.env];
    console.error(`bael: sandboxed. Home folder hidden except tool caches; writes limited to ${sandboxRoot}.`);
    if (w.removed.length) console.error(`bael: secrets removed from the environment: ${w.removed.join(', ')}`);
  }
  const child = spawn(cmd, argv, { stdio: 'inherit', env: { ...env, BAEL_ACTIVE: '1' } });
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

function abort() {
  console.error('bael: aborted. Nothing was run.');
  process.exit(1);
}

async function guard(tool, args) {
  const real = findReal(tool);
  if (!real) {
    console.error(`bael: real ${tool} not found on PATH`);
    process.exit(127);
  }
  if (process.env.BAEL_ACTIVE || process.env.BAEL_SKIP === '1') return run(real, args);

  const plan = classify(tool, args, process.cwd());
  if (!plan) return run(real, args);
  const { kind, root } = plan;
  const eco = ecosystems.forTool(tool);
  const specs = plan.specs || [];
  const specLabel = `${tool} ${specs.join(' ')}`;
  const trusted = Boolean(root && state.isTrusted(root));
  if (trusted && !specs.length) return run(real, args);

  const report = root && !trusted ? scan(root) : Object.assign(new Report(root || process.cwd()), { fingerprint: '' });
  if (specs.length) {
    addRemotePackages(report, specs, specLabel, eco);
    if (!root || trusted) report.title = `bael: checked ${specs.join(', ')} before ${tool} ${kind === 'dlx' && !eco ? 'runs' : 'installs'} it`;
  }
  await checkOnline(report);
  state.applyIgnores(report);

  const canSandbox = sandbox.available();
  const sandboxRoot = root || process.cwd();
  const autoSandbox = process.env.BAEL_SANDBOX === 'always' && canSandbox && !trusted;
  const blocking = report.findings.filter((f) => rank(f.severity) >= rank('high'));
  // An approval covers the project's files, never a package named on the command line.
  const approved = kind !== 'dlx' && root && state.isApproved(root, report.fingerprint) && !blocking.some((f) => f.file === specLabel);

  if (!blocking.length || approved) {
    const medium = report.findings.filter((f) => f.severity === 'medium').length;
    if (medium && !approved) console.error(`bael: ${medium} medium-severity finding(s). Details: bael scan`);
    return run(real, args, { sandboxRoot: autoSandbox && !approved ? sandboxRoot : null });
  }

  console.error(formatReport(report, { minSeverity: 'medium' }));
  console.error('');
  const label = `${tool} ${args.join(' ')}`;

  if (!(process.stdin.isTTY && process.stderr.isTTY)) {
    console.error(`bael: BLOCKED ${label}. Review the findings above; to run it anyway: BAEL_SKIP=1 ${label}`);
    process.exit(1);
  }

  const critical = report.max >= rank('critical');
  // Turning off build scripts doesn't help when the package itself is bad: a wheel can still carry a .pth file that runs on every start.
  const badPackage = (f) => Boolean(eco) && /^(osv-malware|not-on-registry)/.test(f.rule);
  const uncovered = blocking.filter((f) => !f.safeModeCovers || badPackage(f));
  const safe = kind !== 'install' ? null : eco ? eco.safe?.(tool, args, plan) : safeInvocation(tool, real, args, root);
  const offerSafe = Boolean(safe) && !uncovered.length;
  const options = ['[b] abort (default)'];
  if (canSandbox) options.push('[s] run in sandbox');
  if (offerSafe) options.push(`[a] safe install: ${eco?.id === 'python' ? 'prebuilt wheels only, no setup.py' : 'no lifecycle scripts'}`);
  options.push('[l] continue as is');
  if (root) options.push('[p] always trust this project');
  console.error(options.join('   '));
  if (safe && uncovered.length) {
    console.error('Safe install unavailable: it does not protect against these findings:');
    for (const f of uncovered) console.error(`  - ${f.file}: ${f.message}`);
  }
  if (kind === 'run') console.error(`Note: "${label}" runs this project's code directly.`);
  if (kind === 'dlx') console.error(`Note: "${label}" downloads a package and ${eco ? 'can run its code' : 'runs it'}.`);

  const choice = await ask('Choice: ');
  if (canSandbox && choice === 's') return run(real, args, { sandboxRoot });
  if (offerSafe && choice === 'a') {
    console.error(`bael: running ${tool} ${safe.args.join(' ')} (install scripts disabled)`);
    return run(real, safe.args, { env: safe.env, sandboxRoot: autoSandbox ? sandboxRoot : null });
  }
  if (choice === 'l' || (root && choice === 'p')) {
    if (critical) {
      const confirm = await ask('There are CRITICAL findings. Type "yes" to continue: ');
      if (confirm !== 'yes') return abort();
    }
    if (choice === 'p') state.trust(root);
    else if (kind !== 'dlx') state.approve(root, report.fingerprint);
    return run(real, args);
  }
  return abort();
}

async function sandboxCommand(args) {
  if (!sandbox.available()) {
    console.error('bael: sandboxing needs macOS (sandbox-exec)');
    process.exit(1);
  }
  const [cmd, ...rest] = args;
  if (!cmd) {
    console.error('usage: bael sandbox <command> [args...]');
    process.exit(1);
  }
  const real = cmd.includes('/') ? path.resolve(cmd) : findReal(cmd);
  if (!real) {
    console.error(`bael: ${cmd} not found on PATH`);
    process.exit(127);
  }
  run(real, rest, { sandboxRoot: findProjectRoot(process.cwd()) || process.cwd() });
}

module.exports = { guard, classify, findProjectRoot, safeInvocation, parseSpec, dlxSpecs, sandboxCommand };
