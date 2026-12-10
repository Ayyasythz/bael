'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

// Tool installs and package manager caches that have to stay readable (and some writable) for installs and dev servers to work.
const READ_OK = [
  '.nvm', '.volta', '.asdf', '.fnm', '.local/share/fnm', '.local/share/mise', '.n', '.nodenv', '.bun', '.deno',
  '.npm', '.yarn', '.cache', '.node-gyp', '.cargo', '.rustup', '.pyenv', '.local/share/pnpm', '.local/bin',
  'Library/pnpm', 'Library/Caches', 'Library/Preferences',
  '.gitconfig', '.config/git', '.bael',
];
const WRITE_OK = [
  '.npm', '.yarn', '.cache', '.node-gyp', '.bun/install/cache', '.local/share/pnpm', 'Library/pnpm', 'Library/Caches',
];
const SECRET_ENV = /(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|SESSION|COOKIE|AUTH)/i;
const SECRET_ENV_PREFIX = /^(AWS|AZURE|GCP|GOOGLE|GH|GITHUB|GITLAB|NPM|OPENAI|ANTHROPIC|STRIPE|SLACK|DISCORD|TELEGRAM|SSH)_/;

function available() {
  return process.platform === 'darwin' && fs.existsSync(SANDBOX_EXEC);
}

const real = (p) => {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
};
const q = (p) => JSON.stringify(p);

function profile(root, extraRead = []) {
  const home = real(os.homedir());
  const inHome = (rel) => q(path.join(home, rel));
  const project = real(root);
  const projectOk = project.startsWith(home + path.sep) || !home.startsWith(project);
  const readOk = [...(projectOk ? [project] : []), ...extraRead.map(real).filter((p) => p.startsWith(home + path.sep))];
  return [
    '(version 1)',
    '(allow default)',
    `(deny file-read* (subpath ${q(home)}))`,
    `(allow file-read* (literal ${q(home)}) ${READ_OK.map((r) => `(subpath ${inHome(r)})`).join(' ')} ${readOk.map((p) => `(subpath ${q(p)})`).join(' ')})`,
    `(deny file-write* (subpath ${q(home)}))`,
    `(allow file-write* ${WRITE_OK.map((r) => `(subpath ${inHome(r)})`).join(' ')}${projectOk ? ` (subpath ${q(project)})` : ''})`,
  ].join('\n');
}

function scrubEnv(env) {
  const out = {};
  const removed = [];
  for (const [k, v] of Object.entries(env)) {
    if (k.startsWith('BAEL_')) out[k] = v;
    else if (SECRET_ENV.test(k) || SECRET_ENV_PREFIX.test(k)) removed.push(k);
    else out[k] = v;
  }
  return { env: out, removed };
}

function wrap(cmd, args, root, env = process.env) {
  const toolDirs = [path.dirname(path.dirname(real(cmd))), path.dirname(path.dirname(real(process.execPath)))];
  const { env: clean, removed } = scrubEnv(env);
  return {
    cmd: SANDBOX_EXEC,
    args: ['-p', profile(root, toolDirs), cmd, ...args],
    env: { ...clean, BAEL_SANDBOXED: '1', npm_config_userconfig: '/dev/null' },
    removed,
  };
}

module.exports = { available, wrap, profile, scrubEnv };
