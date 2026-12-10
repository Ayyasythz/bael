'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const HOME = process.env.BAEL_HOME || path.join(os.homedir(), '.bael');
const FILE = path.join(HOME, 'state.json');
const GLOBAL = '*';

function load() {
  try {
    const s = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    return { trusted: s.trusted || {}, trustedRemotes: s.trustedRemotes || {}, approved: s.approved || {}, ignores: s.ignores || {} };
  } catch {
    return { trusted: {}, trustedRemotes: {}, approved: {}, ignores: {} };
  }
}

function save(s) {
  fs.mkdirSync(HOME, { recursive: true });
  const tmp = `${FILE}.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
  fs.renameSync(tmp, FILE);
}

function update(fn) {
  const s = load();
  fn(s);
  save(s);
}

function normalizeRemote(url) {
  const m = String(url).trim().match(/^(?:[\w+]+:\/\/)?(?:[^@/]+@)?([^/:]+)[:/](.+?)(?:\.git)?\/?$/);
  return m ? `${m[1]}/${m[2]}`.toLowerCase() : null;
}

function gitDir(root) {
  const dotgit = path.join(root, '.git');
  try {
    if (fs.statSync(dotgit).isDirectory()) return dotgit;
    const m = fs.readFileSync(dotgit, 'utf8').match(/^gitdir:\s*(.+)$/m);
    if (!m) return null;
    const dir = path.resolve(root, m[1].trim());
    const common = path.join(dir, 'commondir');
    return fs.existsSync(common) ? path.resolve(dir, fs.readFileSync(common, 'utf8').trim()) : dir;
  } catch {
    return null;
  }
}

function originOf(root) {
  const dir = gitDir(root);
  if (!dir) return null;
  try {
    const config = fs.readFileSync(path.join(dir, 'config'), 'utf8');
    const section = config.split(/^\[/m).find((s) => /^remote\s+"origin"\]/.test(s));
    const url = section && section.match(/^\s*url\s*=\s*(.+)$/m);
    return url ? normalizeRemote(url[1]) : null;
  } catch {
    return null;
  }
}

function matches(spec, f) {
  const [rule, file] = spec.split('|');
  const ruleOk = f.rule === rule || f.rule.startsWith(`${rule}:`);
  const fileOk = !file || f.file === file || f.file.startsWith(`${file.replace(/\/$/, '')}/`);
  return ruleOk && fileOk;
}

module.exports = {
  HOME,
  GLOBAL,
  normalizeRemote,
  originOf,
  isTrusted(root) {
    const s = load();
    if (s.trusted[root]) return true;
    const origin = Object.keys(s.trustedRemotes).length ? originOf(root) : null;
    return Boolean(origin && s.trustedRemotes[origin]);
  },
  isApproved: (root, fp) => load().approved[root] === fp,
  trust: (root) => update((s) => (s.trusted[root] = new Date().toISOString())),
  trustRemote: (remote) => update((s) => (s.trustedRemotes[remote] = new Date().toISOString())),
  untrust(root) {
    const origin = originOf(root);
    update((s) => {
      delete s.trusted[root];
      delete s.approved[root];
      if (origin) delete s.trustedRemotes[origin];
    });
  },
  approve: (root, fp) => update((s) => (s.approved[root] = fp)),
  ignore: (scope, spec) => update((s) => (s.ignores[scope] = [...new Set([...(s.ignores[scope] || []), spec])])),
  unignore: (scope, spec) => update((s) => {
    s.ignores[scope] = (s.ignores[scope] || []).filter((x) => x !== spec);
    if (!s.ignores[scope].length) delete s.ignores[scope];
  }),
  applyIgnores(report) {
    const s = load();
    const specs = [...(s.ignores[GLOBAL] || []), ...(s.ignores[report.root] || [])];
    if (!specs.length) return report;
    const before = report.findings.length;
    report.findings = report.findings.filter((f) => !specs.some((spec) => matches(spec, f)));
    report.ignored = before - report.findings.length;
    return report;
  },
  list: () => load(),
};
