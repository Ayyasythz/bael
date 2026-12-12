'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

process.env.BAEL_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'bael-home-'));
const state = require('../src/state');
const { Report } = require('../src/scan');
const { toSarif } = require('../src/sarif');

function report(root) {
  const r = new Report(root);
  r.add({ rule: 'pipe-to-shell', severity: 'critical', file: 'run.sh', line: 3, message: 'm' });
  r.add({ rule: 'pipe-to-shell', severity: 'critical', file: 'scripts/x.sh', line: 1, message: 'm' });
  r.add({ rule: 'osv-malware:@scope/pkg', severity: 'critical', file: 'package-lock.json', message: 'm' });
  r.add({ rule: 'child-process', severity: 'medium', file: 'a.js', line: 1, message: 'm', detail: 'd' });
  return r;
}

test('ignore rules come from ~/.bael and match by rule, prefix and file', () => {
  const root = '/projects/app';
  state.ignore(root, 'pipe-to-shell|run.sh');
  state.ignore(state.GLOBAL, 'osv-malware');
  const r = state.applyIgnores(report(root));
  assert.deepStrictEqual(r.findings.map((f) => `${f.rule}@${f.file}`), ['pipe-to-shell@scripts/x.sh', 'child-process@a.js']);
  assert.strictEqual(r.ignored, 2);

  const other = state.applyIgnores(report('/projects/other'));
  assert.strictEqual(other.findings.length, 3, 'project-scoped ignores stay in their project');

  state.unignore(state.GLOBAL, 'osv-malware');
  assert.strictEqual(state.applyIgnores(report('/projects/other')).findings.length, 4);
});

test('normalizes git remotes so ssh and https clones match', () => {
  for (const url of ['git@github.com:Me/App.git', 'https://github.com/me/app', 'https://user@github.com/me/app.git', 'ssh://git@github.com/me/app.git']) {
    assert.strictEqual(state.normalizeRemote(url), 'github.com/me/app', url);
  }
});

test('trusts every clone of a trusted remote, including worktrees', () => {
  const mk = (url) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bael-repo-'));
    fs.mkdirSync(path.join(dir, '.git'));
    fs.writeFileSync(path.join(dir, '.git', 'config'), `[core]\n\tbare = false\n[remote "origin"]\n\turl = ${url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n`);
    return dir;
  };
  const a = mk('git@github.com:me/trusted.git');
  const b = mk('https://github.com/me/trusted');
  const c = mk('https://github.com/someone/else.git');
  state.trustRemote(state.originOf(a));
  assert.ok(state.isTrusted(b));
  assert.ok(!state.isTrusted(c));

  const worktree = fs.mkdtempSync(path.join(os.tmpdir(), 'bael-wt-'));
  const wtGit = path.join(b, '.git', 'worktrees', 'feature');
  fs.mkdirSync(wtGit, { recursive: true });
  fs.writeFileSync(path.join(wtGit, 'commondir'), '../..');
  fs.writeFileSync(path.join(worktree, '.git'), `gitdir: ${wtGit}\n`);
  assert.ok(state.isTrusted(worktree));
});

test('SARIF output is valid enough for GitHub code scanning', () => {
  const sarif = toSarif(report('/x'));
  const run = sarif.runs[0];
  assert.strictEqual(sarif.version, '2.1.0');
  assert.deepStrictEqual(run.tool.driver.rules.map((r) => r.id), ['pipe-to-shell', 'osv-malware', 'child-process']);
  assert.strictEqual(run.results[0].level, 'error');
  assert.strictEqual(run.results[3].level, 'warning');
  assert.deepStrictEqual(run.results[0].locations[0].physicalLocation, { artifactLocation: { uri: 'run.sh' }, region: { startLine: 3 } });
  assert.ok(run.tool.driver.rules.every((r) => Number(r.properties['security-severity']) > 0));
});

test('the shell config line is added once and removed cleanly', () => {
  const { addToRc, removeFromRc } = require('../src/shim');
  const rc = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bael-rc-')), '.zshrc');
  fs.writeFileSync(rc, 'export A=1');
  assert.equal(addToRc(rc), true);
  assert.equal(addToRc(rc), false);
  assert.match(fs.readFileSync(rc, 'utf8'), /^export A=1\n\n\[ -f .*env\.sh"\n$/);
  assert.equal(removeFromRc(rc), true);
  assert.equal(fs.readFileSync(rc, 'utf8').trim(), 'export A=1');
});
