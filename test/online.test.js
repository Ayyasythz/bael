'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

process.env.BAEL_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'bael-home-'));
const { parseLockfile } = require('../src/lockfile');
const { checkOnline } = require('../src/online');
const { scan } = require('../src/scan');

test('parses every lockfile format', () => {
  const npm = JSON.stringify({ packages: { '': {}, 'node_modules/a': { version: '1.0.0' }, 'node_modules/b/node_modules/@s/c': { version: '2.0.0' }, 'node_modules/l': { link: true } } });
  assert.deepStrictEqual(parseLockfile('package-lock.json', npm).map((p) => `${p.name}@${p.version}`), ['a@1.0.0', '@s/c@2.0.0']);

  const yarn1 = '"@s/c@^2.0.0", "@s/c@^2.1.0":\n  version "2.1.0"\n\nleft-pad@^1.0.0:\n  version "1.3.0"\n';
  assert.deepStrictEqual(parseLockfile('yarn.lock', yarn1).map((p) => `${p.name}@${p.version}`), ['@s/c@2.1.0', 'left-pad@1.3.0']);

  const berry = '__metadata:\n  version: 6\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n';
  assert.deepStrictEqual(parseLockfile('yarn.lock', berry).map((p) => `${p.name}@${p.version}`), ['lodash@4.17.21']);

  const pnpm = "lockfileVersion: '9.0'\npackages:\n  '@s/c@2.0.0':\n    resolution: {}\n  lodash@4.17.21:\n    resolution: {}\nsnapshots:\n  react-dom@18.2.0(react@18.2.0):\n    dependencies: {}\n";
  assert.deepStrictEqual(parseLockfile('pnpm-lock.yaml', pnpm).map((p) => `${p.name}@${p.version}`), ['@s/c@2.0.0', 'lodash@4.17.21', 'react-dom@18.2.0']);

  const bun = '{ "packages": { "zod": ["zod@3.23.8", "", {}, "sha"], "@s/c": ["@s/c@2.0.0", "", {}, "sha"] } }';
  assert.deepStrictEqual(parseLockfile('bun.lock', bun).map((p) => `${p.name}@${p.version}`), ['zod@3.23.8', '@s/c@2.0.0']);
});

function fakeFetch(routes) {
  const calls = [];
  const fn = async (url, opts) => {
    calls.push(url);
    for (const [prefix, handler] of routes) {
      if (url.startsWith(prefix)) {
        const body = handler(url, opts.body && JSON.parse(opts.body));
        return { ok: body !== 404, status: body === 404 ? 404 : 200, json: async () => body };
      }
    }
    throw new Error(`unexpected ${url}`);
  };
  fn.calls = calls;
  return fn;
}

test('flags known malware, npm security holders, missing and unpopular packages', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bael-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { crossenv: '^1.0.0', ghost: '^1.0.0', tiny: '^1.0.0', react: '^18.0.0' } }));
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ packages: { 'node_modules/flatmap-stream': { version: '0.1.1' }, 'node_modules/react': { version: '18.2.0' } } }));

  const fetch = fakeFetch([
    ['https://api.osv.dev/v1/querybatch', (_, body) => ({
      results: body.queries.map((q) => {
        if (q.package.name === 'flatmap-stream') return { vulns: [{ id: 'MAL-2025-1' }, { id: 'GHSA-cve' }] };
        if (q.package.name === 'crossenv') return { vulns: [{ id: 'GHSA-mal' }] };
        return {};
      }),
    })],
    ['https://api.osv.dev/v1/vulns/MAL-2025-1', () => ({ summary: 'Malicious code in flatmap-stream', affected: [{ ranges: [{ events: [{ introduced: '0' }] }] }] })],
    ['https://api.osv.dev/v1/vulns/GHSA-mal', () => ({ summary: 'Malicious Package in crossenv', affected: [{ ranges: [{ events: [{ introduced: '0' }] }] }] })],
    ['https://api.osv.dev/v1/vulns/GHSA-cve', () => ({ summary: 'Prototype pollution', affected: [] })],
    ['https://registry.npmjs.org/ghost', () => 404],
    ['https://registry.npmjs.org/crossenv', () => ({ 'dist-tags': { latest: '0.0.2-security' } })],
    ['https://registry.npmjs.org/', () => ({ 'dist-tags': { latest: '1.0.0' } })],
    ['https://api.npmjs.org/downloads/point/last-week/', () => ({ crossenv: { downloads: 2000 }, tiny: { downloads: 3 }, react: { downloads: 9e7 } })],
  ]);

  const cacheFile = path.join(dir, 'cache.json');
  const report = await checkOnline(scan(dir), { fetch, cacheFile, offline: false });
  const by = Object.fromEntries(report.findings.map((f) => [f.rule, f.severity]));
  assert.strictEqual(by['osv-malware:flatmap-stream'], 'critical');
  assert.strictEqual(by['osv-malware:crossenv'], 'critical');
  assert.strictEqual(by['npm-security-holder:crossenv'], 'critical');
  assert.strictEqual(by['not-on-registry:ghost'], 'high');
  assert.strictEqual(by['low-downloads:tiny'], 'medium');
  assert.ok(!Object.keys(by).some((r) => r.includes('react')), JSON.stringify(by));

  const before = fetch.calls.length;
  await checkOnline(scan(dir), { fetch, cacheFile, offline: false });
  assert.strictEqual(fetch.calls.length, before, 'second run should be served from the cache');
});

test('network failure degrades to a low finding', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bael-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { react: '^18.0.0' } }));
  const fetch = async () => {
    throw new Error('getaddrinfo ENOTFOUND');
  };
  const report = await checkOnline(scan(dir), { fetch, cacheFile: path.join(dir, 'c.json'), offline: false });
  assert.deepStrictEqual(report.findings.map((f) => [f.rule, f.severity]), [['online-skipped', 'low']]);
});
