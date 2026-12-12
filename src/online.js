'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { HOME } = require('./state');
const { rank } = require('./scan');
const ecosystems = require('./ecosystems');

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN = 'https://api.osv.dev/v1/vulns/';
const REGISTRY = 'https://registry.npmjs.org/';
const DOWNLOADS = 'https://api.npmjs.org/downloads/point/last-week/';
const DAY = 24 * 60 * 60 * 1000;
const TIMEOUT = 8000;
const LOW_DOWNLOADS = 100;
const MALWARE_SUMMARY = /\bmalware\b|^malicious\b|\bmalicious (package|code|version|release)s?\b|\bembedded malicious\b|\bcontains? (malware|a backdoor)\b|\bcompromised (package|version|release)s?\b/i;
const isMalware = (id, adv) => id.startsWith('MAL-') || MALWARE_SUMMARY.test(adv.summary || '');

function loadCache(file) {
  try {
    const c = JSON.parse(fs.readFileSync(file, 'utf8'));
    return { osv: c.osv || {}, adv: c.adv || {}, reg: c.reg || {}, exists: c.exists || {} };
  } catch {
    return { osv: {}, adv: {}, reg: {}, exists: {} };
  }
}

function saveCache(file, cache) {
  const cutoff = Date.now() - 7 * DAY;
  for (const part of [cache.osv, cache.reg, cache.exists]) {
    for (const k of Object.keys(part)) if (part[k].at < cutoff) delete part[k];
  }
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(`${file}.${process.pid}`, JSON.stringify(cache));
    fs.renameSync(`${file}.${process.pid}`, file);
  } catch {}
}

const fresh = (entry) => entry && Date.now() - entry.at < DAY;

async function pool(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  const worker = async () => {
    while (i < items.length) {
      const k = i++;
      out[k] = await fn(items[k]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return out;
}

function client(fetchImpl) {
  return async (url, { body, headers = {}, head = false } = {}) => {
    const res = await fetchImpl(url, {
      method: head ? 'HEAD' : body ? 'POST' : 'GET',
      body: body ? JSON.stringify(body) : undefined,
      headers: { 'content-type': 'application/json', 'user-agent': 'bael', ...headers },
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (res.status === 404) return { status: 404, body: null };
    if (head && res.ok) return { status: res.status, body: null };
    if (!res.ok) throw new Error(`${new URL(url).host} returned HTTP ${res.status}`);
    return { status: res.status, body: await res.json() };
  };
}

function coversAllVersions(vuln) {
  return (vuln.affected || []).some((a) =>
    (a.ranges || []).some((r) => (r.events || []).every((e) => 'introduced' in e && e.introduced === '0')));
}

async function checkOsv(queries, cache, get, report) {
  const key = (q) => `${q.ecosystem ? `${q.ecosystem}:` : ''}${q.name}${q.version ? `@${q.version}` : ''}`;
  const osvName = (q) => ecosystems.get(q.ecosystem)?.osv || 'npm';
  const pending = [...new Map(queries.filter((q) => !fresh(cache.osv[key(q)])).map((q) => [key(q), q])).values()];
  for (let i = 0; i < pending.length; i += 500) {
    const chunk = pending.slice(i, i + 500);
    const { body } = await get(OSV_BATCH, {
      body: { queries: chunk.map((q) => ({ package: { name: q.name, ecosystem: osvName(q) }, ...(q.version ? { version: q.version } : {}) })) },
    });
    (body.results || []).forEach((r, j) => {
      cache.osv[key(chunk[j])] = { ids: (r.vulns || []).map((v) => v.id), at: Date.now() };
    });
  }

  const ids = [...new Set(queries.flatMap((q) => cache.osv[key(q)]?.ids || []))].filter((id) => !cache.adv[id]);
  await pool(ids, 16, async (id) => {
    const { body } = await get(OSV_VULN + encodeURIComponent(id));
    if (!body) return;
    cache.adv[id] = {
      allVersions: coversAllVersions(body),
      summary: (body.summary || '').slice(0, 140),
    };
  });

  for (const q of queries) {
    for (const id of cache.osv[key(q)]?.ids || []) {
      const adv = cache.adv[id];
      if (!adv || !isMalware(id, adv)) continue;
      const what = adv.summary ? `${id}: ${adv.summary}` : id;
      if (q.version || adv.allVersions) {
        report.add({ rule: `osv-malware:${q.name}`, severity: 'critical', file: q.file, message: `${q.version ? `${q.name}@${q.version}` : q.name} is a known malicious package (${what})` });
      } else {
        report.add({ rule: `osv-malware-versions:${q.name}`, severity: 'medium', file: q.file, message: `Some versions of "${q.name}" were published with malware (${what}). No lockfile pins which version you would get.` });
      }
    }
  }
}

async function checkRegistry(deps, cache, get, report) {
  const names = [...new Set(deps.map((d) => d.name))];
  const pending = names.filter((n) => !fresh(cache.reg[n]));

  const meta = {};
  await pool(pending, 8, async (name) => {
    const { status, body } = await get(REGISTRY + name.replace('/', '%2f'), { headers: { accept: 'application/vnd.npm.install-v1+json' } });
    meta[name] = status === 404 ? { missing: true } : { latest: body?.['dist-tags']?.latest || null };
  });

  const downloads = {};
  const existing = pending.filter((n) => !meta[n]?.missing);
  const unscoped = existing.filter((n) => !n.startsWith('@'));
  for (let i = 0; i < unscoped.length; i += 100) {
    const chunk = unscoped.slice(i, i + 100);
    const { body } = await get(DOWNLOADS + chunk.join(','));
    if (!body) continue;
    if (body.package) downloads[body.package] = body.downloads;
    else for (const [n, v] of Object.entries(body)) downloads[n] = v ? v.downloads : null;
  }
  await pool(existing.filter((n) => n.startsWith('@')), 8, async (name) => {
    const { body } = await get(DOWNLOADS + name);
    downloads[name] = body ? body.downloads : null;
  });
  for (const name of pending) cache.reg[name] = { ...meta[name], downloads: downloads[name] ?? null, at: Date.now() };

  const customRegistry = report.findings.some((f) => /^(npmrc|yarnrc):.*registry/.test(f.rule));
  for (const name of names) {
    const r = cache.reg[name];
    const file = deps.find((d) => d.name === name).file;
    if (r.missing) {
      if (name.startsWith('@') && customRegistry) continue;
      report.add({ rule: `not-on-registry:${name}`, severity: 'high', file, message: `"${name}" does not exist on the npm registry. npm deletes packages that turn out to be malware; it could also be a private package or a dependency-confusion setup` });
    } else if (r.latest && /-security$/.test(r.latest)) {
      report.add({ rule: `npm-security-holder:${name}`, severity: 'critical', file, message: `npm replaced "${name}" with a security placeholder (${r.latest}): the original package was malicious` });
    } else if (typeof r.downloads === 'number' && r.downloads < LOW_DOWNLOADS) {
      report.add({ rule: `low-downloads:${name}`, severity: 'medium', file, message: `"${name}" had only ${r.downloads} downloads last week; check that it's the package you expect` });
    }
  }
}

async function checkExists(deps, cache, get, report) {
  const key = (d) => `${d.ecosystem}:${d.name}`;
  const local = new Set(report.localPackages.map(key));
  const unique = [...new Map(deps.map((d) => [key(d), d])).values()].filter((d) => {
    const eco = ecosystems.get(d.ecosystem);
    return eco?.registryUrl && !local.has(key(d)) && !report.findings.some((f) => eco.privateIndexRule?.test(f.rule));
  });
  await pool(unique.filter((d) => !fresh(cache.exists[key(d)])), 8, async (d) => {
    const eco = ecosystems.get(d.ecosystem);
    let { status } = await get(eco.registryUrl(d.name), { head: true });
    if (status === 404 && eco.registryFallback) ({ status } = await get(eco.registryFallback(d.name), { head: true }));
    cache.exists[key(d)] = { missing: status === 404, at: Date.now() };
  });
  for (const d of unique) {
    if (!cache.exists[key(d)]?.missing) continue;
    report.add({ rule: `not-on-registry:${d.name}`, severity: 'high', file: d.file, message: `"${d.name}" does not exist on ${ecosystems.get(d.ecosystem).osv}. It may have been removed as malware, or it could be a private package or a dependency-confusion setup` });
  }
}

async function checkOnline(report, { offline = process.env.BAEL_OFFLINE === '1', fetch: fetchImpl = globalThis.fetch, cacheFile = path.join(HOME, 'online-cache.json') } = {}) {
  if (offline || (!report.packages.length && !report.directDeps.length)) return report;
  const cache = loadCache(cacheFile);
  const get = client(fetchImpl);

  const id = (p) => `${p.ecosystem || 'npm'}:${p.name}`;
  const locked = new Set(report.packages.map(id));
  const queries = [
    ...report.packages,
    ...report.directDeps.filter((d) => !locked.has(id(d))),
  ];
  const results = await Promise.allSettled([
    checkOsv(queries, cache, get, report),
    checkRegistry(report.directDeps.filter((d) => !d.ecosystem), cache, get, report),
    checkExists(report.directDeps.filter((d) => d.ecosystem), cache, get, report),
  ]);
  const failed = results.filter((r) => r.status === 'rejected').map((r) => r.reason?.message || String(r.reason));
  if (failed.length) {
    report.add({ rule: 'online-skipped', severity: 'low', file: '.', message: `Some online checks failed, results may be incomplete: ${[...new Set(failed)].join('; ')}` });
  }
  saveCache(cacheFile, cache);
  report.findings.sort((a, b) => rank(b.severity) - rank(a.severity) || a.file.localeCompare(b.file));
  return report;
}

module.exports = { checkOnline };
