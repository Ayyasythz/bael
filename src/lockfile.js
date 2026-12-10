'use strict';

const splitSpec = (s) => {
  const at = s.lastIndexOf('@');
  return at > 0 ? [s.slice(0, at), s.slice(at + 1)] : [s, null];
};
const isVersion = (v) => typeof v === 'string' && /^\d+\.\d+\.\d+([-+][\w.-]+)?$/.test(v);

function fromPackageLock(text) {
  const out = [];
  const lock = JSON.parse(text);
  if (lock.packages) {
    for (const [key, v] of Object.entries(lock.packages)) {
      if (!key || v.link) continue;
      const name = v.name || key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
      if (isVersion(v.version)) out.push({ name, version: v.version });
    }
  } else if (lock.dependencies) {
    const walk = (deps) => {
      for (const [name, v] of Object.entries(deps || {})) {
        if (isVersion(v.version)) out.push({ name, version: v.version });
        walk(v.dependencies);
      }
    };
    walk(lock.dependencies);
  }
  return out;
}

function fromYarnLock(text) {
  const out = [];
  let names = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S.*:$/.test(line) && !line.startsWith('#') && !line.startsWith('__metadata')) {
      names = line
        .slice(0, -1)
        .split(/,\s*/)
        .map((k) => k.replace(/^"|"$/g, ''))
        .filter((k) => !/@(patch|workspace|link|portal|file|exec):/.test(k))
        .map((k) => splitSpec(k)[0]);
      continue;
    }
    const m = names && line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
    if (m) {
      if (isVersion(m[1])) for (const name of new Set(names)) out.push({ name, version: m[1] });
      names = null;
    }
  }
  return out;
}

function fromPnpmLock(text) {
  const out = [];
  let inSection = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inSection = /^(packages|snapshots):/.test(line);
      continue;
    }
    if (!inSection) continue;
    const m = line.match(/^ {2}['"]?([^'"\s]+?)['"]?:\s*$/);
    if (!m) continue;
    const key = m[1].replace(/^\//, '').replace(/\(.*$/, '');
    let name;
    let version;
    const v5 = key.match(/^((?:@[^/]+\/)?[^/@]+)\/(\d[^/_]*)/);
    if (v5) [, name, version] = v5;
    else [name, version] = splitSpec(key);
    version = version && version.replace(/_.*$/, '');
    if (name && isVersion(version)) out.push({ name, version });
  }
  return out;
}

function fromBunLock(text) {
  const out = [];
  for (const m of text.matchAll(/\[\s*"((?:@[^"@/]+\/)?[^"@/]+)@(\d[^"]*)"/g)) {
    if (isVersion(m[2])) out.push({ name: m[1], version: m[2] });
  }
  return out;
}

function parseLockfile(filename, text) {
  let list = [];
  try {
    if (filename === 'package-lock.json' || filename === 'npm-shrinkwrap.json') list = fromPackageLock(text);
    else if (filename === 'yarn.lock') list = fromYarnLock(text);
    else if (filename === 'pnpm-lock.yaml') list = fromPnpmLock(text);
    else if (filename === 'bun.lock') list = fromBunLock(text);
  } catch {
    return [];
  }
  const seen = new Set();
  return list.filter((p) => {
    const k = `${p.name}@${p.version}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

module.exports = { parseLockfile, isVersion };
