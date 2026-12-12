'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

function ancestors(cwd) {
  const out = [];
  let dir = path.resolve(cwd);
  const home = os.homedir();
  while (dir !== home && dir !== path.parse(dir).root) {
    out.push(dir);
    dir = path.dirname(dir);
  }
  return out;
}

// Homebrew's prefix is itself a git repo, and shebang scripts (aws, gcloud, uv tools) live in these places. They are installed tools, not projects.
const TOOL_PREFIXES = ['/opt/homebrew', '/usr', '/Library', '/System', '/Applications', '/nix', '/snap'];
function isToolPath(p) {
  if (TOOL_PREFIXES.some((t) => p === t || p.startsWith(t + path.sep))) return true;
  const rel = path.relative(os.homedir(), p);
  return /^\.[^./\\]/.test(rel);
}

// Build scripts and workspace members often sit outside the nearest manifest's folder, so the whole repo is the unit to scan.
function projectRoot(cwd, isMarker) {
  if (isToolPath(path.resolve(cwd))) return null;
  const dirs = ancestors(cwd);
  const repo = dirs.find((d) => fs.existsSync(path.join(d, '.git')));
  if (repo) return repo;
  return dirs.find((d) => {
    try {
      return fs.readdirSync(d).some(isMarker);
    } catch {
      return false;
    }
  }) || null;
}

function positionals(args, valueFlags = new Set()) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') return out.concat(args.slice(i + 1));
    if (valueFlags.has(a)) i++;
    else if (!a.startsWith('-')) out.push(a);
  }
  return out;
}

function flagValues(args, names) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    for (const n of names) {
      if (args[i] === n && args[i + 1] !== undefined) out.push(args[i + 1]);
      else if (n.startsWith('--') && args[i].startsWith(`${n}=`)) out.push(args[i].slice(n.length + 1));
    }
  }
  return out;
}

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '#') return line.slice(0, i);
  }
  return line;
}

const depth = (s) => {
  const bare = s.replace(/"(?:\\.|[^"\\])*"|'[^']*'/g, '');
  return (bare.match(/[[{]/g) || []).length - (bare.match(/[\]}]/g) || []).length;
};

// Enough TOML for manifests and lockfiles: sections, keys and raw values, with multi-line arrays folded into one entry.
function tomlEntries(text) {
  const out = [];
  let section = '';
  let table = 0;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = stripComment(lines[i]).trim();
    const head = line.match(/^\[\[?\s*([^\]]+?)\s*\]\]?$/);
    if (head) {
      section = head[1].replace(/["']/g, '');
      table++;
      continue;
    }
    const kv = line.match(/^("[^"]+"|'[^']+'|[\w.-]+)\s*=\s*(.*)$/);
    if (!kv) continue;
    const start = i + 1;
    let value = kv[2];
    while (depth(value) > 0 && i + 1 < lines.length) value += ` ${stripComment(lines[++i]).trim()}`;
    out.push({ section, table, key: kv[1].replace(/^["']|["']$/g, ''), value, line: start });
  }
  return out;
}

const strings = (value) => [...value.matchAll(/"((?:\\.|[^"\\])*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
const inlineKey = (value, key) => value.match(new RegExp(`(?:^|[{,\\s])${key}\\s*=\\s*["']([^"']+)["']`))?.[1] ?? null;

function tomlPackages(text) {
  const tables = new Map();
  for (const e of tomlEntries(text)) {
    if (e.section !== 'package') continue;
    if (!tables.has(e.table)) tables.set(e.table, {});
    tables.get(e.table)[e.key] = e.value;
  }
  return [...tables.values()].map((t) => ({
    name: strings(t.name || '')[0],
    version: strings(t.version || '')[0],
    source: t.source || '',
  })).filter((p) => p.name && p.version);
}

const SHELLS = /\b(curl|wget|bash|zsh|powershell|pwsh|osascript|cmd\.exe|nc|ncat)\b|["'`](\/bin\/)?sh["'`]|["'`](cmd|python3?|perl|node|ruby)["'`]/i;
const ENCODED = /base64|b64decode|fromhex|frombase64|unhexlify|gzinflate|str_rot13|marshal\.loads|zlib\.decompress/i;

// Severity for code a tool runs by itself at install, build or import time.
function installTimeRisk(text, { network, process, exec, benign }) {
  const t = benign ? text.replace(benign, ' ') : text;
  const net = network.test(t);
  const proc = process.test(t);
  const dyn = exec ? exec.test(t) : false;
  const enc = ENCODED.test(t);
  const shell = proc && SHELLS.test(t);
  const why = [];
  if (net) why.push('makes network requests');
  if (proc) why.push(shell ? 'starts a shell or downloader' : 'starts other programs');
  if (dyn) why.push('executes dynamic code');
  if (enc) why.push('decodes embedded data');
  let severity = null;
  if ((net && (proc || dyn)) || (enc && (proc || dyn))) severity = 'critical';
  else if (net || shell || dyn) severity = 'high';
  else if (proc) severity = 'medium';
  return { severity, encoded: enc, why: why.join(', ') };
}

module.exports = { TOOL_PREFIXES, projectRoot, positionals, flagValues, tomlEntries, tomlPackages, strings, inlineKey, installTimeRisk };
