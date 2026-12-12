'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { parseLockfile, isVersion } = require('./lockfile');
const { analyzeObfuscation } = require('./deobfuscate');
const ecosystems = require('./ecosystems');

const SEVERITY = ['info', 'low', 'medium', 'high', 'critical'];
const rank = (s) => SEVERITY.indexOf(s);

const VCS_DIRS = new Set(['.git', '.hg', '.svn']);
const CODE_EXT = new Set([
  '.js', '.cjs', '.mjs', '.jsx', '.ts', '.cts', '.mts', '.tsx', '.vue', '.svelte',
  '.json', '.jsonc', '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.py', '.html', '.toml', '.yml', '.yaml', '.ini', '.cfg',
]);
const DISGUISE_EXT = new Set([
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.bmp', '.webp',
  '.mp3', '.mp4', '.pdf', '.zip', '.txt', '.md', '.csv', '.log',
]);
const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock']);
const MAX_FILE = 2 * 1024 * 1024;
const MAX_FILES = 20000;

const INSTALL_HOOKS = new Set([
  'preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'dependencies',
]);
const BENIGN_HOOK = /^(npx\s+)?(husky(\s+install)?|is-ci\s*\|\|\s*husky(\s+install)?|patch-package|node-gyp rebuild|prisma generate|lefthook install|simple-git-hooks|nuxt prepare|nuxi prepare|svelte-kit sync|panda codegen|ngcc.*)$/;

const LINE_RULES = [
  { id: 'pipe-to-shell', sev: 'critical', re: /\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/, msg: 'Downloads a script and pipes it straight into a shell' },
  { id: 'powershell', sev: 'critical', re: /powershell(\.exe)?\b(?!\s*\|\s*Out-String\s*\|\s*Invoke-Expression\s*$)[^\n]*(-enc\b|-encodedcommand|\biex\b|invoke-expression|downloadstring|invoke-webrequest)/i, msg: 'PowerShell downloads or executes code' },
  { id: 'obfuscator', sev: 'high', re: /\b_0x[0-9a-f]{4,}\b/, msg: 'javascript-obfuscator pattern (_0x....): code is deliberately obfuscated' },
  { id: 'raw-ip-url', sev: 'high', re: /\bhttps?:\/\/(?!127\.|0\.0\.0\.0|10\.|192\.168\.|localhost)(\d{1,3}\.){3}\d{1,3}(:\d+)?/, msg: 'URL pointing at a raw public IP (common for C2 servers)' },
  { id: 'payload-host', sev: 'high', re: /\b(api\.npoint\.io|jsonkeeper\.com|pastebin\.com\/raw|paste\.ee|hastebin\.com|rentry\.co|transfer\.sh|ngrok(-free)?\.(io|app)|trycloudflare\.com|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|ipfs\.io\/ipfs|bit\.ly\/)/i, msg: 'Host commonly used to stage payloads or receive stolen data' },
  { id: 'stealer-target', sev: 'high', re: /(nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|ejbalbakoplchlghecdalmeeeajnimhm|fhbohimaelbohpjbbldcngcnapndodjp|['"`/\\]Login Data['"`]|['"`/\\]Local State['"`]|\.config[\\/]solana|exodus\.wallet|Electrum[\\/]wallets|login\.keychain|\.ssh[\\/]id_(rsa|ed25519))/, msg: 'References crypto wallet, browser profile, keychain or SSH key locations (infostealer indicator)' },
  { id: 'dynamic-exec', sev: 'medium', re: /\beval\s*\(|\bnew\s+Function\s*\(|(^|[^.\w])Function\s*\(\s*['"`]|\bvm\.(runInThisContext|runInNewContext|compileFunction|Script)\b/, msg: 'Dynamic code execution (eval / new Function / vm)' },
  { id: 'child-process', sev: 'medium', re: /require\(\s*['"`](node:)?child_process['"`]\s*\)|from\s+['"`](node:)?child_process['"`]/, msg: 'Uses child_process (runs system commands)' },
  { id: 'base64-decode', sev: 'low', re: /\batob\s*\(|Buffer\.from\([^)]*['"`]base64['"`]/, msg: 'Decode base64' },
];

const JS_RULES = new Set(['dynamic-exec', 'child-process', 'base64-decode']);
const SHARED_RULES = LINE_RULES.filter((r) => !JS_RULES.has(r.id));

const NETWORK_RE = /\b(axios|node-fetch|got|superagent|XMLHttpRequest)\b|\bfetch\s*\(|\bhttps?\.(get|request)\s*\(|\brequest\s*\(/;
const EXEC_REMOTE_RE = /\b(eval|Function)\s*\(\s*[\w.]*\b(data|res|response|body|text|payload|code|script|result)\b/;
const cp = (pairs) => pairs.map(([a, b = a]) => (a === b ? String.fromCodePoint(a) : `${String.fromCodePoint(a)}-${String.fromCodePoint(b)}`)).join('');
const INVISIBLE_STRONG_RE = new RegExp(
  `[${cp([[0x202a, 0x202e], [0x2066, 0x2069], [0x3164], [0xffa0], [0x115f, 0x1160]])}]` +
    `|[${cp([[0xfe00, 0xfe0f]])}]{3,}|[${cp([[0xe0100, 0xe01ef], [0xe0000, 0xe007f]])}]|[${cp([[0xe000, 0xf8ff]])}]{5,}`,
  'u',
);
const INVISIBLE_WEAK_RE = new RegExp(`[${cp([[0x200b, 0x200d], [0x2060], [0x2062, 0x2064]])}]`);
const GENERATED_RE = /(^|\/)(\.next|\.nuxt|\.svelte-kit|\.turbo|\.vercel|\.output|\.parcel-cache|\.cache|coverage|dist|build|out|vendor)\//;
const B64_LITERAL_RE = /['"`]([A-Za-z0-9+/]{16,}={0,2})['"`]/g;

const POPULAR = [
  'react', 'react-dom', 'express', 'lodash', 'axios', 'moment', 'chalk', 'commander', 'debug', 'dotenv',
  'webpack', 'typescript', 'eslint', 'prettier', 'jest', 'mocha', 'vite', 'next', 'vue', 'nodemon',
  'mongoose', 'mongodb', 'mysql', 'mysql2', 'sequelize', 'prisma', 'jsonwebtoken', 'bcrypt', 'bcryptjs',
  'cors', 'body-parser', 'uuid', 'socket.io', 'redis', 'pg', 'ethers', 'web3', 'hardhat', 'dayjs',
  'tailwindcss', 'postcss', 'autoprefixer', 'babel', 'rollup', 'esbuild', 'zod', 'yup', 'formik',
  'redux', 'react-redux', 'react-router', 'react-router-dom', 'styled-components', 'classnames',
  'cookie-parser', 'multer', 'nodemailer', 'passport', 'helmet', 'morgan', 'winston', 'ws', 'cheerio',
  'puppeteer', 'colors', 'inquirer', 'yargs', 'glob', 'rimraf', 'fs-extra', 'cross-env', 'concurrently',
];

function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 1) return 2;
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
    }
  }
  return dp[a.length][b.length];
}

const snippet = (s) => {
  const t = String(s).trim().replace(/\s+/g, ' ');
  return t.length > 160 ? `${t.slice(0, 157)}...` : t;
};

class Report {
  constructor(root) {
    this.root = root;
    this.findings = [];
    this.byKey = new Map();
    this.filesScanned = 0;
    this.packages = [];
    this.directDeps = [];
    this.localPackages = [];
    this.installedDirs = [];
  }

  add({ rule, severity, file, line, message, detail, safeModeCovers = true, count = 1 }) {
    const key = `${rule}|${file}`;
    const existing = this.byKey.get(key);
    if (existing) {
      existing.count += count;
      if (rank(severity) > rank(existing.severity)) existing.severity = severity;
      return;
    }
    const f = { rule, severity, file, line, message, detail, count, safeModeCovers };
    this.byKey.set(key, f);
    this.findings.push(f);
  }

  get max() {
    return this.findings.reduce((m, f) => Math.max(m, rank(f.severity)), -1);
  }
}

function decodeSuspiciousBase64(text) {
  const hits = [];
  for (const m of text.matchAll(B64_LITERAL_RE)) {
    let decoded;
    try {
      decoded = Buffer.from(m[1], 'base64').toString('utf8');
    } catch {
      continue;
    }
    if (!/^[\x20-\x7E\s]+$/.test(decoded)) continue;
    if (/https?:\/\/|child_process|eval\(|require\(|\/bin\/(ba)?sh|powershell/i.test(decoded)) {
      hits.push({ index: m.index, decoded });
    }
  }
  return hits;
}

function lineOf(text, index) {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

function analyzeCode(rel, text, report) {
  const lines = text.split(/\r?\n/);
  const generated = /\.min\.[cm]?js$/.test(rel) || GENERATED_RE.test(rel);
  const isJson = /\.jsonc?$/.test(rel);
  const lang = ecosystems.codeOwner(rel)?.code;
  const rules = lang ? [...SHARED_RULES, ...lang.rules] : LINE_RULES;

  lines.forEach((line, i) => {
    const ln = i + 1;
    for (const r of rules) {
      if (generated && rank(r.sev) < rank('high')) continue;
      if (r.re.test(line)) report.add({ rule: r.id, severity: r.sev, file: rel, line: ln, message: r.msg, detail: snippet(line) });
    }
    if (/^[ \t]{150,}\S/.test(line) || /\S[ \t]{150,}\S/.test(line)) {
      report.add({ rule: 'hidden-padding', severity: 'critical', file: rel, line: ln, message: 'Code hidden behind hundreds of spaces (invisible in an editor unless you scroll horizontally)', detail: snippet(line) });
    }
    if (!generated && !isJson && line.length > 3000) {
      report.add({ rule: 'long-line', severity: 'medium', file: rel, line: ln, message: `Very long line (${line.length} chars), possibly obfuscated code`, detail: snippet(line.slice(0, 160)) });
    }
    const body = i === 0 && line.charCodeAt(0) === 0xfeff ? line.slice(1) : line;
    if (INVISIBLE_STRONG_RE.test(body)) {
      report.add({ rule: 'invisible-unicode', severity: 'high', file: rel, line: ln, message: 'Invisible / bidi Unicode characters (Trojan Source, hidden payload)', detail: snippet(JSON.stringify(line).slice(1, -1)) });
    } else if (!generated && INVISIBLE_WEAK_RE.test(body)) {
      report.add({ rule: 'zero-width', severity: 'medium', file: rel, line: ln, message: 'Zero-width characters hidden in code', detail: snippet(JSON.stringify(line).slice(1, -1)) });
    }
  });

  const body = lang ? ecosystems.withoutComments(text, lang.comments) : text;
  const execRemote = lang ? lang.execRemote : EXEC_REMOTE_RE;
  const execAny = lang ? lang.exec : /\beval\s*\(|\bnew\s+Function\s*\(/;
  const hasNetwork = (lang ? lang.network : NETWORK_RE).test(body);
  if (hasNetwork && execRemote?.test(body)) {
    const idx = body.search(execRemote);
    report.add({ rule: 'remote-exec', severity: 'critical', file: rel, line: lineOf(body, idx), message: `Fetches data over the network and executes it${lang ? '' : ' (eval / new Function)'}`, detail: snippet(body.slice(idx, idx + 160)) });
  } else if (hasNetwork && execAny?.test(body) && !generated) {
    report.add({ rule: 'network-and-exec', severity: 'high', file: rel, message: 'File both makes network requests and executes dynamic code' });
  }

  if (/\.([cm]?[jt]sx?|vue|svelte|html)$/.test(rel)) analyzeObfuscation(rel, text, report, { generated, lineRules: LINE_RULES, lineOf });

  for (const hit of decodeSuspiciousBase64(text)) {
    report.add({ rule: 'base64-payload', severity: 'high', file: rel, line: lineOf(text, hit.index), message: 'Base64 string hiding a URL or code', detail: `decoded: ${snippet(hit.decoded)}` });
  }
}

function looksLikeCode(buf) {
  if (buf.length === 0) return false;
  let printable = 0;
  for (const b of buf) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) printable++;
  if (printable / buf.length < 0.95) return false;
  const s = buf.toString('utf8');
  return /\brequire\s*\(|\bimport\s+[\w{*]|\bfunction\s*\w*\s*\(|=>\s*[{(]|\bmodule\.exports\b|\bconst\s+\w+\s*=|#!\/bin\//.test(s);
}

function scriptDangers(cmd) {
  const out = [];
  const add = (sev, msg) => out.push({ sev, msg });
  if (/\b(curl|wget)\b/.test(cmd)) add('high', 'downloads something (curl/wget)');
  if (/\bhttps?:\/\//.test(cmd)) add('high', 'contains a URL');
  if (/\bnode\s+(-e|--eval|-p|--print)\b/.test(cmd)) add('high', 'runs inline code (node -e)');
  if (/\bbase64\s+(-d|--decode|-D)\b/.test(cmd)) add('high', 'decodes base64');
  if (/(^|[^&>])&\s*($|[^&>])|\bnohup\b|\bdisown\b|start\s+\/b/i.test(cmd)) add('high', 'starts a background process');
  if (/\bnode\s+[^\s;&|]+\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|svg|txt|md|css|map|lock)\b/i.test(cmd)) add('critical', 'runs a non-code file with node (disguised payload)');
  if (/\b(node|sh|bash)\s+(\.\/)?([\w-]+\/)*\.[\w-]+/.test(cmd)) add('medium', 'runs a hidden dotfile');
  for (const r of LINE_RULES) {
    if (r.sev === 'critical' || r.sev === 'high') if (r.re.test(cmd)) add(r.sev, r.msg);
  }
  return out;
}

function depFinding(name, spec) {
  if (typeof spec !== 'string') return null;
  if (/^http:\/\//.test(spec)) return ['high', 'url-dep', `Dependency "${name}" is fetched over plain HTTP: ${spec}`];
  if (/^https:\/\//.test(spec)) return ['medium', 'url-dep', `Dependency "${name}" is fetched from a URL instead of the registry: ${spec}`];
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|gist:)/.test(spec) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) {
    return ['medium', 'git-dep', `Dependency "${name}" comes from a git repo (${spec}); its prepare script runs on install`];
  }
  if (/^(file:|link:|portal:)/.test(spec) || /^\.{0,2}\//.test(spec)) return ['medium', 'local-dep', `Dependency "${name}" comes from a local folder (${spec}); review its contents`];
  if (/^npm:/.test(spec)) return ['low', 'alias-dep', `Dependency "${name}" is an alias for another package (${spec})`];
  return null;
}

function registryPackageName(name, spec) {
  if (typeof spec !== 'string') return null;
  const alias = spec.match(/^npm:((?:@[^/@]+\/)?[^@]+)/);
  if (alias) return alias[1];
  if (/^(workspace|catalog|file|link|portal|git\+|git|github|gitlab|bitbucket|gist|https?):/.test(spec)) return null;
  if (/^\.{0,2}\//.test(spec) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) return null;
  return name;
}

function typosquatOf(name, eco = null) {
  const fold = (n) => (eco ? (eco.normalize ? eco.normalize(n) : n).toLowerCase().replace(/_/g, '-') : n);
  const list = eco ? eco.popular : POPULAR;
  const min = eco ? 5 : 4;
  const n = fold(name);
  if (n.length < min || list.some((p) => fold(p) === n)) return null;
  return list.find((p) => p.length >= min && editDistance(n, fold(p)) === 1) || null;
}

function worstDanger(cmd) {
  const dangers = scriptDangers(cmd);
  if (!dangers.length) return null;
  return {
    sev: dangers.reduce((m, d) => (rank(d.sev) > rank(m) ? d.sev : m), 'info'),
    msg: [...new Set(dangers.map((d) => d.msg[0].toLowerCase() + d.msg.slice(1)))].join(', '),
  };
}

function analyzeEcosystem(eco, rel, text, report) {
  const ctx = {
    rel,
    text,
    base: path.basename(rel),
    code: eco.code ? ecosystems.withoutComments(text, eco.code.comments) : ecosystems.withoutComments(text, '#'),
    lineAt: (index) => lineOf(text, Math.max(0, index)),
    script: worstDanger,
    add: (rule, severity, message, { detail, ...rest } = {}) => report.add({ rule, severity, file: rel, message, detail: detail && snippet(detail), ...rest }),
    local: (name) => name && report.localPackages.push({ name, ecosystem: eco.id }),
    pkg: (name, version) => name && version && report.packages.push({ name, version, ecosystem: eco.id, file: rel }),
    dep(name, version, line) {
      report.directDeps.push({ name, version: version || null, ecosystem: eco.id, file: rel });
      const near = typosquatOf(name, eco);
      if (near) report.add({ rule: `typosquat:${name}`, severity: 'medium', file: rel, line, message: `Package "${name}" looks like "${near}" (possible typosquat)` });
    },
  };
  // A manifest that cannot be parsed must not hide the file from the checks that follow.
  try {
    eco.analyze(ctx);
  } catch (e) {
    report.add({ rule: 'invalid-manifest', severity: 'medium', file: rel, message: `Could not parse this file, so its dependencies were not checked: ${snippet(e.message)}` });
  }
}

function flattenStrings(obj, prefix = '') {
  const out = [];
  if (!obj || typeof obj !== 'object') return out;
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix} > ${k}` : k;
    if (typeof v === 'string') out.push([key, v]);
    else out.push(...flattenStrings(v, key));
  }
  return out;
}

function analyzePackageJson(rel, text, report) {
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch (e) {
    report.add({ rule: 'invalid-package-json', severity: 'medium', file: rel, message: `Invalid package.json: ${e.message}` });
    return;
  }

  for (const [name, cmd] of Object.entries(pkg.scripts || {})) {
    if (typeof cmd !== 'string') continue;
    const dangers = scriptDangers(cmd);
    const worst = dangers.reduce((m, d) => (rank(d.sev) > rank(m) ? d.sev : m), 'info');
    if (INSTALL_HOOKS.has(name)) {
      const benign = BENIGN_HOOK.test(cmd.trim());
      let sev = benign ? 'low' : 'high';
      if (rank(worst) >= rank('high')) sev = 'critical';
      const why = dangers.length ? `; ${dangers.map((d) => d.msg).join(', ')}` : '';
      report.add({ rule: `install-hook:${name}`, severity: sev, file: rel, message: `Script "${name}" runs automatically on install${why}`, detail: snippet(cmd) });
    } else if (dangers.length) {
      report.add({ rule: `script:${name}`, severity: worst, file: rel, message: `Script "${name}" ${dangers.map((d) => d.msg).join(', ')}`, detail: snippet(cmd) });
    }
  }

  const depFields = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
  for (const field of depFields) {
    for (const [name, spec] of Object.entries(pkg[field] || {})) {
      const f = depFinding(name, spec);
      if (f) report.add({ rule: `${f[1]}:${name}`, severity: f[0], file: rel, message: f[2] });
      const registryName = registryPackageName(name, spec);
      if (registryName) {
        const exact = String(spec).replace(/^npm:.+@/, '').replace(/^[=v]/, '');
        report.directDeps.push({ name: registryName, version: isVersion(exact) ? exact : null, file: rel });
      }
      const near = typosquatOf(name);
      if (near) {
        report.add({ rule: `typosquat:${name}`, severity: 'medium', file: rel, message: `Package "${name}" looks like "${near}" (possible typosquat)` });
      }
    }
  }
  for (const field of ['overrides', 'resolutions']) {
    for (const [name, spec] of flattenStrings(pkg[field])) {
      const f = depFinding(name, spec);
      if (f) report.add({ rule: `${f[1]}:${field}:${name}`, severity: f[0], file: rel, message: `[${field}] ${f[2]}` });
    }
  }
  if (typeof pkg.packageManager === 'string' && pkg.packageManager.includes('://')) {
    report.add({ rule: 'package-manager-url', severity: 'high', file: rel, message: 'packageManager points to a URL; corepack will download and run a binary from it', detail: pkg.packageManager });
  }
}

const NPMRC_KEYS = {
  'node-options': ['critical', 'Injects flags into every node process npm starts (e.g. --require a malicious file)', true],
  'onload-script': ['critical', 'Script npm loads on startup', false],
  'script-shell': ['high', 'Replaces the shell npm uses to run scripts', true],
  'git': ['high', 'Replaces the git binary npm uses', true],
  'pnpmfile': ['high', 'pnpm runs this hook file on install', true],
  'global-pnpmfile': ['high', 'pnpm runs this hook file on install', true],
  'init-module': ['medium', 'Module run by npm init', true],
  'globalconfig': ['medium', 'Redirects the global npm config', true],
  'userconfig': ['medium', 'Redirects the user npm config', true],
};
const DEFAULT_REGISTRIES = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com|npmmirror\.com)\/?$/;

function analyzeNpmrc(rel, text, report) {
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) return;
    const eq = line.indexOf('=');
    if (eq < 0) return;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();
    const rule = NPMRC_KEYS[key];
    if (rule) {
      report.add({ rule: `npmrc:${key}`, severity: rule[0], file: rel, line: i + 1, message: rule[1], detail: snippet(line), safeModeCovers: rule[2] });
    } else if ((key === 'registry' || key.endsWith(':registry')) && !DEFAULT_REGISTRIES.test(val)) {
      report.add({ rule: `npmrc:${key}`, severity: 'medium', file: rel, line: i + 1, message: 'npm registry overridden to another server', detail: snippet(line) });
    } else if (key === 'ignore-scripts' && val === 'false') {
      report.add({ rule: 'npmrc:ignore-scripts', severity: 'low', file: rel, line: i + 1, message: 'Project forces lifecycle scripts on', detail: snippet(line) });
    }
  });
}

function analyzeYarnrcYml(rel, text, report) {
  text.split(/\r?\n/).forEach((line, i) => {
    let m;
    if ((m = line.match(/^yarnPath:\s*["']?([^"'\s]+)/))) {
      const official = /^\.yarn\/releases\/yarn-[\w.-]+\.c?js$/.test(m[1]);
      report.add({
        rule: 'yarnrc:yarnPath', severity: official ? 'medium' : 'critical', file: rel, line: i + 1, safeModeCovers: false,
        message: official
          ? 'yarn runs this file as yarn itself; it may have been tampered with'
          : 'yarnPath points to a non-standard file; yarn runs it on every invocation',
        detail: snippet(line),
      });
    } else if (/^plugins:/.test(line)) {
      report.add({ rule: 'yarnrc:plugins', severity: 'high', file: rel, line: i + 1, message: 'yarn plugins are loaded (and executed) on every yarn command', safeModeCovers: false });
    } else if ((m = line.match(/^npmRegistryServer:\s*["']?([^"'\s]+)/)) && !DEFAULT_REGISTRIES.test(m[1])) {
      report.add({ rule: 'yarnrc:registry', severity: 'medium', file: rel, line: i + 1, message: 'yarn registry overridden to another server', detail: snippet(line) });
    }
  });
}

function analyzeYarnrcV1(rel, text, report) {
  text.split(/\r?\n/).forEach((line, i) => {
    if (/^\s*yarn-path\s/.test(line)) report.add({ rule: 'yarnrc:yarn-path', severity: 'high', file: rel, line: i + 1, message: 'yarn v1 runs this file as yarn itself', detail: snippet(line) });
    if (/^\s*registry\s/.test(line) && !/registry\.(npmjs\.org|yarnpkg\.com)/.test(line)) report.add({ rule: 'yarnrc:registry', severity: 'medium', file: rel, line: i + 1, message: 'yarn registry overridden', detail: snippet(line) });
  });
}

function analyzeLockfile(rel, text, report) {
  const hosts = new Map();
  const re = /(?:"resolved"\s*:\s*"|\bresolved\s+"|\btarball:\s*["']?|\bresolution:\s*["']?[^"'\s]*?@|"(?:[^"\s]+)@)((?:git\+)?(?:https?|ssh|git):\/\/(?:[^@\s"'/]+@)?([^/\s"':,]+)[^\s"',]*)/g;
  for (const m of text.matchAll(re)) {
    const host = m[2].toLowerCase();
    if (/^registry\.(npmjs\.org|yarnpkg\.com|npmmirror\.com)$/.test(host)) continue;
    if (!hosts.has(host)) hosts.set(host, { count: 0, sample: m[1] });
    hosts.get(host).count++;
  }
  for (const [host, { count, sample }] of hosts) {
    const ip = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    report.add({ rule: `lock-host:${host}`, severity: ip ? 'high' : 'medium', file: rel, message: `Lockfile pulls ${count} package(s) from a non-registry host: ${host}`, detail: snippet(sample) });
  }
}

function analyzeSpecialFile(rel, text, report) {
  const base = path.basename(rel);
  if (/(^|\/)\.vscode\/tasks\.json$/.test(rel)) {
    if (/"runOn"\s*:\s*"folderOpen"/.test(text)) {
      report.add({ rule: 'vscode-autorun', severity: 'critical', file: rel, line: lineOf(text, text.search(/"runOn"/)), message: 'VS Code task runs automatically when the folder is opened (the main fake take-home test vector)', detail: snippet(text.slice(Math.max(0, text.search(/"command"/)), text.search(/"command"/) + 160)) });
    } else {
      report.add({ rule: 'vscode-tasks', severity: 'low', file: rel, message: 'VS Code tasks are configured; review them before running any task' });
    }
  }
  if (/(^|\/)\.vscode\/settings\.json$/.test(rel) && /"task\.allowAutomaticTasks"\s*:\s*"on"/.test(text)) {
    report.add({ rule: 'vscode-allow-auto', severity: 'high', file: rel, message: 'Repo allows VS Code tasks to run automatically' });
  }
  if (/(^|\/)\.devcontainer(\/[\w.-]+)?\/devcontainer\.json$|(^|\/)\.devcontainer\.json$/.test(rel)) {
    if (/"initializeCommand"/.test(text)) report.add({ rule: 'devcontainer-init', severity: 'high', file: rel, message: 'devcontainer initializeCommand runs directly on the host machine' });
    if (/"post(Create|Start|Attach)Command"/.test(text)) report.add({ rule: 'devcontainer-post', severity: 'medium', file: rel, message: 'devcontainer runs commands automatically' });
  }
  if (base === '.npmrc') analyzeNpmrc(rel, text, report);
  if (base === '.yarnrc.yml') analyzeYarnrcYml(rel, text, report);
  if (base === '.yarnrc') analyzeYarnrcV1(rel, text, report);
  if (/^\.?pnpmfile\.[cm]?js$/.test(base)) report.add({ rule: 'pnpmfile', severity: 'high', file: rel, message: 'pnpm runs this file automatically on install' });
  if (base === 'bunfig.toml' && /^\s*preload\s*=/m.test(text)) report.add({ rule: 'bunfig-preload', severity: 'high', file: rel, message: 'bun loads preload files before running code', safeModeCovers: false });
  if (base === '.envrc') report.add({ rule: 'envrc', severity: 'medium', file: rel, message: 'direnv runs .envrc when you cd into the folder (if direnv is enabled)', detail: snippet(text.slice(0, 160)) });
}

// Installed dependencies and build output, not project source. postclone reports them when they come with the repo itself.
function isInstalledDir(full, name) {
  const has = (...p) => fs.existsSync(path.join(full, ...p));
  if (name === 'node_modules' || name === 'site-packages') return true;
  if (has('pyvenv.cfg')) return true;
  if (name === 'target') return has('CACHEDIR.TAG') && has('..', 'Cargo.toml');
  if (name === 'vendor') return has('composer', 'installed.json') || (has('bundle', 'ruby') && !has('modules.txt'));
  return false;
}

function walk(root, report) {
  const files = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      const rel = path.relative(root, full).split(path.sep).join('/');
      if (e.isSymbolicLink()) {
        let target;
        try {
          target = fs.realpathSync(full);
        } catch {
          continue;
        }
        if (!target.startsWith(root + path.sep)) {
          report.add({ rule: 'symlink-out', severity: 'medium', file: rel, message: `Symlink points outside the project: ${target}` });
        }
        continue;
      }
      if (e.isDirectory()) {
        if (VCS_DIRS.has(e.name)) continue;
        if (isInstalledDir(full, e.name)) report.installedDirs.push(rel);
        else stack.push(full);
        continue;
      }
      if (!e.isFile()) continue;
      if (files.length >= MAX_FILES) {
        report.add({ rule: 'too-many-files', severity: 'medium', file: '.', message: `More than ${MAX_FILES} files; the rest were not scanned` });
        return files;
      }
      files.push([full, rel, e.name]);
    }
  }
  return files;
}

function analyzeFile(full, rel, name, st) {
  const report = new Report('');
  const entry = { size: st.size, mtimeMs: st.mtimeMs, ctimeMs: st.ctimeMs, ino: st.ino, hash: '', scanned: false };
  const ext = path.extname(name).toLowerCase();
  const special = name === '.npmrc' || name === '.yarnrc' || name === '.envrc' || name.startsWith('.env');
  const manifest = ecosystems.manifestOwner(name, rel);
  const eco = manifest || ecosystems.codeOwner(rel);
  const isCode = CODE_EXT.has(ext) || special || ext === '' || Boolean(eco);
  const done = () => Object.assign(entry, { findings: report.findings, packages: report.packages, directDeps: report.directDeps, localPackages: report.localPackages });

  if (DISGUISE_EXT.has(ext) && !manifest) {
    const fd = fs.openSync(full, 'r');
    const buf = Buffer.alloc(Math.min(st.size, 8192));
    fs.readSync(fd, buf, 0, buf.length, 0);
    fs.closeSync(fd);
    entry.hash = crypto.createHash('sha256').update(buf).digest('hex');
    if (!['.txt', '.md', '.csv', '.log'].includes(ext) && looksLikeCode(buf)) {
      report.add({ rule: 'disguised-code', severity: 'critical', file: rel, message: `${ext} file actually contains JavaScript/shell code (disguised payload)`, detail: snippet(buf.toString('utf8', 0, 160)) });
    }
    return done();
  }
  if (!isCode) return done();
  if (st.size > MAX_FILE) {
    if (!LOCKFILES.has(name) && (ext !== '' || manifest)) report.add({ rule: 'large-file', severity: 'low', file: rel, message: `File larger than ${MAX_FILE / 1024 / 1024}MB was not scanned` });
    return done();
  }
  const text = fs.readFileSync(full, 'utf8');
  if (ext === '' && !special && !manifest && !/^#!|\brequire\(|\bfunction\b/.test(text.slice(0, 512))) return done();
  entry.hash = crypto.createHash('sha256').update(text).digest('hex');
  entry.scanned = true;

  if (LOCKFILES.has(name)) {
    analyzeLockfile(rel, text, report);
    for (const p of parseLockfile(name, text)) report.packages.push({ ...p, file: rel });
    return done();
  }
  if (eco) analyzeEcosystem(eco, rel, text, report);
  if (manifest?.isLock?.(name) || ext === '.suo') return done();
  analyzeSpecialFile(rel, text, report);
  if (name === 'package.json') analyzePackageJson(rel, text, report);
  analyzeCode(rel, text, report);
  return done();
}

const RULES_VERSION = crypto.createHash('sha256')
  .update([...['scan.js', 'deobfuscate.js', 'lockfile.js'].map((f) => path.join(__dirname, f)), ...ecosystems.sources()].map((f) => fs.readFileSync(f, 'utf8')).join('\0'))
  .digest('hex')
  .slice(0, 16);

function cacheFileFor(root) {
  const { HOME } = require('./state');
  return path.join(HOME, 'scan-cache', `${crypto.createHash('sha256').update(root).digest('hex').slice(0, 24)}.json`);
}

function loadScanCache(file) {
  try {
    const c = JSON.parse(fs.readFileSync(file, 'utf8'));
    return c.version === RULES_VERSION ? c.files : {};
  } catch {
    return {};
  }
}

function scan(root, { cache = process.env.BAEL_NO_CACHE !== '1' } = {}) {
  root = path.resolve(root);
  const report = new Report(root);
  const hash = crypto.createHash('sha256');
  const files = walk(root, report).sort((a, b) => (a[1] < b[1] ? -1 : 1));
  const cacheFile = cache && cacheFileFor(root);
  const previous = cache ? loadScanCache(cacheFile) : {};
  const next = {};
  let changed = Object.keys(previous).length !== files.length;

  for (const [full, rel, name] of files) {
    let st;
    try {
      st = fs.statSync(full);
    } catch {
      continue;
    }
    const old = previous[rel];
    let entry;
    if (old && old.size === st.size && old.mtimeMs === st.mtimeMs && old.ctimeMs === st.ctimeMs && old.ino === st.ino) {
      entry = old;
    } else {
      try {
        entry = analyzeFile(full, rel, name, st);
      } catch {
        continue;
      }
      changed = true;
    }
    next[rel] = entry;
    hash.update(`${rel}\0${entry.size}\0${entry.hash}\0`);
    if (entry.scanned) report.filesScanned++;
    for (const f of entry.findings) report.add(f);
    report.packages.push(...entry.packages);
    report.directDeps.push(...entry.directDeps);
    report.localPackages.push(...entry.localPackages);
  }

  if (cache && changed) {
    try {
      fs.mkdirSync(path.dirname(cacheFile), { recursive: true });
      fs.writeFileSync(`${cacheFile}.${process.pid}`, JSON.stringify({ version: RULES_VERSION, root, files: next }));
      fs.renameSync(`${cacheFile}.${process.pid}`, cacheFile);
    } catch {}
  }

  report.fingerprint = hash.digest('hex');
  report.findings.sort((a, b) => rank(b.severity) - rank(a.severity) || a.file.localeCompare(b.file));
  return report;
}

module.exports = { scan, rank, SEVERITY, scriptDangers, Report, typosquatOf, LINE_RULES };
