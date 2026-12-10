'use strict';

const MAX_TEXT = 512 * 1024;
const API_NAMES = /^(eval|Function|require|constructor|child_process|node:child_process|exec|execSync|spawn|spawnSync|execFile|execFileSync|fork|mainModule|_load|binding|dlopen)$/;
const SHELL = /child_process|\/bin\/(ba|z|da)?sh\b|powershell|cmd\.exe|\bcurl\s|\bwget\s|\bchmod\s+\+x/i;
const URL_RE = /\b(https?|wss?|ftp):\/\//i;

function unescapeJs(raw) {
  return raw.replace(/\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|[0-7]{1,3}|\r?\n|.)/g, (_, e) => {
    if (e[0] === 'x') return String.fromCharCode(parseInt(e.slice(1), 16));
    if (e[0] === 'u') {
      const hex = e[1] === '{' ? e.slice(2, -1) : e.slice(1);
      const cp = parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }
    if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8));
    if (e === '\n' || e === '\r\n') return '';
    return { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', v: '\v' }[e] ?? e;
  });
}

function extractStrings(text) {
  const out = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i);
      if (nl < 0) break;
      i = nl;
      continue;
    }
    if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end < 0) break;
      i = end + 2;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      let raw = '';
      let ok = true;
      while (j < n && text[j] !== c) {
        if (text[j] === '\\') {
          raw += text.slice(j, j + 2);
          j += 2;
          continue;
        }
        if (c === '`' && text[j] === '$' && text[j + 1] === '{') ok = false;
        if (c !== '`' && text[j] === '\n') {
          ok = false;
          break;
        }
        raw += text[j++];
      }
      if (ok && j < n) out.push({ raw, value: unescapeJs(raw), start: i, end: j + 1 });
      i = j + 1;
      continue;
    }
    i++;
  }
  return out;
}

function entropy(s) {
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function makeSensitive(lineRules) {
  const strong = lineRules.filter((r) => ['raw-ip-url', 'payload-host', 'stealer-target', 'pipe-to-shell', 'powershell'].includes(r.id));
  return (s) => {
    const t = s.trim();
    if (API_NAMES.test(t)) return `the API name "${t}"`;
    for (const r of strong) if (r.re.test(s)) return r.msg.charAt(0).toLowerCase() + r.msg.slice(1);
    if (SHELL.test(s)) return 'a shell command';
    if (URL_RE.test(s)) return 'a URL';
    return null;
  };
}

const show = (s) => {
  const t = JSON.stringify(s).slice(1, -1);
  return t.length > 140 ? `${t.slice(0, 137)}...` : t;
};
const printable = (s) => s.length > 0 && /^[\x20-\x7E\t\r\n]+$/.test(s);

function analyzeObfuscation(rel, text, report, { generated, lineRules, lineOf }) {
  if (generated || text.length > MAX_TEXT) return;
  const sensitive = makeSensitive(lineRules);
  const add = (rule, severity, index, message) => report.add({ rule, severity, file: rel, line: lineOf(text, index), message });
  const strings = extractStrings(text);

  for (let k = 0; k < strings.length; k++) {
    const pieces = [strings[k]];
    while (k + 1 < strings.length && /^\s*\+\s*$/.test(text.slice(pieces[pieces.length - 1].end, strings[k + 1].start))) {
      pieces.push(strings[++k]);
    }
    const joined = pieces.map((p) => p.value).join('');
    const what = sensitive(joined);
    if (!what) continue;
    const hiddenInPieces = pieces.length > 1 && !pieces.some((p) => sensitive(p.value) === what);
    const hiddenInEscapes = pieces.some((p) => p.raw !== p.value && /\\[xu0-7]/.test(p.raw)) && !sensitive(pieces.map((p) => p.raw).join(''));
    if (hiddenInPieces || hiddenInEscapes) {
      const how = hiddenInPieces ? `${pieces.length} string pieces` : 'escape sequences';
      add('obfuscated-string', 'high', pieces[0].start, `String built from ${how} spells ${what}: "${show(joined)}"`);
    }
  }

  for (const s of strings) {
    const after = text.slice(s.end, s.end + 60);
    if (/^\s*\.split\(\s*(['"`])\1\s*\)\s*\.reverse\(\s*\)\s*\.join\(/.test(after)) {
      const reversed = [...s.value].reverse().join('');
      const what = sensitive(reversed);
      if (what && !sensitive(s.value)) add('reversed-string', 'high', s.start, `Reversed string spells ${what}: "${show(reversed)}"`);
    }
    const v = s.value;
    if (v.length >= 200 && !v.startsWith('data:')) {
      const b64 = /^[A-Za-z0-9+/=_-]+$/.test(v) && entropy(v) > 5.0;
      const hex = /^[0-9a-fA-F]+$/.test(v) && v.length >= 256;
      if (b64 || hex) add('high-entropy-blob', 'medium', s.start, `Long ${hex ? 'hex' : 'base64-like'} blob (${v.length} chars), often an encoded or encrypted payload`);
    }
    if (/^[0-9a-fA-F]{16,}$/.test(v) && v.length % 2 === 0) {
      const decoded = Buffer.from(v, 'hex').toString('latin1');
      const what = printable(decoded) && sensitive(decoded);
      if (what) add('hex-payload', 'high', s.start, `Hex string decodes to ${what}: "${show(decoded)}"`);
    }
  }

  for (const m of text.matchAll(/\[\s*((?:(['"`])[^'"`\n\\]*\2\s*,\s*)+(['"`])[^'"`\n\\]*\3)\s*\]\s*\.join\(\s*(['"`])\4\s*\)/g)) {
    const parts = [...m[1].matchAll(/(['"`])([^'"`\n\\]*)\1/g)].map((p) => p[2]);
    const joined = parts.join('');
    const what = sensitive(joined);
    if (what && !parts.some((p) => sensitive(p) === what)) add('obfuscated-string', 'high', m.index, `Array of ${parts.length} strings joined together spells ${what}: "${show(joined)}"`);
  }

  for (const m of text.matchAll(/String\.fromCharCode\s*\(\s*((?:0x[0-9a-f]+|\d+)(?:\s*,\s*(?:0x[0-9a-f]+|\d+)){3,})\s*\)/gi)) {
    const decoded = m[1].split(/\s*,\s*/).map((x) => String.fromCharCode(Number(x))).join('');
    const what = sensitive(decoded);
    if (what) add('charcode-string', 'high', m.index, `String.fromCharCode(...) spells ${what}: "${show(decoded)}"`);
  }
  if (/fromCharCode/.test(text)) {
    for (const m of text.matchAll(/\[\s*((?:(?:0x[0-9a-f]{2}|\d{2,3})\s*,\s*){5,}(?:0x[0-9a-f]{2}|\d{2,3}))\s*\]/gi)) {
      const decoded = m[1].split(/\s*,\s*/).map((x) => String.fromCharCode(Number(x))).join('');
      const what = printable(decoded) && sensitive(decoded);
      if (what) add('charcode-string', 'high', m.index, `Array of character codes spells ${what}: "${show(decoded)}"`);
    }
  }

  const patterns = [
    [/\.constructor\s*\.\s*constructor\b|\[\s*['"`]constructor['"`]\s*\]\s*\[\s*['"`]constructor['"`]\s*\]/, 'constructor-chain', 'high', 'Reaches the Function constructor through .constructor.constructor (eval without writing "eval")'],
    [/\(\s*0\s*,\s*eval\s*\)|\[\s*eval\s*\]|[=:]\s*eval\s*[;,)\n}]|\bReflect\.apply\s*\(\s*eval\b/, 'indirect-eval', 'high', 'Indirect reference to eval'],
    [/\bmodule\.constructor\b|\bModule\._load\s*\(|\bprocess\.binding\s*\(|\bprocess\.dlopen\s*\(/, 'node-internals', 'high', 'Uses Node internals (module.constructor, Module._load, process.binding) to load code around require'],
    [/\bimport\s*\(\s*['"`](data:|https?:)/, 'remote-import', 'high', 'Dynamic import() of a data: or http(s) URL'],
    [/\b(global|globalThis|window|self)\s*\[\s*(?!['"`][\w$]*['"`]\s*\])[^\]]/, 'computed-global', 'medium', 'Looks up a property on the global object with a computed key (can hide eval, require, Function)'],
    [/\brequire\s*\(\s*(?!['"`][^'"`]*['"`]\s*\))[^)\s]/, 'dynamic-require', 'low', 'require() with a computed module name'],
  ];
  for (const [re, rule, severity, message] of patterns) {
    const idx = text.search(re);
    if (idx >= 0) add(rule, severity, idx, message);
  }
  if (/\bcreateDecipheriv\s*\(/.test(text) && /\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.\w+|\bFunction\s*\(/.test(text)) {
    add('encrypted-payload', 'high', text.search(/\bcreateDecipheriv\s*\(/), 'Decrypts data and executes code in the same file (encrypted payload pattern)');
  }
}

module.exports = { analyzeObfuscation, extractStrings, unescapeJs, entropy };
