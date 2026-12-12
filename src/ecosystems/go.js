'use strict';

const path = require('node:path');
const { projectRoot, positionals, installTimeRisk } = require('./util');

const RISK = {
  network: /\bhttp\.(Get|Post|PostForm|Head|NewRequest\w*)\s*\(|\bnet\.Dial\w*\s*\(/,
  process: /\bexec\.Command(Context)?\s*\(|\bsyscall\.(Exec|ForkExec)\s*\(|\bos\.StartProcess\s*\(/,
  exec: /\bplugin\.Open\s*\(/,
};

function goMod(ctx) {
  let block = null;
  ctx.text.split(/\r?\n/).forEach((raw, i) => {
    const indirect = /\/\/\s*indirect/.test(raw);
    let line = raw.replace(/\/\/.*$/, '').trim();
    if (!line) return;
    if (line === ')') {
      block = null;
      return;
    }
    const open = line.match(/^(\w+)\s*\($/);
    if (open) {
      block = open[1];
      return;
    }
    let verb = block;
    if (!block) [, verb, line] = line.match(/^(\w+)\s+(.*)$/) || [null, null, ''];
    if (verb === 'module') ctx.local(line);
    if (verb === 'require') {
      const [name, version] = line.split(/\s+/);
      const v = (version || '').replace(/^v/, '').replace(/\+incompatible$/, '');
      if (indirect) ctx.pkg(name, v);
      else ctx.dep(name, v || null, i + 1);
    }
    if (verb === 'replace') {
      const m = line.match(/^(\S+)(?:\s+v\S+)?\s*=>\s*(\S+)/);
      if (m && !/^[./]/.test(m[2])) ctx.add(`go-replace:${m[1]}`, 'medium', `go.mod swaps module ${m[1]} for ${m[2]}`, { line: i + 1 });
      if (m && !/^[./]/.test(m[2])) ctx.pkg(m[2], (line.match(/=>\s*\S+\s+v(\S+)/) || [])[1]);
    }
  });
}

function autoRunBodies(code) {
  const out = [];
  for (const m of code.matchAll(/^func (init\(\)|TestMain\([^)]*\)) *\{/gm)) {
    const end = code.indexOf('\n}', m.index);
    out.push({ name: m[1].startsWith('init') ? 'init()' : 'TestMain', index: m.index, body: code.slice(m.index, end < 0 ? undefined : end) });
  }
  // Seen in real Go malware: a throwaway package-level variable whose initializer calls the payload.
  for (const m of code.matchAll(/^var \w+(?: \w+)? = (\w+)\(\)/gm)) {
    const start = code.search(new RegExp(`^func ${m[1]}\\(\\)`, 'm'));
    if (start < 0) continue;
    const end = code.indexOf('\n}', start);
    out.push({ name: `a package-level variable (${m[1]})`, index: m.index, body: code.slice(start, end < 0 ? undefined : end) });
  }
  return out;
}

function analyze(ctx) {
  const { base, text, code } = ctx;
  if (base === 'go.mod' || base === 'go.work') return goMod(ctx);
  if (!base.endsWith('.go')) return;
  for (const m of text.matchAll(/^\/\/go:generate\s+(.+)$/gm)) {
    const danger = ctx.script(m[1]);
    if (danger) ctx.add('go-generate', danger.sev, `go generate command ${danger.msg}`, { line: ctx.lineAt(m.index), detail: m[1] });
  }
  for (const m of code.matchAll(/(?:\b\w+\[\d+\]\s*\+\s*){8,}\w+\[\d+\]/g)) {
    const idx = [...m[0].matchAll(/\[(\d+)\]/g)].map((x) => Number(x[1]));
    if (idx.every((n, i) => !i || n > idx[i - 1])) continue;
    ctx.add('go-indexed-string', 'critical', 'Builds a hidden string from shuffled array elements (used by Go malware to hide a shell command)', { line: ctx.lineAt(m.index), detail: m[0] });
    break;
  }
  for (const b of autoRunBodies(code)) {
    const risk = installTimeRisk(b.body, RISK);
    if (risk.severity && risk.severity !== 'medium') {
      ctx.add('go-autorun', risk.severity, `Code in ${b.name} runs before main() and ${risk.why}`, { line: ctx.lineAt(b.index) });
    }
  }
}

const VALUE = new Set(['-C', '-o', '-p', '-run', '-bench', '-count', '-timeout', '-tags', '-ldflags', '-gcflags', '-asmflags', '-mod', '-modfile', '-overlay', '-pkgdir', '-toolexec', '-exec', '-coverprofile', '-cpu', '-parallel', '-covermode', '-coverpkg', '-buildmode', '-compiler', '-installsuffix']);
const root = (cwd) => projectRoot(cwd, (f) => f === 'go.mod' || f === 'go.work');
const isRemote = (s) => s.includes('@') && /^[\w-]+(\.[\w-]+)+\//.test(s);

function classify(name, args, cwd) {
  const pos = positionals(args, VALUE);
  const sub = pos[0];
  if (sub === 'run' || sub === 'install') {
    const specs = (sub === 'run' ? pos.slice(1, 2) : pos.slice(1)).filter(isRemote);
    if (specs.length) return { kind: 'dlx', root: null, specs };
  }
  const local = sub === 'run' && pos[1] && !path.isAbsolute(pos[1]) ? path.resolve(cwd, pos[1].endsWith('.go') ? path.dirname(pos[1]) : pos[1]) : cwd;
  const r = root(local) || root(cwd);
  if (sub === 'get') return { kind: 'install', root: r, specs: pos.slice(1).filter((s) => /^[\w-]+(\.[\w-]+)+\//.test(s)) };
  if (!r) return null;
  if (['run', 'test', 'generate', 'tool'].includes(sub)) return { kind: 'run', root: r };
  if (['build', 'install', 'vet'].includes(sub) || (sub === 'mod' && ['download', 'tidy', 'vendor'].includes(pos[1]))) return { kind: 'install', root: r };
  return null;
}

function parseSpec(spec) {
  const [name, v] = spec.split('@');
  return { name, version: /^v\d+\.\d+\.\d+/.test(v || '') ? v.slice(1) : null };
}

module.exports = {
  id: 'go',
  osv: 'Go',
  isManifest: (base) => base === 'go.mod' || base === 'go.work',
  analyze,
  code: {
    ext: /\.go$/,
    comments: '//',
    network: RISK.network,
    rules: [
      { id: 'go-shell-url', sev: 'high', re: /exec\.Command(Context)?\([^\n]*["`](\/bin\/)?(ba|z)?sh["`][^\n]*https?:\/\//, msg: 'Runs a shell command that contains a URL' },
    ],
  },
  popular: ['github.com/gin-gonic/gin', 'github.com/gorilla/mux', 'github.com/spf13/cobra', 'github.com/spf13/viper', 'github.com/stretchr/testify', 'github.com/sirupsen/logrus', 'github.com/boltdb/bolt', 'github.com/labstack/echo', 'github.com/gofiber/fiber', 'github.com/go-chi/chi', 'github.com/redis/go-redis', 'github.com/lib/pq', 'github.com/jackc/pgx', 'github.com/google/uuid', 'github.com/joho/godotenv', 'github.com/golang-jwt/jwt', 'github.com/ethereum/go-ethereum', 'github.com/shopspring/decimal', 'github.com/areknoster/hypert', 'github.com/loov/layout', 'github.com/urfave/cli', 'github.com/fatih/color', 'go.uber.org/zap', 'gorm.io/gorm'],
  normalize: (name) => name.replace(/\/v\d+$/, ''),
  tools: { go: {} },
  classify,
  parseSpec,
};
