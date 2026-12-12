'use strict';

const path = require('node:path');
const { projectRoot, positionals } = require('./util');

const AUTO_EVENTS = /^(pre|post)-(install-cmd|update-cmd|autoload-dump|root-package-install|create-project-cmd|package-(install|update|uninstall)|status-cmd|archive-cmd|dependencies-solving|operations-exec|pool-create)$|^(init|command|pre-command-run|pre-file-download|post-file-download)$/;
const BENIGN = /^(@php (artisan|bin\/console) [\w:]+( --?[\w=-]+)*|@php -r "file_exists\('[\w./-]+'\) \|\| (copy|touch)\('[\w./-]+'(, '[\w./-]+')?\);"|Illuminate\\Foundation\\ComposerScripts::\w+|@(auto-scripts|[\w:-]+)|[\w:]+ (cache:clear|assets:install).*)$/;
const PLATFORM = /^(php(-\w+)?|hhvm|ext-.*|lib-.*|composer(-\w+)*)$/;
const OK_REPO = /^https?:\/\/(repo\.)?packagist\.org(\/|$)/;
const clean = (url) => String(url).replace(/\/\/[^@/]*@/, '//');
const numeric = (v) => String(v || '').match(/^v?(\d+(?:\.\d+)+(?:-[\w.]+)?)$/)?.[1] || null;

function composerJson(ctx) {
  const data = JSON.parse(ctx.text);
  if (data.name) ctx.local(data.name);
  for (const [event, value] of Object.entries(data.scripts || {})) {
    const auto = AUTO_EVENTS.test(event);
    for (const cmd of [].concat(value)) {
      if (typeof cmd !== 'string' || BENIGN.test(cmd)) continue;
      const line = ctx.lineAt(ctx.text.indexOf(JSON.stringify(event)));
      const inline = /\bphp\b[^|;&]*\s-r\b/.test(cmd) ? { sev: 'high', msg: 'runs inline code (php -r)' } : null;
      const danger = ctx.script(cmd) || inline;
      if (danger) ctx.add(`composer-script:${event}`, auto ? danger.sev : 'medium', `Composer script "${event}" ${danger.msg}${auto ? '; it runs by itself' : ''}`, { line, detail: cmd });
      else if (auto) ctx.add(`composer-script:${event}`, 'medium', `Composer runs this by itself on "${event}"`, { line, detail: cmd });
    }
  }
  for (const [name, spec] of [...Object.entries(data.require || {}), ...Object.entries(data['require-dev'] || {})]) {
    if (PLATFORM.test(name) || !name.includes('/')) continue;
    ctx.dep(name.toLowerCase(), numeric(spec), ctx.lineAt(ctx.text.indexOf(JSON.stringify(name))));
  }
  const repos = Array.isArray(data.repositories) ? data.repositories : Object.values(data.repositories || {});
  for (const r of repos) {
    if (!r?.url || r.type === 'path' || OK_REPO.test(r.url)) continue;
    ctx.add(`composer-repo:${clean(r.url)}`, /^http:/.test(r.url) ? 'high' : 'medium', `Packages can come from ${clean(r.url)} instead of Packagist`, { safeModeCovers: false });
  }
  const allow = data.config?.['allow-plugins'];
  if (allow === true || allow?.['*'] === true) ctx.add('composer-allow-plugins', 'medium', 'Lets every Composer plugin run code during install');
  if (data.config?.['secure-http'] === false || data.config?.['disable-tls'] === true) ctx.add('composer-insecure', 'high', 'Turns off HTTPS protection for package downloads');
}

function analyze(ctx) {
  if (ctx.base === 'composer.json') return composerJson(ctx);
  if (ctx.base === 'composer.lock') {
    const data = JSON.parse(ctx.text);
    for (const p of [...(data.packages || []), ...(data['packages-dev'] || [])]) {
      if (numeric(p.version)) ctx.pkg(p.name.toLowerCase(), numeric(p.version));
      const url = p.dist?.url || p.source?.url || '';
      if (/^http:/.test(url)) ctx.add(`composer-http:${p.name}`, 'high', `Lockfile downloads "${p.name}" over plain HTTP: ${clean(url)}`);
    }
  }
}

const VALUE = new Set(['-d', '--working-dir', '--repository', '--stability', '-s']);
const root = (cwd) => projectRoot(cwd, (f) => f === 'composer.json' || f === 'artisan');

function classify(name, args, cwd) {
  const r = root(cwd);
  if (name === 'php') {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (['-r', '-v', '--version', '-h', '--help', '-i', '-m', '-l', '--ini'].includes(a)) return null;
      if (a === '-S') return r ? { kind: 'run', root: r } : null;
      if (['-d', '-c', '-t'].includes(a)) i++;
      else if (!a.startsWith('-') || a === '-f') {
        const script = root(path.dirname(path.resolve(cwd, a === '-f' ? args[i + 1] || '.' : a)));
        return script ? { kind: 'run', root: script } : null;
      }
    }
    return null;
  }
  const pos = positionals(args, VALUE);
  const global = pos[0] === 'global';
  const sub = pos[global ? 1 : 0];
  const specs = pos.slice(global ? 2 : 1);
  if (!sub) return null;
  if (sub === 'create-project') return specs.length ? { kind: 'dlx', root: null, specs: specs.slice(0, 1) } : null;
  if (sub === 'require' || sub === 'r') return global ? { kind: 'dlx', root: null, specs } : { kind: 'install', root: r, specs };
  if (global || !r) return null;
  if (['install', 'i', 'update', 'u', 'upgrade', 'reinstall', 'remove', 'dump-autoload', 'dumpautoload'].includes(sub)) return { kind: 'install', root: r };
  if (['about', 'archive', 'audit', 'browse', 'clear-cache', 'config', 'diagnose', 'help', 'init', 'licenses', 'list', 'outdated', 'search', 'self-update', 'show', 'status', 'validate', 'why', 'why-not'].includes(sub)) return null;
  return { kind: 'run', root: r };
}

function parseSpec(spec) {
  const [name, v] = spec.split(/[:=]/);
  return name.includes('/') ? { name: name.toLowerCase(), version: numeric(v) } : { local: spec };
}

module.exports = {
  id: 'php',
  osv: 'Packagist',
  registryUrl: (name) => `https://repo.packagist.org/p2/${name}.json`,
  // A package that only has dev branches is published under this name instead.
  registryFallback: (name) => `https://repo.packagist.org/p2/${name}~dev.json`,
  privateIndexRule: /^composer-repo:/,
  isManifest: (base) => base === 'composer.json' || base === 'composer.lock',
  isLock: (base) => base === 'composer.lock',
  analyze,
  code: {
    ext: /\.(php|phtml|inc)$/,
    comments: '//',
    network: /\bcurl_exec\s*\(|\bfsockopen\s*\(|\bfile_get_contents\s*\(\s*['"]https?:/,
    execRemote: /(?<![>:\w])eval\s*\([^\n]*(file_get_contents|curl_exec|\$(response|body|data|res|payload)\b)/,
    exec: /(?<![>:\w])eval\s*\(/,
    rules: [
      { id: 'dynamic-exec', sev: 'medium', re: /(?<![>:\w])(eval|create_function)\s*\(/, msg: 'Dynamic code execution (eval)' },
      { id: 'php-encoded-exec', sev: 'critical', re: /(?<![>:\w])(eval|assert)\s*\([^\n]*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/, msg: 'Decodes a hidden payload and executes it' },
      { id: 'php-webshell', sev: 'critical', re: /(?<![>:\w])(eval|assert|system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/, msg: 'Runs whatever a web request sends (web shell)' },
    ],
  },
  popular: ['laravel/framework', 'symfony/console', 'guzzlehttp/guzzle', 'monolog/monolog', 'phpunit/phpunit', 'nesbot/carbon', 'doctrine/orm', 'doctrine/dbal', 'vlucas/phpdotenv', 'ramsey/uuid', 'league/flysystem', 'twig/twig', 'fakerphp/faker', 'mockery/mockery', 'firebase/php-jwt', 'phpmailer/phpmailer', 'predis/predis'],
  tools: { composer: {}, php: { script: { eval: ['-r', '-i', '-m', '-l'], value: ['-d', '-c', '-t'], run: ['-S', '-f'] } } },
  classify,
  parseSpec,
  safe: (name, args) => (name === 'composer' ? { args: [...args, '--no-scripts', '--no-plugins'], env: {} } : null),
};
