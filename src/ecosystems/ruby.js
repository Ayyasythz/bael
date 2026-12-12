'use strict';

const path = require('node:path');
const { projectRoot, positionals, flagValues, installTimeRisk } = require('./util');

const RISK = {
  network: /\bNet::HTTP\b|\bURI\.open\b|['"]open-uri['"]|\b(HTTParty|Faraday|RestClient|Excon)\b|\bTCPSocket\b/,
  process: /\bsystem\s*[( ]\s*['"%]|`[^`\n]+`|%x[[({]|\bIO\.popen\b|\bOpen3\b|\bKernel\.(exec|spawn|system)\b|\b(spawn|exec)\s*\(?\s*['"]/,
  exec: /(?<![.\w])eval\s*[( ]|\b(instance|class|module)_eval\s*\(?\s*[^\s{|d]|\bMarshal\.load\b/,
  benign: /\b(instance_)?eval\s*\(?\s*File\.read\b|`git [^`\n]*`|%x[[({]git [^\])}\n]*[\])}]|IO\.popen\(\s*(%w\[\s*git[^\]]*\]|\[?["']git\b[^\n]*)/g,
};
const RUBYGEMS = /^https?:\/\/(www\.)?rubygems\.org(\/|$)/;

function source(ctx, url, line) {
  if (RUBYGEMS.test(url)) return;
  ctx.add(`gem-source:${url.replace(/\/\/[^@/]*@/, '//')}`, /^http:/.test(url) ? 'high' : 'medium', `Gems come from another server: ${url.replace(/\/\/[^@/]*@/, '//')}`, { line });
}

function gemfile(ctx) {
  ctx.code.split(/\r?\n/).forEach((line, i) => {
    const src = line.match(/^\s*source[\s(]+["']([^"']+)["']/);
    if (src) source(ctx, src[1], i + 1);
    if (/^\s*plugin[\s(]+["']/.test(line)) ctx.add('bundler-plugin', 'medium', 'Bundler plugin: its code runs during bundle install', { line: i + 1 });
    const gem = line.match(/^\s*(?:gem|\w+\.add_(?:runtime_|development_)?dependency)[\s(]+["']([^"']+)["'](.*)$/);
    if (!gem) return;
    const [, name, rest] = gem;
    const remote = rest.match(/(?:\b(?:git|github|gist|bitbucket):|:(?:git|github|gist)\s*=>)\s*["']([^"']+)["']/);
    if (remote) ctx.add(`ruby-git-dep:${name}`, 'medium', `Gem "${name}" comes from a git repo (${remote[1]}) instead of RubyGems`, { line: i + 1 });
    else if (!/\bpath:|:path\s*=>/.test(rest)) ctx.dep(name, rest.match(/^\s*,\s*["'](?:=\s*)?(\d+\.\d+(?:\.\w+)*)["']/)?.[1] || null, i + 1);
  });
}

function gemfileLock(ctx) {
  let section = '';
  for (const line of ctx.text.split(/\r?\n/)) {
    if (/^[A-Z]/.test(line)) section = line.trim();
    const remote = line.match(/^ {2}remote: (\S+)/);
    if (remote && section === 'GIT') ctx.add(`ruby-git-dep:${remote[1]}`, 'medium', `Lockfile takes a gem from ${remote[1]} instead of RubyGems`);
    if (remote && section === 'GEM') source(ctx, remote[1]);
    const spec = line.match(/^ {4}(\S+) \(([^)]+)\)$/);
    if (!spec) continue;
    if (section === 'GEM') ctx.pkg(spec[1], spec[2].split('-')[0]);
    if (section === 'PATH') ctx.local(spec[1]);
  }
}

const AUTO = [
  [/^(Gemfile|gems\.rb)$/, 'Bundler executes the Gemfile as Ruby, and it'],
  [/\.gemspec$/, 'Bundler executes the gemspec as Ruby, and it'],
  [/^extconf\.rb$/, 'extconf.rb runs when the gem is installed, and it'],
  [/^(Rakefile|rakefile|Rakefile\.rb)$/, 'Rakefile runs on every rake command, and it'],
  [/^\.(irbrc|pryrc)$/, 'irb/pry load this file from the current folder, and it'],
];

function analyze(ctx) {
  const { base, rel, code } = ctx;
  if (base === 'Gemfile.lock' || base === 'gems.locked') return gemfileLock(ctx);
  if (/(^|\/)\.bundle\/config$/.test(rel)) {
    for (const m of ctx.text.matchAll(/^BUNDLE_MIRROR__\S*:\s*["']?([^"'\n]+)/gm)) source(ctx, m[1], ctx.lineAt(m.index));
    return;
  }
  if (/^(Gemfile|gems\.rb)$/.test(base) || base.endsWith('.gemspec')) gemfile(ctx);
  const auto = AUTO.find(([re]) => re.test(base));
  if (!auto) return;
  const risk = installTimeRisk(code, RISK);
  // Release tasks normally mix downloads and shell commands, so a Rakefile only blocks when it also decodes hidden data.
  const severity = /^rakefile/i.test(base) && risk.severity && !risk.encoded ? 'medium' : risk.severity;
  if (severity) ctx.add('ruby-autorun', severity, `${auto[1]} ${risk.why}`);
}

const VALUE = new Set(['-v', '--version', '-s', '--source', '-i', '--install-dir', '-n', '--bindir', '-P', '--trust-policy', '--platform', '-g', '--file', '--gemfile', '--path', '--jobs', '-j', '--retry', '--with', '--without', '--git', '--github', '--group', '--branch', '--ref']);
const isManifest = (base, rel = base) => /^(Gemfile|Gemfile\.lock|gems\.rb|gems\.locked|Rakefile|rakefile|Rakefile\.rb|\.irbrc|\.pryrc)$/.test(base) || base.endsWith('.gemspec') || /(^|\/)\.bundle\/config$/.test(rel);
const root = (cwd) => projectRoot(cwd, (f) => isManifest(f));
const project = (kind, cwd) => {
  const r = root(cwd);
  return r ? { kind, root: r } : null;
};

function classify(name, args, cwd) {
  const pos = positionals(args, VALUE);
  const sub = pos[0];
  if (name === 'bundle' || name === 'bundler') {
    if (sub === 'add') return flagValues(args, ['--git', '--github', '--path']).length ? project('install', cwd) : { kind: 'install', root: root(cwd), specs: pos.slice(1) };
    if (sub === undefined || ['install', 'update', 'lock', 'check', 'cache', 'package', 'outdated', 'pristine'].includes(sub)) return project('install', cwd);
    if (['exec', 'e', 'console'].includes(sub)) return project('run', cwd);
    return null;
  }
  if (name === 'gem') {
    if (!['install', 'i', 'exec'].includes(sub)) return null;
    const version = flagValues(args, ['-v', '--version'])[0];
    const all = sub === 'exec' ? pos.slice(1, 2) : pos.slice(1);
    const specs = all.map((s) => (version && !s.includes(':') ? `${s}:${version}` : s));
    return specs.length ? { kind: 'dlx', root: null, specs } : null;
  }
  if (name === 'rake') return project('run', cwd);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (/^-e/.test(a) || a === '-v' || a === '--version' || a === '-h' || a === '--help') return null;
    if (['-I', '-r', '-C', '-E'].includes(a)) i++;
    else if (!a.startsWith('-')) return project('run', path.dirname(path.resolve(cwd, a)));
  }
  return null;
}

function parseSpec(spec) {
  if (/\.gem$|^[./~]/.test(spec)) return { local: spec };
  const [name, v] = spec.split(':');
  return { name, version: /^\d+(\.\w+)+$/.test(v || '') ? v : null };
}

module.exports = {
  id: 'ruby',
  osv: 'RubyGems',
  registryUrl: (name) => `https://rubygems.org/api/v1/gems/${encodeURIComponent(name)}.json`,
  privateIndexRule: /^gem-source:/,
  isManifest,
  isLock: (base) => base === 'Gemfile.lock' || base === 'gems.locked',
  analyze,
  code: {
    ext: /\.(rb|rake|gemspec|ru)$|(^|\/)(Gemfile|Rakefile)$/,
    comments: '#',
    network: RISK.network,
    execRemote: /(?<![.\w])eval\s*[( ][^\n]*(Net::HTTP|URI\.open|open\(|\.body\b|decode64|inflate|unpack)/,
    exec: /(?<![.\w])eval\s*\(/,
    rules: [
      { id: 'dynamic-exec', sev: 'medium', re: /(?<![.\w])eval\s*\(/, msg: 'Dynamic code execution (eval)' },
      { id: 'ruby-encoded-exec', sev: 'critical', re: /(?<![.\w])(eval|instance_eval)\s*[( ][^\n]*(decode64|unpack1?\(?\s*['"]m|Zlib::Inflate|Zlib\.inflate)|(?<![.\w])(system|exec)\s*\(?\s*(Base64\.|\[?["'][^"'\n]*["']\]?\.unpack)/, msg: 'Decodes a hidden payload and executes it' },
      { id: 'ruby-exec-disguised', sev: 'critical', re: /\b(eval|load)\b[^\n]*["'][^"'\n]+\.(png|jpe?g|gif|ico|svg|woff2?|ttf|txt|md|csv|json|log|dat|bin)["']/, msg: 'Executes a non-code file (disguised payload)' },
    ],
  },
  popular: ['rails', 'builder', 'nokogiri', 'devise', 'rspec', 'sidekiq', 'puma', 'bundler', 'activerecord', 'activesupport', 'rest-client', 'faraday', 'httparty', 'sinatra', 'capybara', 'rubocop', 'factory_bot', 'bootsnap', 'sprockets', 'jbuilder', 'turbo-rails', 'stimulus-rails', 'importmap-rails', 'kaminari', 'pundit', 'fastlane', 'cocoapods', 'jekyll', 'mysql2', 'sqlite3', 'bcrypt', 'dotenv', 'minitest'],
  tools: { bundle: {}, bundler: {}, gem: {}, rake: {}, ruby: { script: { eval: ['-e'], value: ['-I', '-r', '-C', '-E'] } } },
  classify,
  parseSpec,
};
