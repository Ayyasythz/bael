'use strict';

const { projectRoot, positionals, flagValues } = require('./util');

const PROJECT = /\.(cs|fs|vb|vcx)proj$|\.(props|targets)$/;
const NUGET = /^https:\/\/(api\.nuget\.org|www\.nuget\.org)\//;
const unescape = (s) => s.replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
const literal = (v) => v?.match(/^\[?(\d+(?:\.\d+)+(?:-[\w.]+)?)\]?$/)?.[1] || null;

function msbuild(ctx) {
  const xml = ctx.text.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, ' '));
  const commands = [
    ...[...xml.matchAll(/<Exec\b[^>]*?\bCommand\s*=\s*(?:"([^"]*)"|'([^']*)')/g)].map((m) => [m.index, m[1] ?? m[2]]),
    ...[...xml.matchAll(/<(?:PreBuildEvent|PostBuildEvent|PreLinkEvent)>([\s\S]*?)<\//g)].map((m) => [m.index, m[1]]),
  ];
  for (const [index, raw] of commands) {
    const cmd = unescape(raw).trim();
    if (!cmd) continue;
    const danger = ctx.script(cmd);
    ctx.add('msbuild-exec', danger?.sev || 'medium', `Build runs a command${danger ? ` that ${danger.msg}` : ''} (also when an IDE loads the project)`, { line: ctx.lineAt(index), detail: cmd });
  }
  const inline = xml.search(/\b(Roslyn)?CodeTaskFactory\b/);
  if (inline >= 0) ctx.add('msbuild-inline-task', 'high', 'Project file contains C# code that runs during the build', { line: ctx.lineAt(inline) });
  const task = xml.match(/<UsingTask\b[^>]*AssemblyFile\s*=\s*"([^"]+)"/);
  if (task && inline < 0) ctx.add('msbuild-task-dll', 'medium', `Build loads code from ${task[1]}`, { line: ctx.lineAt(task.index) });
  for (const m of xml.matchAll(/<(?:PackageReference|PackageVersion|GlobalPackageReference)\b[^>]*\bInclude\s*=\s*"([^"]+)"([^>]*)>/g)) {
    if (!m[1].includes('$(')) ctx.dep(m[1], literal(m[2].match(/\bVersion\s*=\s*"([^"]+)"/)?.[1]), ctx.lineAt(m.index));
  }
}

const isManifest = (base) => PROJECT.test(base) || /^(nuget\.config|packages\.config|packages\.lock\.json|\.suo)$/i.test(base) || /\.suo$/.test(base);

function analyze(ctx) {
  const { base, text } = ctx;
  if (/\.suo$/i.test(base)) return ctx.add('vs-suo', 'medium', 'Visual Studio state file in the repo: a crafted .suo runs code when the solution is opened');
  if (PROJECT.test(base)) return msbuild(ctx);
  if (/^nuget\.config$/i.test(base)) {
    for (const m of text.matchAll(/<add\b[^>]*\bvalue\s*=\s*"(https?:[^"]+)"/g)) {
      if (!NUGET.test(m[1])) ctx.add(`nuget-source:${m[1]}`, /^http:/.test(m[1]) ? 'high' : 'medium', `Packages can come from ${m[1]} instead of nuget.org`, { line: ctx.lineAt(m.index) });
    }
  }
  if (base === 'packages.config') for (const m of text.matchAll(/<package\b[^>]*\bid="([^"]+)"[^>]*\bversion="([^"]+)"/g)) ctx.dep(m[1], literal(m[2]), ctx.lineAt(m.index));
  if (base === 'packages.lock.json') {
    for (const deps of Object.values(JSON.parse(text).dependencies || {})) {
      for (const [name, d] of Object.entries(deps)) {
        if (d.type === 'Project') ctx.local(name);
        else if (d.resolved) ctx.pkg(name, d.resolved);
      }
    }
  }
}

const VALUE = new Set(['-c', '--configuration', '-f', '--framework', '-o', '--output', '-r', '--runtime', '-v', '--verbosity', '--version', '--project', '-s', '--source', '--add-source', '--tool-path', '--filter']);

function classify(name, args, cwd) {
  const pos = positionals(args, VALUE);
  const root = projectRoot(cwd, (f) => isManifest(f) || /\.slnx?$/.test(f));
  const version = flagValues(args, ['--version', '-v'])[0];
  const pin = (s) => (version && /^\d/.test(version) ? `${s}@${version}` : s);
  if (pos[0] === 'tool' && ['install', 'update', 'exec'].includes(pos[1])) return pos[2] ? { kind: 'dlx', root: null, specs: [pin(pos[2])] } : null;
  const pkg = pos.indexOf('package');
  if ((pos[0] === 'add' && pkg > 0) || (pos[0] === 'package' && pos[1] === 'add')) {
    const spec = pos[pos[0] === 'add' ? pkg + 1 : 2];
    return spec ? { kind: 'install', root, specs: [pin(spec)] } : null;
  }
  if (!root) return null;
  if (['run', 'test', 'watch'].includes(pos[0])) return { kind: 'run', root };
  if (['restore', 'build', 'publish', 'pack', 'msbuild', 'clean'].includes(pos[0])) return { kind: 'install', root };
  return null;
}

module.exports = {
  id: 'dotnet',
  osv: 'NuGet',
  registryUrl: (name) => `https://api.nuget.org/v3-flatcontainer/${encodeURIComponent(name.toLowerCase())}/index.json`,
  privateIndexRule: /^nuget-source:/,
  isManifest,
  isLock: (base) => base === 'packages.lock.json',
  analyze,
  code: {
    ext: /\.(cs|fs|vb)$/,
    comments: '//',
    network: /\b(HttpClient|WebClient|DownloadString|DownloadData|TcpClient)\b/,
    execRemote: /\bAssembly\.Load\s*\([^\n]*(Download|GetByteArray|FromBase64String)/,
    rules: [{ id: 'dotnet-assembly-load', sev: 'low', re: /\bAssembly\.Load\s*\(/, msg: 'Loads an assembly at runtime' }],
  },
  popular: ['Newtonsoft.Json', 'Serilog', 'AutoMapper', 'Dapper', 'MediatR', 'FluentValidation', 'Swashbuckle.AspNetCore', 'Microsoft.EntityFrameworkCore', 'xunit', 'NUnit', 'Polly', 'StackExchange.Redis', 'RestSharp', 'Npgsql', 'Nethereum.Web3'],
  tools: { dotnet: {} },
  classify,
  parseSpec(spec) {
    const [name, v] = spec.split('@');
    return { name, version: literal(v) };
  },
};
