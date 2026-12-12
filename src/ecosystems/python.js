'use strict';

const path = require('node:path');
const { projectRoot, positionals, flagValues, tomlEntries, tomlPackages, strings, inlineKey, installTimeRisk } = require('./util');

const REQUIREMENTS = /^(requirements|constraints)([-_.][\w.-]+)?\.(txt|in)$|^[\w.-]+[-_.]requirements\.txt$/i;
const MANIFESTS = new Set(['pyproject.toml', 'setup.py', 'setup.cfg', 'Pipfile', 'Pipfile.lock', 'poetry.lock', 'uv.lock', 'uv.toml', 'pdm.lock', 'pip.conf', 'tox.ini', 'environment.yml']);
const PYPI = /^https?:\/\/(pypi\.org|files\.pythonhosted\.org|pypi\.python\.org|test\.pypi\.org)(\/|$)/;

const RISK = {
  network: /\b(requests|httpx|urllib3?|aiohttp|http\.client|socket|ftplib)\b[\w.]*\s*\(|\burlopen\s*\(|\burlretrieve\s*\(/,
  process: /\bsubprocess\b|\bos\.(system|popen|exec\w+|spawn\w+)\s*\(|\bpty\.spawn\b/,
  exec: /(?<![.\w])(exec|eval)\s*\(|\b__import__\s*\(|\bmarshal\.loads\s*\(/,
  benign: /\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?(open\s*\(|\w+\.read(_text)?\s*\(|[\w.]+\.read_text\s*\()/g,
};

const normalize = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');

function requirement(spec) {
  const s = spec.trim().replace(/\s+#.*$/, '');
  if (!s) return null;
  if (/^(git|hg|svn|bzr)\+/.test(s)) return { remote: s };
  if (/^https?:\/\//.test(s)) return { remote: s };
  if (/^(\.{0,2}\/|~|file:|\.$)/.test(s)) return { local: s };
  const at = s.match(/^([A-Za-z0-9][\w.-]*)(\[[^\]]*\])?\s*@\s*(\S+)/);
  if (at && /:\/\/|^git\+/.test(at[3])) return /^file:/.test(at[3]) ? { local: at[3] } : { name: at[1], remote: at[3] };
  if (/\.(whl|zip|tar\.gz|tgz)$/.test(s)) return { local: s };
  const m = s.match(/^([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?:@\s*(\d[\w.]*)|(.*))$/);
  if (!m || !/^\(?\s*([<>=!~]=?|;|$)/.test(m[3] || '')) return null;
  const pin = m[2] || (m[3] || '').match(/^\(?\s*={2,3}\s*([\w.+!-]+)\s*\)?\s*(;.*)?$/)?.[1] || null;
  return { name: normalize(m[1]), version: pin };
}

function addRequirement(ctx, spec, line) {
  const r = requirement(spec);
  if (!r) return;
  if (r.remote) {
    ctx.add(`py-remote-dep:${r.remote}`, /^http:/.test(r.remote) ? 'high' : 'medium', `Python dependency fetched from ${r.remote} instead of PyPI; its setup code runs on install`, { line, safeModeCovers: false });
  } else if (r.local) {
    ctx.add(`py-local-dep:${r.local}`, 'low', `Installs a local path (${r.local}); its setup code runs on install`, { line, safeModeCovers: false });
  } else ctx.dep(r.name, r.version, line);
}

function index(ctx, url, line, kind) {
  if (PYPI.test(url)) return;
  ctx.add(`py-index:${kind}`, /^http:\/\//.test(url) ? 'high' : 'medium', `${kind} points pip at another package server: ${url.replace(/\/\/[^@/]*@/, '//')}`, { line, safeModeCovers: false });
}

function requirementsFile(ctx) {
  // Docs called constraints.txt exist. pip rejects a file with prose in it, so ignoring one hides nothing.
  const prose = ctx.text.replace(/\\r?\n/g, ' ').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^[#-]/.test(l) && !requirement(l.replace(/\s+--hash[=\s].*$/, '')));
  if (prose.length >= 3) return;
  ctx.text.replace(/\\\r?\n/g, ' ').split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const opt = line.match(/^(-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host|-e|--editable|-r|-c|--requirement|--constraint)[\s=]+(\S+)/);
    if (opt) {
      if (/index-url|^-i$/.test(opt[1])) index(ctx, opt[2], i + 1, opt[1] === '--extra-index-url' ? 'extra-index-url' : 'index-url');
      else if (/find-links|^-f$/.test(opt[1]) && /^https?:/.test(opt[2])) index(ctx, opt[2], i + 1, 'find-links');
      else if (opt[1] === '--trusted-host') ctx.add('py-trusted-host', 'medium', `Turns off TLS checks for ${opt[2]}`, { line: i + 1 });
      else if (/^-e|editable/.test(opt[1])) addRequirement(ctx, opt[2], i + 1);
      return;
    }
    if (line.startsWith('-')) return;
    addRequirement(ctx, line.replace(/\s+--hash[=\s].*$/, ''), i + 1);
  });
}

function pyproject(ctx) {
  for (const e of tomlEntries(ctx.text)) {
    if (/^(project|tool\.poetry)$/.test(e.section) && e.key === 'name') ctx.local(normalize(strings(e.value)[0] || ''));
    if (e.section === 'tool.uv.sources' && /\b(workspace|path)\s*=/.test(e.value)) ctx.local(normalize(e.key));
    if (e.section === 'project' && e.key === 'dependencies') strings(e.value).forEach((s) => addRequirement(ctx, s, e.line));
    else if (/^(project\.optional-dependencies|dependency-groups)$/.test(e.section)) strings(e.value).forEach((s) => addRequirement(ctx, s, e.line));
    else if (e.section === 'build-system') {
      if (e.key === 'requires') strings(e.value).forEach((s) => addRequirement(ctx, s, e.line));
      if (e.key === 'backend-path') ctx.add('py-in-tree-backend', 'medium', 'Uses a build backend from inside the repo; that code runs on every install', { line: e.line, safeModeCovers: false });
    } else if (/^tool\.poetry(\.group\.[^.]+)?\.(dev-)?dependencies$/.test(e.section) && e.key !== 'python') {
      const remote = inlineKey(e.value, 'git') || inlineKey(e.value, 'url');
      const local = inlineKey(e.value, 'path');
      if (remote) addRequirement(ctx, /^(git|https?)/.test(remote) && !inlineKey(e.value, 'git') ? remote : `git+${remote}`, e.line);
      else if (!local) {
        const v = (strings(e.value)[0] || '').replace(/^==?/, '');
        ctx.dep(normalize(e.key), /^\d+(\.\d+)+$/.test(v) ? v : null, e.line);
      }
    } else if (/^tool\.(poetry\.source|uv\.index|pdm\.source)$/.test(e.section) && e.key === 'url') index(ctx, strings(e.value)[0] || '', e.line, 'index-url');
    else if (/^tool\.uv(\.pip)?$/.test(e.section) && /^(extra-)?index-url$/.test(e.key)) strings(e.value).forEach((u) => index(ctx, u, e.line, e.key));
    else if (e.section === 'tool.uv.sources') {
      const remote = inlineKey(e.value, 'git') || inlineKey(e.value, 'url');
      if (remote) ctx.add(`py-remote-dep:${e.key}`, 'medium', `"${e.key}" is fetched from ${remote} instead of PyPI`, { line: e.line, safeModeCovers: false });
    }
  }
}

function pipfile(ctx) {
  for (const e of tomlEntries(ctx.text)) {
    if (e.section === 'source' && e.key === 'url') index(ctx, strings(e.value)[0] || '', e.line, 'index-url');
    if (/^(dev-)?packages$/.test(e.section)) {
      const git = inlineKey(e.value, 'git');
      if (git) addRequirement(ctx, `git+${git}`, e.line);
      else if (!inlineKey(e.value, 'path')) ctx.dep(normalize(e.key), strings(e.value)[0]?.match(/^==([\w.]+)$/)?.[1] || null, e.line);
    }
  }
}

function lock(ctx) {
  if (ctx.base === 'Pipfile.lock') {
    const data = JSON.parse(ctx.text);
    for (const group of ['default', 'develop']) {
      for (const [name, v] of Object.entries(data[group] || {})) if (v.version) ctx.pkg(normalize(name), v.version.replace(/^==/, ''));
    }
    return;
  }
  for (const p of tomlPackages(ctx.text)) {
    if (/\b(editable|virtual|directory|path)\s*=/.test(p.source)) continue;
    if (/\b(git|url)\s*=/.test(p.source)) ctx.add(`py-remote-dep:${p.name}`, 'medium', `Lockfile takes "${p.name}" from ${strings(p.source)[0]} instead of PyPI`, { safeModeCovers: false });
    else ctx.pkg(normalize(p.name), p.version);
  }
}

function analyze(ctx) {
  const { base, text, code, rel } = ctx;
  if (/^(Pipfile|poetry|uv|pdm)\.lock$/.test(base)) return lock(ctx);
  if (REQUIREMENTS.test(base)) return requirementsFile(ctx);
  if (base === 'pyproject.toml') return pyproject(ctx);
  if (base === 'Pipfile') return pipfile(ctx);
  if (base === 'uv.toml') {
    for (const e of tomlEntries(text)) if (/^(extra-)?index-url$|^url$/.test(e.key)) strings(e.value).forEach((u) => index(ctx, u, e.line, 'index-url'));
    return;
  }
  if (base.endsWith('.pth')) {
    if (/^import[ \t]/m.test(text)) ctx.add('py-pth-import', 'critical', '.pth file with an import line: Python runs it on every start once it is in site-packages');
    return;
  }
  const auto = {
    'setup.py': 'setup.py runs on pip install',
    'conftest.py': 'conftest.py runs as soon as pytest starts',
    'noxfile.py': 'noxfile.py runs when nox starts',
    'manage.py': 'manage.py runs on every Django command',
  }[base];
  if (auto) {
    const risk = installTimeRisk(code, RISK);
    const severity = base === 'setup.py' ? risk.severity : risk.severity === 'medium' || base === 'manage.py' ? null : risk.severity;
    if (severity) ctx.add(`py-autorun:${base}`, severity, `${auto}, and it ${risk.why}`, { safeModeCovers: base !== 'setup.py' });
    else if (base === 'setup.py' && /\bcmdclass\b/.test(text)) ctx.add('py-cmdclass', 'medium', 'setup.py replaces install commands (cmdclass) with its own code', { line: ctx.lineAt(text.search(/\bcmdclass\b/)), safeModeCovers: false });
  }
  if (base === 'sitecustomize.py' || base === 'usercustomize.py') {
    ctx.add('py-sitecustomize', installTimeRisk(code, RISK).severity ? 'high' : 'medium', `Python imports ${base} by itself on every start when this folder is on the path`);
  }
  if (rel.endsWith('/__init__.py') && installTimeRisk(code, RISK).severity === 'critical') {
    ctx.add('py-import-time', 'high', 'Package __init__.py both starts programs or dynamic code and uses network or encoded data; it runs on import');
  }
}

const PIP_VALUE = new Set(['-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-t', '--target', '-p', '--python', '--prefix', '--root', '--platform', '--python-version', '--implementation', '--abi', '--only-binary', '--no-binary', '--cache-dir', '--log', '--proxy', '--timeout', '--retries', '--cert', '--trusted-host', '--progress-bar', '--group', '--extra', '--index', '--default-index', '--directory', '--project', '--config-file', '--with', '--with-requirements', '--with-editable', '--src', '--report', '--optional', '--tag', '--rev', '--branch', '-G', '-E', '--source', '--spec', '--pip-args', '--from', '-C', '--config-settings', '-o']);
const STDLIB_M = new Set(['venv', 'http.server', 'json.tool', 'ensurepip', 'timeit', 'this', 'pydoc', 'zipfile', 'tarfile', 'calendar', 'base64', 'compileall', 'py_compile', 'site', 'sysconfig', 'platform', 'virtualenv']);

const root = (cwd) => projectRoot(cwd, (f) => MANIFESTS.has(f) || REQUIREMENTS.test(f));

function install(rest, cwd) {
  const reqFiles = flagValues(rest, ['-r', '--requirement', '--requirements']);
  const specs = positionals(rest, PIP_VALUE);
  const base = reqFiles.length ? path.dirname(path.resolve(cwd, reqFiles[0])) : cwd;
  return { kind: 'install', root: root(base) || (reqFiles.length ? base : null), specs };
}

function pip(args, cwd) {
  const sub = positionals(args, PIP_VALUE)[0];
  if (!['install', 'wheel', 'download', 'sync'].includes(sub)) return null;
  return install(args.slice(args.indexOf(sub) + 1), cwd);
}

const project = (kind, cwd) => {
  const r = root(cwd);
  return r ? { kind, root: r } : null;
};

function python(args, cwd) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-c' || a === '-V' || a === '--version' || a === '-h' || a === '--help') return null;
    if (a === '-m' || /^-m./.test(a)) {
      const mod = a === '-m' ? args[i + 1] : a.slice(2);
      const rest = args.slice(a === '-m' ? i + 2 : i + 1);
      if (!mod || STDLIB_M.has(mod)) return null;
      return mod === 'pip' ? pip(rest, cwd) : project('run', cwd);
    }
    if (a === '-W' || a === '-X') i++;
    else if (!a.startsWith('-')) {
      const abs = path.resolve(cwd, a);
      if (abs.split(path.sep).includes('site-packages')) return null;
      return project('run', path.dirname(abs));
    }
  }
  return null;
}

function tool(args, cwd) {
  const from = flagValues(args, ['--from', '--spec', '--with']);
  const first = positionals(args, PIP_VALUE)[0];
  const specs = from.length ? from : [first].filter(Boolean);
  return specs.length ? { kind: 'dlx', root: null, specs: specs.map((s) => s.replace(/@latest$/, '')) } : null;
}

function uv(args, cwd) {
  const pos = positionals(args, PIP_VALUE);
  const after = args.slice(args.indexOf(pos[0]) + 1);
  if (pos[0] === 'pip') return pip(after, cwd);
  if (pos[0] === 'tool') return ['run', 'install'].includes(pos[1]) ? tool(after.slice(after.indexOf(pos[1]) + 1), cwd) : null;
  if (pos[0] === 'add') return install(after, cwd);
  if (['sync', 'lock', 'build'].includes(pos[0])) return project('install', cwd);
  if (pos[0] === 'run') {
    const plan = project('run', cwd);
    const specs = flagValues(after, ['--with']).flatMap((s) => s.split(','));
    return specs.length ? { kind: 'run', root: plan?.root || null, specs } : plan;
  }
  return null;
}

function poetry(args, cwd) {
  const pos = positionals(args, PIP_VALUE);
  if (pos[0] === 'add') return install(args.slice(args.indexOf('add') + 1), cwd);
  if (['install', 'sync', 'update', 'lock', 'build'].includes(pos[0])) return project('install', cwd);
  if (pos[0] === 'run' || pos[0] === 'shell') return project('run', cwd);
  return null;
}

function classify(name, args, cwd) {
  switch (name) {
    case 'pip':
    case 'pip3':
      return pip(args, cwd);
    case 'python':
    case 'python3':
      return python(args, cwd);
    case 'uv':
      return uv(args, cwd);
    case 'uvx':
      return tool(args, cwd);
    case 'pipx': {
      const sub = positionals(args, PIP_VALUE)[0];
      return ['run', 'install'].includes(sub) ? tool(args.slice(args.indexOf(sub) + 1), cwd) : null;
    }
    case 'pipenv':
    case 'poetry':
    case 'pdm':
      return poetry(args, cwd);
    case 'pytest':
      return project('run', cwd);
    default:
      return null;
  }
}

// --only-binary keeps pip from running any package's setup.py; local and git sources ignore it, hence safeModeCovers: false above.
function safe(name, args, plan) {
  const specs = plan.specs || [];
  if (specs.some((s) => !requirement(s)?.name || requirement(s).remote) || args.some((a) => a === '-e' || a === '--editable')) return null;
  if (/^pip3?$/.test(name) || (/^python3?$/.test(name))) return { args: [...args, '--only-binary', ':all:'], env: {} };
  if (name === 'uv') return { args: [...args, '--no-build'], env: {} };
  return null;
}

module.exports = {
  id: 'python',
  osv: 'PyPI',
  registryUrl: (name) => `https://pypi.org/simple/${encodeURIComponent(name)}/`,
  privateIndexRule: /^py-index:/,
  isManifest: (base) => MANIFESTS.has(base) || REQUIREMENTS.test(base) || base.endsWith('.pth'),
  isLock: (base) => /^(Pipfile|poetry|uv|pdm)\.lock$/.test(base),
  analyze,
  code: {
    ext: /\.pyw?$/,
    comments: '#',
    network: RISK.network,
    execRemote: /(?<![.\w])(exec|eval)\s*\([^\n]*(requests\.|urlopen|httpx\.|\.text\b|\.content\b|b64decode|decompress|marshal|fromhex|unhexlify)/,
    exec: /(?<![.\w])(exec|eval)\s*\(/,
    rules: [
      { id: 'dynamic-exec', sev: 'medium', re: /(?<![.\w])(exec|eval)\s*\((?!\s*(compile\s*\(\s*)?(open\s*\([^)]*\)|\w+)\.read(_text)?\s*\()/, msg: 'Dynamic code execution (exec / eval)' },
      { id: 'py-exec-file', sev: 'low', re: /(?<![.\w])exec\s*\(\s*(compile\s*\(\s*)?(open\s*\([^)]*\)|\w+)\.read(_text)?\s*\(/, msg: 'Executes the contents of another file' },
      { id: 'py-exec-disguised', sev: 'critical', re: /(?<![.\w])exec\s*\([^\n]*["'][^"'\n]+\.(png|jpe?g|gif|ico|svg|woff2?|ttf|txt|md|csv|json|log|dat|bin|lock)["']/, msg: 'Executes a non-code file (disguised payload)' },
      { id: 'py-encoded-exec', sev: 'critical', re: /(?<![.\w])(exec|eval)\s*\([^\n]*(b64decode|decompress|marshal\.loads|fromhex|unhexlify|codecs\.decode)/, msg: 'Decodes a hidden payload and executes it' },
      { id: 'py-marshal', sev: 'high', re: /\bmarshal\.loads\s*\(/, msg: 'Loads compiled Python bytecode from data (marshal.loads)' },
      { id: 'py-pickle', sev: 'low', re: /\bpickle\.loads?\s*\(/, msg: 'Unpickles data; a crafted pickle runs code' },
      { id: 'child-process', sev: 'low', re: /\bos\.(system|popen)\s*\(|\bsubprocess\.\w+\s*\(/, msg: 'Runs system commands' },
    ],
  },
  popular: ['requests', 'numpy', 'pandas', 'flask', 'django', 'fastapi', 'pydantic', 'sqlalchemy', 'pytest', 'boto3', 'boto', 'botocore', 'urllib3', 'certifi', 'cryptography', 'pillow', 'scipy', 'matplotlib', 'tensorflow', 'torch', 'transformers', 'openai', 'anthropic', 'langchain', 'selenium', 'beautifulsoup4', 'scrapy', 'colorama', 'click', 'jinja2', 'pyyaml', 'python-dateutil', 'python-dotenv', 'setuptools', 'wheel', 'celery', 'redis', 'psycopg2', 'psycopg', 'aiohttp', 'httpx', 'uvicorn', 'gunicorn', 'paramiko', 'web3', 'solana', 'solders', 'discord', 'aredis', 'telethon', 'tqdm', 'rich', 'typer', 'toml', 'tomli', 'attrs', 'black', 'mypy', 'pymongo', 'streamlit'],
  tools: {
    pip: {},
    pip3: {},
    python: { script: { eval: ['-c'], value: ['-W', '-X'], module: '-m', skip: 'site-packages' } },
    python3: { script: { eval: ['-c'], value: ['-W', '-X'], module: '-m', skip: 'site-packages' } },
    uv: {},
    uvx: {},
    pipx: {},
    poetry: {},
    pipenv: {},
    pdm: {},
    pytest: {},
  },
  // These exist in a virtualenv even when there is no system-wide copy, so their shims are always written.
  alwaysShim: ['python', 'python3', 'pip', 'pip3', 'pytest'],
  classify,
  parseSpec: requirement,
  safe,
};
