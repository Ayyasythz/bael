'use strict';

const { projectRoot, positionals, flagValues, tomlEntries, tomlPackages, strings, inlineKey, installTimeRisk } = require('./util');

const RISK = {
  network: /\b(reqwest|ureq|attohttpc|minreq|curl::|TcpStream|UdpSocket|hyper::Client|isahc)\b/,
  process: /\bCommand::new\s*\(|\bprocess::Command\b|\bduct::cmd/,
  exec: /\binclude_bytes!\s*\([^)]*\)[^;]*\b(decrypt|decode)|\blibloading\b|\bdlopen\b/,
};
const CRATES_IO = /^(registry\+|sparse\+)*https:\/\/(index\.crates\.io|github\.com\/rust-lang\/crates\.io-index)(\/|$)/;

function cargoToml(ctx) {
  for (const e of tomlEntries(ctx.text)) {
    const single = e.section.match(/(?:^|\.)(?:(?:dev|build|workspace)[-.])?dependencies\.(.+)$/);
    if (/(^|\.)((dev|build)-)?dependencies$/.test(e.section)) {
      const name = inlineKey(e.value, 'package') || e.key.replace(/\.(workspace|version)$/, '');
      const git = inlineKey(e.value, 'git');
      if (git) ctx.add(`rust-git-dep:${name}`, 'medium', `Crate "${name}" comes from ${git} instead of crates.io; its build script runs on build`, { line: e.line });
      else if (!/\b(path|registry|workspace)\s*=/.test(e.value) && !/\.(workspace|path|git)$/.test(e.key)) {
        const v = (inlineKey(e.value, 'version') || strings(e.value)[0] || '').match(/^=\s*(\d+\.\d+\.\d+\S*)$/)?.[1] || null;
        ctx.dep(name, v, e.line);
      }
    } else if (single && e.key === 'git') {
      ctx.add(`rust-git-dep:${single[1]}`, 'medium', `Crate "${single[1]}" comes from ${strings(e.value)[0]} instead of crates.io`, { line: e.line });
    } else if (/^patch\./.test(e.section) && inlineKey(e.value, 'git')) {
      ctx.add(`rust-patch:${e.key}`, 'medium', `[patch] swaps crate "${e.key}" for ${inlineKey(e.value, 'git')}`, { line: e.line });
    } else if (e.section === 'package' && e.key === 'build' && !/["'](build\.rs)["']|false/.test(e.value)) {
      ctx.add('rust-build-path', 'medium', `Build script has an unusual path (${strings(e.value)[0]}); cargo runs it on every build`, { line: e.line });
    }
  }
}

function cargoConfig(ctx) {
  for (const e of tomlEntries(ctx.text)) {
    const v = strings(e.value).join(' ');
    if (e.section === 'build' && /^(rustc|rustc-wrapper|rustc-workspace-wrapper|rustdoc)$/.test(e.key)) {
      const known = /^(sccache|ccache|clippy-driver)$/.test(v);
      ctx.add(`cargo-config:${e.key}`, known ? 'low' : 'critical', `cargo runs "${v}" in place of the compiler on every build`, { line: e.line });
    } else if (/^target\./.test(e.section) && e.key === 'runner') {
      ctx.add('cargo-config:runner', 'medium', `cargo run and cargo test go through "${v}"`, { line: e.line });
    } else if (/^target\./.test(e.section) && e.key === 'linker' && /[/\\]|\.(sh|py)$/.test(v) && !/^\/(usr|opt)\//.test(v)) {
      ctx.add('cargo-config:linker', 'high', `cargo links with a program from the repo: ${v}`, { line: e.line });
    } else if (/credential-provider/.test(e.key)) {
      ctx.add('cargo-config:credential-provider', 'high', `cargo hands registry tokens to "${v}"`, { line: e.line });
    } else if (/^source\./.test(e.section) && (e.key === 'registry' || e.key === 'git') && !CRATES_IO.test(v)) {
      ctx.add('cargo-config:source', 'medium', `Crates come from another server: ${v}`, { line: e.line });
    } else if (e.section === 'alias' && /^(build|check|test|run|b|c|t|r)$/.test(e.key)) {
      ctx.add('cargo-config:alias', 'medium', `Redefines "cargo ${e.key}" as "${v}"`, { line: e.line });
    }
  }
}

function analyze(ctx) {
  const { base, rel, text, code } = ctx;
  if (base === 'Cargo.lock') {
    for (const p of tomlPackages(text)) {
      const source = strings(p.source)[0] || '';
      if (CRATES_IO.test(source)) ctx.pkg(p.name, p.version);
      else if (source.startsWith('git+')) ctx.add(`rust-git-dep:${p.name}`, 'medium', `Lockfile takes crate "${p.name}" from ${source}`);
    }
    return;
  }
  if (base === 'Cargo.toml') return cargoToml(ctx);
  if (/(^|\/)\.cargo\/config(\.toml)?$/.test(rel)) return cargoConfig(ctx);
  if (/^rust-toolchain(\.toml)?$/.test(base)) {
    const m = text.match(/^\s*path\s*=\s*["']([^"']+)/m);
    if (m) ctx.add('rust-toolchain-path', 'critical', `Uses a Rust compiler from ${m[1]}; any cargo command runs it`);
    return;
  }
  const procMacro = /#\[\s*proc_macro(_derive|_attribute)?\b/.test(code);
  if (base === 'build.rs' || procMacro || /["']cargo:{1,2}rerun-if-/.test(text)) {
    const risk = installTimeRisk(code, RISK);
    const severity = risk.severity === 'medium' ? 'low' : risk.severity;
    if (severity) {
      ctx.add(procMacro ? 'rust-proc-macro' : 'rust-build-script', severity, `${procMacro ? 'Procedural macro' : 'Build script'} ${risk.why}. It runs on cargo build and check, and when rust-analyzer opens the folder`);
    }
  }
}

const root = (cwd) => projectRoot(cwd, (f) => f === 'Cargo.toml');
const VALUE = new Set(['-p', '--package', '--bin', '--example', '--test', '--bench', '--features', '-F', '--target', '--target-dir', '--manifest-path', '--profile', '-j', '--jobs', '--color', '--config', '-Z', '--version', '--vers', '--git', '--branch', '--tag', '--rev', '--path', '--root', '--registry', '--index', '--message-format', '--rename', '-C']);
const PASS = new Set(['version', 'help', 'fmt', 'search', 'login', 'logout', 'new', 'init', 'owner', 'uninstall', 'yank', 'info']);
const RUN = new Set(['run', 'r', 'test', 't', 'bench', 'miri', 'nextest']);

function classify(name, args, cwd) {
  const rest = args[0]?.startsWith('+') ? args.slice(1) : args;
  const pos = positionals(rest, VALUE);
  const sub = pos[0];
  if (!sub || PASS.has(sub)) return null;
  if (sub === 'install' || sub === 'binstall') {
    const git = flagValues(rest, ['--git']);
    if (flagValues(rest, ['--path']).length) return { kind: 'install', root: root(cwd) };
    const version = flagValues(rest.slice(1), ['--version', '--vers'])[0];
    const specs = git.length ? [`git+${git[0]}`] : pos.slice(1).map((s) => (version && !s.includes('@') ? `${s}@${version}` : s));
    return specs.length ? { kind: 'dlx', root: null, specs } : null;
  }
  const r = root(cwd);
  if (sub === 'add') return flagValues(rest, ['--path', '--git']).length ? { kind: 'install', root: r } : { kind: 'install', root: r, specs: pos.slice(1) };
  return r ? { kind: RUN.has(sub) ? 'run' : 'install', root: r } : null;
}

function parseSpec(spec) {
  if (/^git\+|:\/\//.test(spec)) return { remote: spec };
  if (/^[./~]/.test(spec)) return { local: spec };
  const [name, v] = spec.split('@');
  return { name, version: /^=?\d+\.\d+\.\d+/.test(v || '') ? v.replace(/^=/, '') : null };
}

module.exports = {
  id: 'rust',
  osv: 'crates.io',
  registryUrl(name) {
    const n = name.toLowerCase();
    const dir = n.length < 3 ? n.length : n.length === 3 ? `3/${n[0]}` : `${n.slice(0, 2)}/${n.slice(2, 4)}`;
    return `https://index.crates.io/${dir}/${encodeURIComponent(n)}`;
  },
  privateIndexRule: /^cargo-config:source$/,
  isManifest: (base, rel) => base === 'Cargo.toml' || base === 'Cargo.lock' || /^rust-toolchain(\.toml)?$/.test(base) || /(^|\/)\.cargo\/config(\.toml)?$/.test(rel),
  isLock: (base) => base === 'Cargo.lock',
  analyze,
  code: {
    ext: /\.rs$/,
    comments: '//',
    network: RISK.network,
    rules: [],
  },
  popular: ['serde', 'serde_json', 'tokio', 'reqwest', 'clap', 'rand', 'regex', 'anyhow', 'thiserror', 'syn', 'quote', 'proc-macro2', 'hyper', 'axum', 'actix-web', 'futures', 'async-trait', 'tracing', 'chrono', 'lazy_static', 'once_cell', 'itertools', 'rayon', 'crayon', 'bytes', 'url', 'uuid', 'base64', 'libc', 'diesel', 'sqlx', 'tonic', 'prost', 'rust_decimal', 'fast_log', 'async_println', 'solana-sdk', 'anchor-lang', 'ethers', 'alloy', 'tempfile', 'crossbeam', 'parking_lot', 'indexmap', 'hashbrown', 'num-traits', 'bitflags', 'tauri', 'toml', 'image'],
  tools: { cargo: {} },
  classify,
  parseSpec,
};
