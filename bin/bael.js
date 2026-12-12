#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { scan, rank } = require('../src/scan');
const { formatReport } = require('../src/report');
const { checkOnline } = require('../src/online');
const { postClone } = require('../src/postclone');
const { toSarif } = require('../src/sarif');
const shim = require('../src/shim');
const state = require('../src/state');

const HELP = `bael: pre-install guard for package managers
(JavaScript, Python, Rust, Go, Ruby, PHP, Java/Kotlin, .NET)

Usage:
  bael scan [dir] [--json] [--all] [--offline] [--sarif <file>] [--fail-on <level>]
                                     scan a project (exit 2 = high/critical, 1 = medium;
                                     with --fail-on: 1 if anything at or above <level>)
  bael setup [--no-node] [--no-rc] [--no-shell]
                                     install the shims for npm, pip, cargo, go, ... and the git
                                     post-clone hook, load them from your shell config and
                                     start a protected shell; run again after installing
                                     a new tool
  bael sandbox <cmd> [args...]       run any command in the macOS sandbox
  bael status                        show which package managers are intercepted
  bael trust [dir] [--remote]        mark a project as trusted (never scanned again);
                                     --remote trusts every clone of its git origin
  bael ignore <rule> [dir] [--file <path>] [--global]
                                     hide a rule in one project or file (--global: everywhere)
  bael unignore <rule> [dir] [...]   undo; bael ignore --list shows all rules
  bael untrust [dir]                 remove trust
  bael uninstall                     remove the shims

Skip once:  BAEL_SKIP=1 npm install
No network: BAEL_OFFLINE=1 (skips the OSV and registry checks)
Always sandbox untrusted projects: BAEL_SANDBOX=always`;

const VALUE_FLAGS = new Set(['--sarif', '--fail-on', '--file']);

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--') && a.includes('=')) flags[a.slice(0, a.indexOf('='))] = a.slice(a.indexOf('=') + 1);
    else if (VALUE_FLAGS.has(a)) flags[a] = argv[++i];
    else if (a.startsWith('-')) flags[a] = true;
    else positional.push(a);
  }
  return { flags, positional };
}

function fail(msg) {
  console.error(`bael: ${msg}`);
  process.exit(1);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { flags, positional } = parseArgs(rest);
  const dirArg = (i = 0) => path.resolve(positional[i] || '.');

  switch (cmd) {
    case 'scan': {
      if (flags['--post-clone']) {
        await postClone(dirArg(), { offline: Boolean(flags['--offline']) });
        break;
      }
      const failOn = flags['--fail-on'];
      if (failOn && failOn !== 'never' && rank(failOn) < 0) fail(`--fail-on must be one of critical, high, medium, low, never`);
      const report = state.applyIgnores(await checkOnline(scan(dirArg()), { offline: flags['--offline'] ? true : undefined }));
      if (flags['--sarif']) fs.writeFileSync(flags['--sarif'], `${JSON.stringify(toSarif(report), null, 2)}\n`);
      if (flags['--json']) {
        console.log(JSON.stringify({ root: report.root, fingerprint: report.fingerprint, findings: report.findings, ignored: report.ignored || 0 }, null, 2));
      } else {
        console.log(formatReport(report, { color: process.stdout.isTTY, minSeverity: flags['--all'] ? 'info' : 'low' }));
      }
      if (failOn) process.exitCode = failOn !== 'never' && report.max >= rank(failOn) ? 1 : 0;
      else process.exitCode = report.max >= rank('high') ? 2 : report.max >= rank('medium') ? 1 : 0;
      break;
    }
    case 'guard':
      await require('../src/guard').guard(rest[0], rest.slice(1));
      break;
    case 'setup':
      shim.setup({ node: !flags['--no-node'], rc: !flags['--no-rc'], shell: !flags['--no-shell'] });
      break;
    case 'sandbox':
      await require('../src/guard').sandboxCommand(rest);
      break;
    case 'uninstall':
      shim.uninstall();
      break;
    case 'status':
      shim.status();
      break;
    case 'trust': {
      if (flags['--remote']) {
        const origin = state.originOf(dirArg());
        if (!origin) fail(`no git remote "origin" found in ${dirArg()}`);
        state.trustRemote(origin);
        console.log(`Trusted every clone of: ${origin}`);
      } else {
        state.trust(dirArg());
        console.log(`Trusted: ${dirArg()}`);
      }
      break;
    }
    case 'untrust':
      state.untrust(dirArg());
      console.log(`No longer trusted: ${dirArg()}`);
      break;
    case 'ignore':
    case 'unignore': {
      if (flags['--list']) {
        const { ignores } = state.list();
        if (!Object.keys(ignores).length) console.log('No ignore rules.');
        for (const [scope, specs] of Object.entries(ignores)) {
          console.log(scope === state.GLOBAL ? 'global:' : `${scope}:`);
          for (const spec of specs) console.log(`  ${spec.replace('|', '  (file: ') + (spec.includes('|') ? ')' : '')}`);
        }
        break;
      }
      if (!positional[0]) fail(`usage: bael ${cmd} <rule> [dir] [--file <path>] [--global] | --list`);
      const spec = flags['--file'] ? `${positional[0]}|${flags['--file']}` : positional[0];
      const scope = flags['--global'] ? state.GLOBAL : dirArg(1);
      if (cmd === 'ignore') state.ignore(scope, spec);
      else state.unignore(scope, spec);
      console.log(`${cmd === 'ignore' ? 'Ignoring' : 'No longer ignoring'} ${positional[0]}${flags['--file'] ? ` in ${flags['--file']}` : ''} ${scope === state.GLOBAL ? 'everywhere' : `in ${scope}`}`);
      break;
    }
    default:
      console.log(HELP);
      process.exitCode = cmd && cmd !== 'help' && cmd !== '--help' && cmd !== '-h' ? 1 : 0;
  }
}

main().catch((e) => {
  console.error(`bael: ${e.stack || e.message}`);
  process.exit(1);
});
