#!/usr/bin/env node
'use strict';

const path = require('node:path');
const { scan, rank } = require('../src/scan');
const { formatReport } = require('../src/report');
const { checkOnline } = require('../src/online');
const { postClone } = require('../src/postclone');
const shim = require('../src/shim');
const state = require('../src/state');

const HELP = `bael: pre-install guard for npm, yarn, pnpm and bun

Usage:
  bael scan [dir] [--json] [--all] [--offline]
                                     scan a project (exit 2 = high/critical, 1 = medium)
  bael setup [--no-node]             install the shims (npm, yarn, pnpm, bun, npx, pnpx, bunx, node)
                                     and the git post-clone hook
  bael sandbox <cmd> [args...]       run any command in the macOS sandbox
  bael status                        show which package managers are intercepted
  bael trust [dir]                   mark a project as trusted (never scanned again)
  bael untrust [dir]                 remove trust
  bael uninstall                     remove the shims

Skip once:  BAEL_SKIP=1 npm install
No network: BAEL_OFFLINE=1 (skips the OSV and npm registry checks)
Always sandbox untrusted projects: BAEL_SANDBOX=always`;

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const dirArg = () => path.resolve(rest.find((a) => !a.startsWith('-')) || '.');

  switch (cmd) {
    case 'scan': {
      if (rest.includes('--post-clone')) {
        await postClone(dirArg(), { offline: rest.includes('--offline') });
        break;
      }
      const report = await checkOnline(scan(dirArg()), { offline: rest.includes('--offline') || undefined });
      if (rest.includes('--json')) {
        console.log(JSON.stringify({ root: report.root, fingerprint: report.fingerprint, findings: report.findings }, null, 2));
      } else {
        console.log(formatReport(report, { color: process.stdout.isTTY, minSeverity: rest.includes('--all') ? 'info' : 'low' }));
      }
      process.exitCode = report.max >= rank('high') ? 2 : report.max >= rank('medium') ? 1 : 0;
      break;
    }
    case 'guard':
      await require('../src/guard').guard(rest[0], rest.slice(1));
      break;
    case 'setup':
      shim.setup({ node: !rest.includes('--no-node') });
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
    case 'trust':
      state.trust(dirArg());
      console.log(`Trusted: ${dirArg()}`);
      break;
    case 'untrust':
      state.untrust(dirArg());
      console.log(`No longer trusted: ${dirArg()}`);
      break;
    default:
      console.log(HELP);
      process.exitCode = cmd && cmd !== 'help' && cmd !== '--help' && cmd !== '-h' ? 1 : 0;
  }
}

main().catch((e) => {
  console.error(`bael: ${e.stack || e.message}`);
  process.exit(1);
});
