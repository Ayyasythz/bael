'use strict';

const path = require('node:path');
const { scan, rank } = require('./scan');
const { checkOnline } = require('./online');
const { formatReport } = require('./report');
const state = require('./state');
const shim = require('./shim');

function warnIfInactive(color) {
  if (!process.stderr.isTTY || shim.isActive()) return;
  const line = `bael: npm, pip and other tools are NOT protected in this terminal. Run: ${shim.reloadHint()}`;
  console.error(color ? `\x1b[33;1m${line}\x1b[0m` : line);
}

async function postClone(dir, { offline } = {}) {
  const color = process.stderr.isTTY;
  const scanned = scan(dir);
  if (!scanned.filesScanned && !scanned.findings.length && !scanned.installedDirs.length) return;
  for (const d of scanned.installedDirs) {
    scanned.add({ rule: 'committed-dependencies', severity: 'medium', file: d, message: 'Installed dependencies or build output came with the repo. bael did not scan this folder; delete it and install again' });
  }
  const report = state.applyIgnores(await checkOnline(scanned, { offline: offline || undefined }));
  const name = path.basename(dir);

  if (report.max < rank('medium')) {
    console.error(`bael: ${name} looks clean (${report.filesScanned} file${report.filesScanned === 1 ? '' : 's'} scanned)`);
    warnIfInactive(color);
    return;
  }
  console.error(formatReport(report, { color, minSeverity: 'medium' }));
  if (report.max >= rank('high')) {
    const line = `bael: DO NOT open "${name}" in an editor or run anything in it until you've reviewed the findings above.`;
    console.error(color ? `\x1b[41;97;1m ${line} \x1b[0m` : line);
  }
  warnIfInactive(color);
}

module.exports = { postClone };
