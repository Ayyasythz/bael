'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { scan, rank } = require('./scan');
const { checkOnline } = require('./online');
const { formatReport } = require('./report');
const state = require('./state');

const RELEVANT = ['package.json', '.vscode', '.devcontainer', '.devcontainer.json', '.npmrc', '.yarnrc.yml', 'bunfig.toml'];

async function postClone(dir, { offline } = {}) {
  if (!RELEVANT.some((f) => fs.existsSync(path.join(dir, f)))) return;
  const color = process.stderr.isTTY;
  const report = state.applyIgnores(await checkOnline(scan(dir), { offline: offline || undefined }));
  const name = path.basename(dir);

  if (report.max < rank('medium')) {
    console.error(`bael: ${name} looks clean (${report.filesScanned} file${report.filesScanned === 1 ? '' : 's'} scanned)`);
    return;
  }
  console.error(formatReport(report, { color, minSeverity: 'medium' }));
  if (report.max >= rank('high')) {
    const line = `bael: DO NOT open "${name}" in an editor or run anything in it until you've reviewed the findings above.`;
    console.error(color ? `\x1b[41;97;1m ${line} \x1b[0m` : line);
  }
}

module.exports = { postClone };
