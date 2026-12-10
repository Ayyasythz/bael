'use strict';

const { rank } = require('./scan');

const LABEL = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' };
const COLOR = { critical: '\x1b[41;97;1m', high: '\x1b[31;1m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[90m' };

function formatReport(report, { color = process.stderr.isTTY, minSeverity = 'low' } = {}) {
  const c = (code, s) => (color ? `${code}${s}\x1b[0m` : s);
  const dim = (s) => c('\x1b[90m', s);
  const shown = report.findings.filter((f) => rank(f.severity) >= rank(minSeverity));
  const out = [];

  out.push(report.title || `bael: scanned ${report.root} (${report.filesScanned} file${report.filesScanned === 1 ? '' : 's'} read)`);
  const ignoredNote = report.ignored ? dim(`  ${report.ignored} finding(s) hidden by your ignore rules (bael ignore --list)`) : null;
  if (!shown.length) {
    out.push(c('\x1b[32m', '  No findings.'));
    if (ignoredNote) out.push(ignoredNote);
    return out.join('\n');
  }
  for (const f of shown) {
    const where = f.line ? `${f.file}:${f.line}` : f.file;
    const more = f.count > 1 ? dim(` (+${f.count - 1} more in this file)`) : '';
    out.push(`  ${c(COLOR[f.severity], ` ${LABEL[f.severity].padEnd(8)} `)} ${where}${more} ${dim(`[${f.rule}]`)}`);
    out.push(`             ${f.message}`);
    if (f.detail) out.push(dim(`             > ${f.detail}`));
  }
  const counts = {};
  for (const f of report.findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const summary = ['critical', 'high', 'medium', 'low']
    .filter((s) => counts[s])
    .map((s) => `${counts[s]} ${s}`)
    .join(', ');
  out.push(`Summary: ${summary}`);
  if (ignoredNote) out.push(ignoredNote);
  return out.join('\n');
}

module.exports = { formatReport, LABEL };
