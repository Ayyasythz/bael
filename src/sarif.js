'use strict';

const { version } = require('../package.json');

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SCORE = { critical: '9.5', high: '8.0', medium: '5.0', low: '2.0', info: '0.0' };
const isPath = (file) => file && file !== '.' && !/\s/.test(file);

function toSarif(report) {
  const rules = new Map();
  for (const f of report.findings) {
    const id = f.rule.split(':')[0];
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        shortDescription: { text: f.message.replace(/"[^"]*"/g, '…').slice(0, 120) },
        properties: { 'security-severity': SCORE[f.severity], tags: ['security', 'malware'] },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'bael', version, informationUri: 'https://github.com/Ayyasythz/bael', rules: [...rules.values()] } },
      results: report.findings.map((f) => ({
        ruleId: f.rule.split(':')[0],
        level: LEVEL[f.severity],
        message: { text: f.detail ? `${f.message}\n> ${f.detail}` : f.message },
        ...(isPath(f.file) ? {
          locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, ...(f.line ? { region: { startLine: f.line } } : {}) } }],
        } : {}),
        partialFingerprints: { baelFinding: `${f.rule}|${f.file}` },
        properties: { severity: f.severity, rule: f.rule },
      })),
    }],
  };
}

module.exports = { toSarif };
