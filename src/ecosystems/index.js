'use strict';

const fs = require('node:fs');
const path = require('node:path');

const LIST = ['python', 'rust', 'go', 'ruby', 'php', 'jvm', 'dotnet', 'make'].map((n) => require(`./${n}`));
const BY_ID = new Map(LIST.map((e) => [e.id, e]));
const TOOLS = new Map(LIST.flatMap((e) => Object.entries(e.tools).map(([name, opts]) => [name, { eco: e, ...opts }])));

const forTool = (tool) => TOOLS.get(tool)?.eco || null;
const manifestOwner = (base, rel) => LIST.find((e) => e.isManifest(base, rel)) || null;
const codeOwner = (rel) => LIST.find((e) => e.code?.ext.test(rel)) || null;
const sources = () => fs.readdirSync(__dirname).filter((f) => f.endsWith('.js')).sort().map((f) => path.join(__dirname, f));

// Blanks whole-line comments but keeps line numbers.
function withoutComments(text, marker) {
  if (marker === '//') return text.replace(/^[ \t]*\/\/.*$/gm, '').replace(/^[ \t]*\/\*[\s\S]*?\*\//gm, (c) => c.replace(/[^\n]/g, ' '));
  return text.replace(/^[ \t]*#.*$/gm, '');
}

module.exports = { TOOL_PREFIXES: require('./util').TOOL_PREFIXES, LIST, TOOLS, get: (id) => BY_ID.get(id), forTool, manifestOwner, codeOwner, withoutComments, sources };
