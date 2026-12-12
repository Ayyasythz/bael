'use strict';

const isManifest = (base) => /^(GNU)?[Mm]akefile$|\.mk$|^[Jj]ustfile$/.test(base);

// Scan only: make is called by too many unrelated builds to guard, but $(shell ...) runs even for "make help".
function analyze(ctx) {
  if (!isManifest(ctx.base)) return;
  for (const m of ctx.code.matchAll(/\$\(shell\s+(.+)\)|^\w+\s*!=\s*(.+)$/gm)) {
    const danger = ctx.script(m[1] || m[2]);
    if (danger) ctx.add('make-shell', danger.sev, `Runs on any make command, even "make help", and ${danger.msg}`, { line: ctx.lineAt(m.index), detail: m[0] });
  }
  const tool = ctx.code.search(/-toolexec[= ]/);
  if (tool >= 0) ctx.add('go-toolexec', 'high', 'Go runs another program in place of the compiler (-toolexec)', { line: ctx.lineAt(tool) });
}

module.exports = { id: 'make', isManifest, analyze, popular: [], tools: {} };
