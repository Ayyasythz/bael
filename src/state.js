'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const HOME = process.env.BAEL_HOME || path.join(os.homedir(), '.bael');
const FILE = path.join(HOME, 'state.json');

function load() {
  try {
    const s = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    return { trusted: s.trusted || {}, approved: s.approved || {} };
  } catch {
    return { trusted: {}, approved: {} };
  }
}

function save(s) {
  fs.mkdirSync(HOME, { recursive: true });
  const tmp = `${FILE}.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
  fs.renameSync(tmp, FILE);
}

module.exports = {
  HOME,
  isTrusted: (root) => Boolean(load().trusted[root]),
  isApproved: (root, fp) => load().approved[root] === fp,
  trust(root) {
    const s = load();
    s.trusted[root] = new Date().toISOString();
    save(s);
  },
  untrust(root) {
    const s = load();
    delete s.trusted[root];
    delete s.approved[root];
    save(s);
  },
  approve(root, fp) {
    const s = load();
    s.approved[root] = fp;
    save(s);
  },
  list: () => load(),
};
