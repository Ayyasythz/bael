# bael

**A pre-install guard for `npm`, `yarn`, `pnpm` and `bun`.** bael scans a JavaScript project for planted malware *before* your package manager runs it, and stops the command if it finds something.

It was built for one specific threat: **fake job interviews**. A "recruiter" sends you a take-home test repo and asks you to `npm install && npm start`. The repo looks like an ordinary React or Express app, but it hides a payload (often BeaverTail / InvisibleFerret, from the *Contagious Interview* campaign) that steals browser passwords, crypto wallets and SSH keys as soon as it runs.

```text
$ npm install
bael: scanned ~/Downloads/crypto-dashboard-assessment (3 files read)
   CRITICAL  .vscode/tasks.json:1
             VS Code task runs automatically when the folder is opened (the main fake take-home test vector)
             > "command":"npm start","runOptions":{"runOn":"folderOpen"}}]}
   CRITICAL  package.json
             Script "postinstall" runs automatically on install; starts a background process, runs a non-code file with node (disguised payload)
             > node public/fonts/fa-solid-400.woff2 &
   CRITICAL  public/fonts/fa-solid-400.woff2
             .woff2 file actually contains JavaScript/shell code (disguised payload)
             > const cp = require('child_process'); module.exports = () => cp.exec('id');
   CRITICAL  server/config.js:2
             Fetches data over the network and executes it (eval / new Function)
             > eval(res.data));
   HIGH      server/config.js:1
             Base64 string hiding a URL or code
             > decoded: http://203.0.113.7:1224/api/service/token
   MEDIUM    package.json
             Package "axois" looks like "axios" (possible typosquat)
Summary: 4 critical, 1 high, 2 medium, 1 low

[b] abort (default)   [a] safe install: no lifecycle scripts   [l] continue as is   [p] always trust this project
Choice:
```

## Contents

- [How it works](#how-it-works)
- [What it detects](#what-it-detects)
- [Install](#install)
- [Usage](#usage)
- [Limitations](#limitations)
- [Development](#development)

## How it works

A `preinstall` script in the project's own `package.json` can't protect you: the attacker wrote that file, and the install hooks are exactly where payloads hide. The check has to live on *your* machine and run before the package manager starts.

bael puts small **shims** for `npm`, `yarn`, `pnpm` and `bun` in `~/.bael/bin`, at the front of your `PATH`. When you type a package manager command, the shim runs first:

```text
npm install ──▶ ~/.bael/bin/npm ──▶ bael scan ──▶ clean?  ──▶ /opt/homebrew/bin/npm install
                                                 └─ findings? ──▶ show report, ask
```

The scan runs on commands that install dependencies (`install`, `i`, `ci`, `add`, `update`, `rebuild`, bare `yarn`, …) and on commands that run project code (`run`, `start`, `test`, `exec`, or a script name). Every other command (`npm view`, `npm -g …`, `--version`) goes straight through.

| Result | What happens |
|---|---|
| No high or critical findings | The command runs. Medium findings get a one-line notice. |
| High or critical findings, interactive terminal | The report is shown and you choose what to do (see below). |
| High or critical findings, no terminal (CI, pipes) | The command is blocked with exit code 1. |

The choices:

| Key | Action |
|---|---|
| `b` | Abort. This is the default. |
| `a` | Safe install: adds `--ignore-scripts`, plus `--ignore-pnpmfile`, `YARN_ENABLE_SCRIPTS=false`, and clears `node-options`. Only offered for install commands, and only when every finding is something that turning scripts off actually neutralizes. |
| `l` | Continue once. The approval holds until any file in the project changes. |
| `p` | Always trust this project. |

`l` and `p` ask you to type `yes` when there are critical findings.

bael only **reads** files. It never `require`s, imports or executes anything from the project it scans.

## What it detects

| Area | Examples |
|---|---|
| Lifecycle scripts | Unusual `preinstall` / `postinstall` / `prepare` hooks, `curl … \| sh`, `node -e`, background processes, `node some-font.woff2` |
| Package manager config that executes code | `.npmrc` `node-options` / `script-shell` / `git`, `.yarnrc.yml` `yarnPath` / `plugins`, `.pnpmfile.cjs`, `bunfig.toml` `preload`, `packageManager` pointing to a URL |
| Editor and environment auto-run | `.vscode/tasks.json` with `runOn: folderOpen`, `task.allowAutomaticTasks`, devcontainer `initializeCommand`, `.envrc` |
| Source code | Fetch-then-`eval` / `new Function`, base64 strings hiding URLs or code (bael prints the decoded value), code pushed off-screen by hundreds of spaces, `_0x…` obfuscation, invisible and bidi Unicode (Trojan Source), URLs to raw public IPs, payload hosts (npoint, jsonkeeper, pastebin, Discord and Telegram webhooks), references to wallet, browser profile, keychain and SSH key paths |
| Disguised files | `.woff2`, `.png`, `.ico` and similar files that actually contain JavaScript |
| Dependencies | Packages from git, URLs or local folders, names one typo away from popular packages, non-registry hosts in lockfiles |

Build output (`.next`, `dist`, `build`, `coverage`, `*.min.js`, …) is only checked against the strong rules, so bundled code doesn't drown the report in noise.

## Install

Requires Node.js 18 or newer. macOS and Linux only.

```sh
git clone https://github.com/Ayyasythz/bael.git ~/bael
node ~/bael/bin/bael.js setup
```

`setup` writes the shims and prints one line. Add it at the **very end** of `~/.zshrc` or `~/.bashrc`, after nvm and Homebrew:

```sh
[ -f "$HOME/.bael/env.sh" ] && . "$HOME/.bael/env.sh"
```

`env.sh` keeps `~/.bael/bin` first in `PATH`, even after `nvm use` moves another Node version to the front. Open a new terminal and check:

```text
$ bael status
  npm   PROTECTED          /opt/homebrew/bin/npm
  yarn  PROTECTED          /opt/homebrew/bin/yarn
  pnpm  PROTECTED          /opt/homebrew/bin/pnpm
  bun   not installed
```

To remove it, run `bael uninstall` and delete the line from your shell config.

## Usage

Once the shims are installed, use your package manager as usual; bael runs on its own. You can also call it directly:

```sh
bael scan [dir]          # scan a project and print the report
bael scan [dir] --json   # machine-readable output
bael scan [dir] --all    # include info-level findings
bael trust [dir]         # never scan this project again (e.g. your own repos)
bael untrust [dir]       # undo trust
BAEL_SKIP=1 npm install  # bypass bael for a single command
```

`bael scan` exits with `2` for high or critical findings, `1` for medium findings and `0` otherwise, so you can use it in scripts.

**Recommended routine for a repo from a stranger:** clone it, run `bael scan` **before** opening it in your editor, and only then open it.

## Limitations

- **It's a heuristic scanner, not a sandbox.** An attacker who knows the rules can get past them. "No findings" means nothing suspicious was visible, not that the code is safe. For repos from people you don't know, still use a VM or a container.
- **It only guards commands that go through the shims.** VS Code runs a `folderOpen` task the moment you open the folder, before you type any `npm` command. Run `bael scan` first and keep VS Code's Workspace Trust (Restricted Mode) on.
- **Dependencies' own install scripts are not scanned.** The safe install option (`a`) turns them off.
- **No Windows support yet.** The shims are POSIX `sh` scripts.

For extra defense, turn install scripts off globally and only turn them on per project when you need them:

```sh
npm config set ignore-scripts true
```

## Development

No dependencies. Run the tests with:

```sh
npm test
```

| Path | Role |
|---|---|
| `src/scan.js` | Rules and the file walker |
| `src/guard.js` | Command classification, prompt, safe install |
| `src/shim.js` | Shim install, `PATH` lookup for the real binaries |
| `src/state.js` | Trusted projects and approvals (`~/.bael/state.json`) |
| `src/report.js` | Terminal output |

Set `BAEL_HOME` to keep shims and state somewhere other than `~/.bael`, for example while testing.

## License

[MIT](LICENSE)
