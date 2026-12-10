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
- [Post-clone scan](#post-clone-scan)
- [Dependency checks](#dependency-checks)
- [Sandbox](#sandbox)
- [Install](#install)
- [Usage](#usage)
- [Limitations](#limitations)
- [Development](#development)

## How it works

A `preinstall` script in the project's own `package.json` can't protect you: the attacker wrote that file, and the install hooks are exactly where payloads hide. The check has to live on *your* machine and run before the package manager starts.

bael guards three moments: right after you `git clone` a repo (see [Post-clone scan](#post-clone-scan)), every time you run a package manager or `node` in it, and, if you choose, while the code runs (see [Sandbox](#sandbox)).

For the second, bael puts small **shims** for `npm`, `yarn`, `pnpm`, `bun`, `npx`, `pnpx`, `bunx` and `node` in `~/.bael/bin`, at the front of your `PATH`. When you type one of those commands, the shim runs first:

```text
npm install ──▶ ~/.bael/bin/npm ──▶ bael scan ──▶ clean?  ──▶ /opt/homebrew/bin/npm install
                                                 └─ findings? ──▶ show report, ask
```

What gets checked:

| Command | Check |
|---|---|
| Installs: `npm install` / `i` / `ci` / `add` / `update` / `rebuild`, bare `yarn`, `pnpm i`, `bun add`, … | Full project scan, plus [dependency checks](#dependency-checks) |
| Project code: `npm run` / `start` / `test`, `yarn dev`, `pnpm <script>`, `bun run`, `node --run` | Full project scan |
| `node server.js` (any script outside `node_modules`) | Scan of the project the script belongs to |
| Download-and-run: `npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bunx`, `bun x` | The package you're about to run: OSV malware, npm security placeholder, missing from the registry, low downloads, typosquat, git/URL sources. Plus a project scan when run inside a project. |

Every other command (`npm view`, `npm -g …`, `node -e`, the REPL, `--version`) goes straight through. The `node` shim decides most of this in plain `sh`, so tools that call `node` hundreds of times don't pay for an extra Node startup.

| Result | What happens |
|---|---|
| No high or critical findings | The command runs. Medium findings get a one-line notice. |
| High or critical findings, interactive terminal | The report is shown and you choose what to do (see below). |
| High or critical findings, no terminal (CI, pipes) | The command is blocked with exit code 1. |

The choices:

| Key | Action |
|---|---|
| `b` | Abort. This is the default. |
| `s` | Run in the [sandbox](#sandbox) (macOS). |
| `a` | Safe install: adds `--ignore-scripts`, plus `--ignore-pnpmfile`, `YARN_ENABLE_SCRIPTS=false`, and clears `node-options`. Only offered for install commands, and only when every finding is something that turning scripts off actually neutralizes. |
| `l` | Continue once. The approval holds until any file in the project changes. |
| `p` | Always trust this project. |

`l` and `p` ask you to type `yes` when there are critical findings. For `npx`-style commands, `l` is never remembered: the package is checked every time (from the cache, so it's quick).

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
| Known malware (online) | Locked or declared packages listed as malicious in [OSV](https://osv.dev), packages npm replaced with a `-security` placeholder, dependencies missing from the registry, direct dependencies with almost no downloads. See [Dependency checks](#dependency-checks). |

Build output (`.next`, `dist`, `build`, `coverage`, `*.min.js`, …) is only checked against the strong rules, so bundled code doesn't drown the report in noise.

## Post-clone scan

VS Code runs a `folderOpen` task the moment you open a folder, before you have typed any `npm` command. So bael also scans every repo you clone, before you open it.

`bael setup` sets git's `init.templateDir` to `~/.bael/git-template`, which holds a `post-checkout` hook. Git copies that hook into every repo you clone and runs it once the checkout finishes:

```text
$ git clone https://github.com/someone/crypto-dashboard-assessment
bael: scanned ~/code/crypto-dashboard-assessment (2 files read)
   CRITICAL  .vscode/tasks.json:1
             VS Code task runs automatically when the folder is opened (the main fake take-home test vector)
   CRITICAL  package.json
             npm replaced "crossenv" with a security placeholder (0.0.2-security): the original package was malicious
Summary: 2 critical
bael: DO NOT open "crypto-dashboard-assessment" in an editor or run anything in it until you've reviewed the findings above.
```

A clean repo gets a single line (`bael: my-repo looks clean (42 files scanned)`). Repos without a `package.json`, `.vscode` or similar files are skipped silently. The hook only fires on a fresh clone, not on later checkouts, and it never makes `git clone` fail.

Notes:

- If you already set `init.templateDir`, `setup` leaves it alone and tells you where to copy the hook.
- If `core.hooksPath` is set globally, git ignores template hooks and the post-clone scan won't run; `setup` and `bael status` warn about this.
- Repos cloned before you installed bael don't have the hook. Run `bael scan` on them.

## Dependency checks

The local scan can't tell you whether `left-pad@1.3.0` is malware. So bael also checks dependencies online:

| Source | What bael checks | Severity |
|---|---|---|
| [OSV](https://osv.dev) | Every package pinned in the lockfile (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` v1 and Berry, `pnpm-lock.yaml`, `bun.lock`), plus direct dependencies that aren't locked. Only malware advisories count: `MAL-…` entries and advisories whose title says the package is malicious. Ordinary CVEs are ignored, since `npm audit` already covers them. | critical |
| npm registry | Direct dependencies whose latest version is a `-security` placeholder, which npm publishes after removing a malicious package. | critical |
| npm registry | Direct dependencies that don't exist on the registry: removed malware, or a dependency-confusion setup. | high |
| npm downloads API | Direct dependencies with fewer than 100 downloads in the last week. | medium |

Results are cached in `~/.bael/online-cache.json` for 24 hours, so only the first scan of a project waits on the network. It usually takes a few seconds; later scans take well under a second. If the network is down, bael says so in a low-severity finding and carries on with the local scan.

**Privacy:** these checks send package names and versions (never your code) to `api.osv.dev`, `registry.npmjs.org` and `api.npmjs.org`. To turn them off, set `BAEL_OFFLINE=1` or pass `--offline`.

## Sandbox

A scan can miss things. The sandbox limits what the code can reach even if it gets past the scan. On macOS, bael runs the command under `sandbox-exec` with a profile that:

- **hides your home folder**, except the project itself and the tool folders installs need (`~/.nvm`, `~/.npm`, `~/.cache`, `~/Library/Caches`, pnpm/yarn/bun stores, …). SSH keys, `~/.aws`, `~/.npmrc` tokens, browser profiles, the Keychain, crypto wallets and your other repos are all unreadable.
- **blocks writes** outside the project and those caches, so the code can't add a LaunchAgent, edit `~/.zshrc` or mark itself trusted in `~/.bael`.
- **strips secrets from the environment**: variables whose name contains `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `AUTH`, `SESSION`, … or starts with `AWS_`, `GITHUB_`, `NPM_`, `OPENAI_`, `ANTHROPIC_`, …, plus `SSH_AUTH_SOCK`. bael prints the names it removed.

Network access stays on, so `npm install` and dev servers keep working (a Vite dev server runs fine inside it).

Three ways to use it:

```sh
# 1. pick [s] at the prompt when bael finds something
# 2. sandbox every command in a project you haven't trusted, findings or not:
export BAEL_SANDBOX=always
# 3. sandbox any command by hand, e.g. for a repo you downloaded as a zip:
bael sandbox npm start
bael sandbox node server.js
```

What it looks like when a payload tries to read your secrets:

```text
bael: sandboxed. Home folder hidden except tool caches; writes limited to ~/code/assessment.
bael: secrets removed from the environment: GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, SSH_AUTH_SOCK
  blocked read ~/.ssh (EPERM)
  blocked read other repo (EPERM)
  blocked read Chrome profile (EPERM)
  blocked read Keychains (EPERM)
  blocked write ~/.zshrc (EPERM)
  blocked write LaunchAgent (EPERM)
```

If the project needs files from elsewhere in your home folder (a sibling package in a monorepo, a shared `.env`), it will fail inside the sandbox. Run it with `l` only after you've reviewed the code.

## Install

Requires Node.js 18 or newer. macOS and Linux only.

```sh
git clone https://github.com/Ayyasythz/bael.git ~/bael
node ~/bael/bin/bael.js setup
```

`setup` writes the shims, enables the [post-clone scan](#post-clone-scan) and prints one line. To leave `node` alone and only shim the package managers, use `bael setup --no-node`. Add it at the **very end** of `~/.zshrc` or `~/.bashrc`, after nvm and Homebrew:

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
  npx   PROTECTED          /opt/homebrew/bin/npx
  pnpx  PROTECTED          /opt/homebrew/bin/pnpx
  bunx  not installed
  node  PROTECTED          /opt/homebrew/bin/node
  git   PROTECTED          post-clone scan
```

To remove it, run `bael uninstall` (it also removes the git hook template and unsets `init.templateDir`) and delete the line from your shell config.

## Usage

Once the shims are installed, use your package manager as usual; bael runs on its own. You can also call it directly:

```sh
bael scan [dir]            # scan a project and print the report
bael scan [dir] --json     # machine-readable output
bael scan [dir] --all      # include info-level findings
bael scan [dir] --offline  # skip the online dependency checks
bael sandbox <cmd> [args]  # run any command in the sandbox (macOS)
bael trust [dir]           # never scan this project again (e.g. your own repos)
bael untrust [dir]         # undo trust
BAEL_SKIP=1 npm install    # bypass bael for a single command
BAEL_OFFLINE=1             # never make network requests
BAEL_SANDBOX=always        # sandbox every command in untrusted projects
```

`bael scan` exits with `2` for high or critical findings, `1` for medium findings and `0` otherwise, so you can use it in scripts.

**Recommended routine for a repo from a stranger:** clone it, read the post-clone report, open it in your editor only after that, and run it with `[s]` (or `BAEL_SANDBOX=always`). Got it some other way, like a zip download? Run `bael scan` first.

## Limitations

- **The scan is heuristic.** An attacker who knows the rules can get past them. "No findings" means nothing suspicious was visible, not that the code is safe.
- **The sandbox doesn't block the network.** Code inside it can still phone home and send what it *can* read: the project itself and anything in the environment bael didn't recognize as a secret. It's not a VM; for code you have real reason to distrust, use a VM or container.
- **The sandbox is macOS only.** `sandbox-exec` is deprecated by Apple but still ships and works on current macOS.
- **It only sees what passes through git or the shims.** A repo downloaded as a zip, editors that run their own bundled Node, and absolute paths like `/opt/homebrew/bin/node server.js` skip bael. Run `bael scan` yourself in those cases, and keep VS Code's Workspace Trust (Restricted Mode) on.
- **`corepack` isn't guarded.** A `packageManager` field pointing to a URL is flagged by the scan, but `corepack` itself runs unchecked.
- **The online checks know only about malware that has already been reported.** A package published yesterday won't be in OSV yet; the low-download check is the only hint you get.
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
| `src/lockfile.js` | Lockfile parsers (npm, yarn v1/Berry, pnpm, bun) |
| `src/online.js` | OSV and npm registry checks, with cache |
| `src/postclone.js` | Report printed by the git `post-checkout` hook |
| `src/sandbox.js` | `sandbox-exec` profile and environment scrubbing |

Set `BAEL_HOME` to keep shims and state somewhere other than `~/.bael`, and `GIT_CONFIG_GLOBAL` to a scratch file, so testing `setup` doesn't touch your real config. The online tests use a fake `fetch` and never hit the network.

## License

[MIT](LICENSE)
