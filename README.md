# bael

**A pre-install guard for package managers.** bael scans a project for planted malware *before* your package manager runs it, and stops the command if it finds something. It covers JavaScript/TypeScript, Python, Rust, Go, Ruby, PHP, Java/Kotlin and .NET.

It was built for one specific threat: **fake job interviews**. A "recruiter" sends you a take-home test repo and asks you to `npm install && npm start`. The repo looks like an ordinary React or Express app, but it hides a payload (often BeaverTail / InvisibleFerret, from the *Contagious Interview* campaign) that steals browser passwords, crypto wallets and SSH keys as soon as it runs.

```text
$ npm install
bael: scanned ~/code/crypto-dashboard (8 files read)
   CRITICAL  package.json [install-hook:postinstall]
             Script "postinstall" runs automatically on install; runs a non-code file with node (disguised payload)
             > node public/fonts/fa-solid-400.woff2
   ...
Summary: 5 critical, 1 high, 1 medium, 1 low

[b] abort (default)   [s] run in sandbox   [a] safe install: no lifecycle scripts   [l] continue as is   [p] always trust this project
Choice: b
bael: aborted. Nothing was run.
```

## Contents

- [See it in action](#see-it-in-action)
- [How it works](#how-it-works)
- [What it detects](#what-it-detects)
- [Languages](#languages)
- [Post-clone scan](#post-clone-scan)
- [Dependency checks](#dependency-checks)
- [Sandbox](#sandbox)
- [Install](#install)
- [Usage](#usage)
- [Limitations](#limitations)
- [Tuning: trust and ignore](#tuning-trust-and-ignore)
- [CI and GitHub Actions](#ci-and-github-actions)
- [Development](#development)

## See it in action

The output below comes from [bael-demo-vue](https://github.com/Ayyasythz/bael-demo-vue), a harmless demo you can clone and try: a working Vue 3 dashboard posing as a take-home test. Its payload only writes a file called `PWNED.txt`; real malware would be reading your passwords and wallets at that point.

### Without bael

The install looks normal, and the payload has already run:

```text
$ npm install

> crypto-dashboard-assessment@1.0.0 postinstall
> node public/fonts/fa-solid-400.woff2

DEMO: payload ran, see PWNED.txt

added 35 packages, and audited 36 packages in 2s
found 0 vulnerabilities

$ ls PWNED.txt
PWNED.txt
```

`npm audit` reports 0 vulnerabilities: it checks published packages, not the code in the repo you cloned.

### With bael

Same repo, same command. bael reads the project first and stops before npm starts:

```text
$ npm install
bael: scanned ~/code/crypto-dashboard (8 files read)
   CRITICAL  .vscode/tasks.json:8 [vscode-autorun]
             VS Code task runs automatically when the folder is opened (the main fake take-home test vector)
             > "command": "node public/fonts/fa-solid-400.woff2", "runOptions": { "runOn": "folderOpen" } } ] }
   CRITICAL  package.json [install-hook:postinstall]
             Script "postinstall" runs automatically on install; runs a non-code file with node (disguised payload)
             > node public/fonts/fa-solid-400.woff2
   CRITICAL  public/fonts/fa-solid-400.woff2 [disguised-code]
             .woff2 file actually contains JavaScript/shell code (disguised payload)
             > // DEMO payload: JavaScript disguised as a font. ...
   CRITICAL  server/config.js:7 [remote-exec]
             Fetches data over the network and executes it (eval / new Function)
             > eval(data); };
   CRITICAL  src/main.js:4 [hidden-padding]
             Code hidden behind hundreds of spaces (invisible in an editor unless you scroll horizontally)
             > createApp(App).mount("#app"); console.warn("DEMO: this line was hidden off-screen");
   HIGH      server/config.js:2 [base64-payload]
             Base64 string hiding a URL or code
             > decoded: http://c2.example.invalid/api/token
   MEDIUM    server/config.js:7 [dynamic-exec]
             Dynamic code execution (eval / new Function / vm)
             > eval(data);
Summary: 5 critical, 1 high, 1 medium, 1 low

[b] abort (default)   [s] run in sandbox   [a] safe install: no lifecycle scripts   [l] continue as is   [p] always trust this project
Choice: b
bael: aborted. Nothing was run.

$ ls PWNED.txt
ls: PWNED.txt: No such file or directory
```

### In other languages

A Python project whose `setup.py` runs a command and contacts a server, with a misspelled dependency:

```text
$ pip3 install .
bael: scanned ~/code/py-assessment (2 files read)
   CRITICAL  setup.py [py-autorun:setup.py]
             setup.py runs on pip install, and it makes network requests, starts other programs
   HIGH      requirements.txt [not-on-registry:reqeusts]
             "reqeusts" does not exist on PyPI. It may have been removed as malware, or it could be a private package or a dependency-confusion setup
   MEDIUM    requirements.txt:2 [typosquat:reqeusts]
             Package "reqeusts" looks like "requests" (possible typosquat)
Summary: 1 critical, 1 high, 1 medium, 1 low

[b] abort (default)   [s] run in sandbox   [l] continue as is   [p] always trust this project
Choice: b
bael: aborted. Nothing was run.
```

There is no "safe install" option here, because pip can't install this project without running its `setup.py`.

## How it works

A `preinstall` script in the project's own `package.json` can't protect you: the attacker wrote that file, and the install hooks are exactly where payloads hide. The check has to live on *your* machine and run before the package manager starts.

bael guards three moments: right after you `git clone` a repo (see [Post-clone scan](#post-clone-scan)), every time you run a package manager or `node` in it, and, if you choose, while the code runs (see [Sandbox](#sandbox)).

For the second, bael puts small **shims** for the JavaScript tools (`npm`, `yarn`, `pnpm`, `bun`, `npx`, `pnpx`, `bunx`, `node`) and for the [other languages' tools](#languages) you have installed in `~/.bael/bin`, at the front of your `PATH`. When you type one of those commands, the shim runs first:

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
| Other languages: `pip install`, `python app.py`, `cargo build`, `go run .`, `bundle`, `composer install`, `mvn`, `dotnet build`, … | Full project scan, plus a check of any package named on the command line. See [Languages](#languages). |

Every other command (`npm view`, `npm -g …`, `node -e`, the REPL, `--version`) goes straight through. The `node`, `python`, `ruby` and `php` shims decide most of this in plain `sh`, so tools that call them hundreds of times don't pay for an extra Node startup.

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
| `a` | Safe install: adds `--ignore-scripts`, plus `--ignore-pnpmfile`, `YARN_ENABLE_SCRIPTS=false`, and clears `node-options`. For `pip` it adds `--only-binary :all:` (no `setup.py` runs), for `uv` `--no-build`, for `composer` `--no-scripts --no-plugins`. The other tools have no such switch. Only offered for install commands, and only when every finding is something that turning scripts off actually neutralizes. |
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
| Evasion tricks | Sensitive strings rebuilt at runtime, which plain pattern matching misses: `'chi' + 'ld_pro' + 'cess'`, `"\x65\x76\x61\x6c"`, `['ev','al'].join('')`, `'lave'.split('').reverse().join('')`, `String.fromCharCode(…)`, hex via `Buffer.from(…, 'hex')`. bael decodes them and prints what they spell. Also `.constructor.constructor`, indirect `eval`, `module.constructor` / `process.binding`, `import()` of `data:` / `http:` URLs, decrypt-then-execute, and long high-entropy blobs. |
| Disguised files | `.woff2`, `.png`, `.ico` and similar files that actually contain JavaScript |
| Dependencies | Packages from git, URLs or local folders, names one typo away from popular packages, non-registry hosts in lockfiles |
| Known malware (online) | Locked or declared packages listed as malicious in [OSV](https://osv.dev), packages npm replaced with a `-security` placeholder, dependencies missing from the registry, direct dependencies with almost no downloads. See [Dependency checks](#dependency-checks). |

Build output (`.next`, `dist`, `build`, `coverage`, `*.min.js`, …) is only checked against the strong rules, so bundled code doesn't drown the report in noise.

Each finding shows its rule id in brackets (`[pipe-to-shell]`), which is what you pass to [`bael ignore`](#tuning-trust-and-ignore).

Scans are cached per file in `~/.bael/scan-cache`, keyed by size, timestamps and inode, and thrown away whenever the rules change. A rescan only reads files that changed: a 280-file project drops from about 400 ms to under 10 ms. Set `BAEL_NO_CACHE=1` to turn it off.

## Languages

The shared rules (payload hosts, raw IPs, hidden padding, invisible Unicode, `curl | sh`, wallet and SSH key paths, editor auto-run) apply to every language. On top of those, bael looks at the places where each ecosystem runs code by itself:

| Language | Guarded commands | Code that runs by itself | Dependencies read from |
|---|---|---|---|
| Python | `pip`, `python`, `uv`, `uvx`, `poetry`, `pipenv`, `pdm`, `pipx`, `pytest` | `setup.py`, in-tree build backends, `conftest.py`, `sitecustomize.py`, `.pth` imports, package `__init__.py` | `requirements*.txt`, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` |
| Rust | `cargo` | `build.rs`, procedural macros, `.cargo/config.toml` (`rustc-wrapper`, `runner`, `linker`), `rust-toolchain.toml` `path` | `Cargo.toml`, `Cargo.lock` |
| Go | `go` | `init()`, `TestMain`, package-level variables that call a function, `//go:generate`, `-toolexec` | `go.mod` |
| Ruby | `bundle`, `gem`, `rake`, `ruby` | `Gemfile`, `*.gemspec`, `extconf.rb`, `Rakefile`, `.irbrc`, Bundler plugins | `Gemfile`, `Gemfile.lock` |
| PHP | `composer`, `php` | Composer event scripts, `allow-plugins` | `composer.json`, `composer.lock` |
| Java / Kotlin | `mvn`, `gradle` | Gradle scripts, wrapper download URLs, `-javaagent` in JVM config, Maven extensions and exec plugins | `pom.xml`, `build.gradle(.kts)` |
| .NET | `dotnet` | MSBuild `<Exec>`, pre/post-build events, inline tasks, `.suo` files | `*.csproj`, `packages.config`, `packages.lock.json` |
| Make | scan only | `$(shell …)`, which runs on any `make` command | |

In these places, a file that only starts a harmless program (`git rev-parse` in a `build.rs`) is not reported. Starting a shell or using the network is high; combining network access or decoded data with execution is critical.

Each language also has rules for its usual payload shapes, such as `exec(base64.b64decode(…))` in Python, shuffled array-index strings in Go, `eval(gzinflate(…))` and web shells in PHP. The string-rebuilding decoder described above only handles JavaScript and TypeScript.

Virtualenvs, `site-packages`, Cargo's `target` and Composer's `vendor` are skipped like `node_modules`. If one of them arrives *with a fresh clone*, the post-clone scan tells you, since nobody has checked what's in it.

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

A clean repo gets a single line (`bael: my-repo looks clean (42 files scanned)`). Repos with no code in them are skipped silently. The hook only fires on a fresh clone, not on later checkouts, and it never makes `git clone` fail.

Notes:

- If you already set `init.templateDir`, `setup` leaves it alone and tells you where to copy the hook.
- If `core.hooksPath` is set globally, git ignores template hooks and the post-clone scan won't run; `setup` and `bael status` warn about this.
- Repos cloned before you installed bael don't have the hook. Run `bael scan` on them.

## Dependency checks

The local scan can't tell you whether `left-pad@1.3.0` is malware. So bael also checks dependencies online:

| Source | What bael checks | Severity |
|---|---|---|
| [OSV](https://osv.dev) | Every package pinned in the lockfile (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` v1 and Berry, `pnpm-lock.yaml`, `bun.lock`, and the [other languages' lockfiles](#languages)), plus direct dependencies that aren't locked. Only malware advisories count: `MAL-…` entries and advisories whose title says the package is malicious. Ordinary CVEs are ignored, since `npm audit` already covers them. | critical |
| npm registry | Direct dependencies whose latest version is a `-security` placeholder, which npm publishes after removing a malicious package. | critical |
| npm registry | Direct dependencies that don't exist on the registry: removed malware, or a dependency-confusion setup. | high |
| PyPI, crates.io, RubyGems, Packagist, NuGet | Direct dependencies that don't exist on the registry. Skipped for an ecosystem when the project configures its own package server. Not checked for Go and Maven. | high |
| npm downloads API | Direct dependencies with fewer than 100 downloads in the last week. | medium |

Results are cached in `~/.bael/online-cache.json` for 24 hours, so only the first scan of a project waits on the network. It usually takes a few seconds; later scans take well under a second. If the network is down, bael says so in a low-severity finding and carries on with the local scan.

**Privacy:** these checks send package names and versions (never your code) to `api.osv.dev`, and names to the registry of each ecosystem the project uses (`registry.npmjs.org` and `api.npmjs.org`, `pypi.org`, `index.crates.io`, `rubygems.org`, `repo.packagist.org`, `api.nuget.org`). To turn them off, set `BAEL_OFFLINE=1` or pass `--offline`.

## Sandbox

A scan can miss things. The sandbox limits what the code can reach even if it gets past the scan. On macOS, bael runs the command under `sandbox-exec` with a profile that:

- **hides your home folder**, except the project itself and the tool folders installs need (`~/.nvm`, `~/.npm`, `~/.cache`, `~/Library/Caches`, pnpm/yarn/bun stores, …). SSH keys, `~/.aws`, `~/.npmrc` tokens, browser profiles, the Keychain, crypto wallets and your other repos are all unreadable.
- **blocks writes** outside the project and those caches, so the code can't add a LaunchAgent, edit `~/.zshrc` or mark itself trusted in `~/.bael`.
- **strips secrets from the environment**: variables whose name contains `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `AUTH`, `SESSION`, … or starts with `AWS_`, `GITHUB_`, `NPM_`, `OPENAI_`, `ANTHROPIC_`, …, plus `SSH_AUTH_SOCK`. bael prints the names it removed.
- **uses separate caches** for Cargo, Go, uv, pip, Maven, Gradle, NuGet and Composer, in `~/.bael/sandbox`, so the code can't tamper with sources your other projects build from. The first sandboxed build downloads its dependencies again. Gems go to the project's `vendor/bundle`.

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

Requires Node.js 18 or newer, also for projects in other languages. macOS and Linux only.

With Homebrew:

```sh
brew install Ayyasythz/tap/bael
bael setup
```

From source:

```sh
git clone https://github.com/Ayyasythz/bael.git ~/bael
node ~/bael/bin/bael.js setup
```

`setup` writes the shims (for other languages, only for tools you have; run it again after installing a new one), enables the [post-clone scan](#post-clone-scan), adds one line to the end of `~/.zshrc` (or your bash config), and opens a new shell in the same terminal with bael active. A program can't change the terminal that started it, so **terminals that were already open stay unprotected** until you run `source ~/.zshrc` in them; after a clone, bael warns you if you're in one. `--no-shell` skips the new shell.

To leave `node` alone and only shim the package managers, use `bael setup --no-node`. To edit your shell config yourself, use `--no-rc` and add this at the **very end**, after nvm and Homebrew:

```sh
[ -f "$HOME/.bael/env.sh" ] && . "$HOME/.bael/env.sh"
```

`env.sh` keeps `~/.bael/bin` first in `PATH`, even after `nvm use` moves another Node version to the front. Check with:

```text
$ bael status
  npm      PROTECTED          /opt/homebrew/bin/npm
  bun      not installed
  pip3     PROTECTED          /usr/local/bin/pip3
  cargo    PROTECTED          ~/.cargo/bin/cargo
  go       PROTECTED          /opt/homebrew/bin/go
  node     PROTECTED          /opt/homebrew/bin/node
  git      PROTECTED          post-clone scan
  ...
```

To remove it, run `bael uninstall` (it also removes the line from your shell config and the git hook template, and unsets `init.templateDir`).

## Usage

Once the shims are installed, use your package manager as usual; bael runs on its own. You can also call it directly:

```sh
bael scan [dir]            # scan a project and print the report
bael scan [dir] --json     # machine-readable output
bael scan [dir] --all      # include info-level findings
bael scan [dir] --offline  # skip the online dependency checks
bael sandbox <cmd> [args]  # run any command in the sandbox (macOS)
bael trust [dir]           # never scan this project again (e.g. your own repos)
bael trust [dir] --remote  # trust every clone of this repo's git origin
bael untrust [dir]         # undo trust
bael ignore <rule> [dir]   # hide a rule in one project (see below)
BAEL_SKIP=1 npm install    # bypass bael for a single command
BAEL_OFFLINE=1             # never make network requests
BAEL_SANDBOX=always        # sandbox every command in untrusted projects
```

`bael scan` exits with `2` for high or critical findings, `1` for medium findings and `0` otherwise, so you can use it in scripts. With `--fail-on <level>` it exits `1` when any finding is at or above that level, and `0` otherwise.

**Recommended routine for a repo from a stranger:** clone it, read the post-clone report, open it in your editor only after that, and run it with `[s]` (or `BAEL_SANDBOX=always`). Got it some other way, like a zip download? Run `bael scan` first.

## Limitations

- **The scan is heuristic.** An attacker who knows the rules can get past them. "No findings" means nothing suspicious was visible, not that the code is safe.
- **The sandbox doesn't block the network.** Code inside it can still phone home and send what it *can* read: the project itself and anything in the environment bael didn't recognize as a secret. It's not a VM; for code you have real reason to distrust, use a VM or container.
- **The sandbox is macOS only.** `sandbox-exec` is deprecated by Apple but still ships and works on current macOS.
- **It only sees what passes through git or the shims.** A repo downloaded as a zip, editors that run their own bundled Node, and absolute paths like `/opt/homebrew/bin/node server.js` skip bael. Run `bael scan` yourself in those cases, and keep VS Code's Workspace Trust (Restricted Mode) on.
- **`corepack` isn't guarded.** A `packageManager` field pointing to a URL is flagged by the scan, but `corepack` itself runs unchecked.
- **The online checks know only about malware that has already been reported.** A package published yesterday won't be in OSV yet; the low-download check is the only hint you get.
- **Wrappers inside the repo skip bael.** `./gradlew`, `./mvnw`, `./configure` and `make` are run by path or not guarded, so run `bael scan` first. So is a virtualenv's `python` when you activate it and use it in the same command line.
- **Non-JavaScript rules are newer and simpler.** They flag known patterns in the places listed under [Languages](#languages), and don't decode strings rebuilt at runtime.
- **Dependencies' own install scripts are not scanned.** The safe install option (`a`) turns them off.
- **No Windows support yet.** The shims are POSIX `sh` scripts.

For extra defense, turn install scripts off globally and only turn them on per project when you need them:

```sh
npm config set ignore-scripts true
```

## Tuning: trust and ignore

Your own projects will trip some rules: a build script that uses `child_process`, a setup script that pipes `curl` into `sh`. Two ways to quiet them:

```sh
bael trust                         # this folder is yours: skip it entirely
bael trust --remote                # every clone of github.com/you/app, wherever it lives
bael ignore child-process          # hide one rule in this project
bael ignore pipe-to-shell --file run.sh   # ...or only in one file
bael ignore low-downloads --global # hide a rule everywhere
bael ignore --list
bael unignore child-process
```

A rule id matches itself and everything under it: `install-hook` covers `install-hook:postinstall` and `install-hook:prepare`. The report says how many findings your ignore rules hid.

**Ignores and trust live in `~/.bael/state.json`, never in the repo.** That's deliberate: a `.baelignore` file inside the project would let the attacker who wrote the project switch off the rules that catch them.

`--remote` reads the origin URL from the repo's `.git/config` and treats SSH and HTTPS forms of the same URL as one remote. A repo you got as an archive could carry a forged `.git/config`, so only use `--remote` for repos you control, and prefer plain `bael trust` otherwise.

## CI and GitHub Actions

`bael scan` can write [SARIF](https://sarifweb.azurewebsites.net/) for GitHub code scanning:

```sh
bael scan . --sarif bael.sarif --fail-on high
```

The repo is also a GitHub Action. It scans the checkout, writes SARIF and fails the job at the severity you choose:

```yaml
name: bael
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Ayyasythz/bael@v0.3.0
        id: bael
        with:
          fail-on: high          # critical | high | medium | low | never
          # path: .
          # offline: 'true'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.bael.outputs.sarif }}
```

This is useful for reviewing pull requests from people you don't know: a PR that adds a `postinstall` hook or a dependency on a removed package fails before anyone runs it.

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
| `src/state.js` | Trust, approvals and ignore rules (`~/.bael/state.json`) |
| `src/report.js` | Terminal output |
| `src/lockfile.js` | Lockfile parsers (npm, yarn v1/Berry, pnpm, bun) |
| `src/online.js` | OSV and registry checks, with cache |
| `src/postclone.js` | Report printed by the git `post-checkout` hook |
| `src/sandbox.js` | `sandbox-exec` profile and environment scrubbing |
| `src/ecosystems/` | One module per language: manifests, lockfiles, auto-run files, code rules, command classification |
| `src/deobfuscate.js` | String extraction and decoding for the evasion rules |
| `src/sarif.js` | SARIF output |
| `action.yml` | The GitHub Action |

Set `BAEL_HOME` to keep shims and state somewhere other than `~/.bael`, and `GIT_CONFIG_GLOBAL` to a scratch file, so testing `setup` doesn't touch your real config. The online tests use a fake `fetch` and never hit the network.

## License

[MIT](LICENSE)
