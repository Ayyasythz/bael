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

## Quick start

Requires Node.js 18 or newer, on macOS or Linux.

```sh
brew install Ayyasythz/tap/bael
bael setup
```

Then use your package manager as usual. Terminals that were already open need `source ~/.zshrc` first; `bael status` shows what is guarded. To install from source or remove it, see [Install](docs/install.md).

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

## What it covers

| Language | Guarded commands |
|---|---|
| JavaScript / TypeScript | `npm`, `yarn`, `pnpm`, `bun`, `npx`, `pnpx`, `bunx`, `node` |
| Python | `pip`, `python`, `uv`, `uvx`, `poetry`, `pipenv`, `pdm`, `pipx`, `pytest` |
| Rust | `cargo` |
| Go | `go` |
| Ruby | `bundle`, `gem`, `rake`, `ruby` |
| PHP | `composer`, `php` |
| Java / Kotlin | `mvn`, `gradle` |
| .NET | `dotnet` |

It also scans every repo right after `git clone`, because an editor can run code as soon as you open the folder.

## For a repo from a stranger

1. Clone it and read the report bael prints.
2. Open it in your editor only after that.
3. Run it with `[s]`, the [sandbox](docs/sandbox.md) (macOS).

If you got it as a zip, run `bael scan` first.

**bael is a safety net, not a guarantee.** The scan is heuristic, and "no findings" doesn't prove the code is safe. Read the [limitations](docs/limitations.md) before relying on it.

## Documentation

| Document | Contents |
|---|---|
| [Install](docs/install.md) | Homebrew, from source, upgrade, uninstall |
| [Usage](docs/usage.md) | Commands, environment variables, trust and ignore rules |
| [How it works](docs/how-it-works.md) | Shims, the prompt and its choices, post-clone scan |
| [What it detects](docs/detection.md) | Rules, languages, online dependency checks and privacy |
| [Sandbox](docs/sandbox.md) | What sandboxed code can and can't reach |
| [CI and GitHub Actions](docs/ci.md) | SARIF, failing pull requests |
| [Limitations](docs/limitations.md) | What bael misses |
| [Contributing](CONTRIBUTING.md) | Tests, source layout, adding a language |
| [Changelog](CHANGELOG.md) | Changes per version |

## License

[MIT](LICENSE)
