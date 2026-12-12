# What bael detects

[← Back to the README](../README.md)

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

Each finding shows its rule id in brackets (`[pipe-to-shell]`), which is what you pass to [`bael ignore`](usage.md#trust-and-ignore).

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

Each language also has rules for its usual payload shapes, such as `exec(base64.b64decode(…))` in Python, shuffled array-index strings in Go, `eval(gzinflate(…))` and web shells in PHP. The decoder for strings rebuilt at runtime (see "Evasion tricks" above) only handles JavaScript and TypeScript.

Virtualenvs, `site-packages`, Cargo's `target` and Composer's `vendor` are skipped like `node_modules`. If one of them arrives *with a fresh clone*, the post-clone scan tells you, since nobody has checked what's in it.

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
