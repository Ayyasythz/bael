# How it works

[← Back to the README](../README.md)

A `preinstall` script in the project's own `package.json` can't protect you: the attacker wrote that file, and the install hooks are exactly where payloads hide. The check has to live on *your* machine and run before the package manager starts.

bael guards three moments: right after you `git clone` a repo (see [Post-clone scan](#post-clone-scan)), every time you run a package manager or `node` in it, and, if you choose, while the code runs (see [Sandbox](sandbox.md)).

For the second, bael puts small **shims** for the JavaScript tools (`npm`, `yarn`, `pnpm`, `bun`, `npx`, `pnpx`, `bunx`, `node`) and for the [other languages' tools](detection.md#languages) you have installed in `~/.bael/bin`, at the front of your `PATH`. When you type one of those commands, the shim runs first:

```text
npm install ──▶ ~/.bael/bin/npm ──▶ bael scan ──▶ clean?  ──▶ /opt/homebrew/bin/npm install
                                                 └─ findings? ──▶ show report, ask
```

What gets checked:

| Command | Check |
|---|---|
| Installs: `npm install` / `i` / `ci` / `add` / `update` / `rebuild`, bare `yarn`, `pnpm i`, `bun add`, … | Full project scan, plus [dependency checks](detection.md#dependency-checks) |
| Project code: `npm run` / `start` / `test`, `yarn dev`, `pnpm <script>`, `bun run`, `node --run` | Full project scan |
| `node server.js` (any script outside `node_modules`) | Scan of the project the script belongs to |
| Download-and-run: `npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bunx`, `bun x` | The package you're about to run: OSV malware, npm security placeholder, missing from the registry, low downloads, typosquat, git/URL sources. Plus a project scan when run inside a project. |
| Other languages: `pip install`, `python app.py`, `cargo build`, `go run .`, `bundle`, `composer install`, `mvn`, `dotnet build`, … | Full project scan, plus a check of any package named on the command line. See [Languages](detection.md#languages). |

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
| `s` | Run in the [sandbox](sandbox.md) (macOS). |
| `a` | Safe install: adds `--ignore-scripts`, plus `--ignore-pnpmfile`, `YARN_ENABLE_SCRIPTS=false`, and clears `node-options`. For `pip` it adds `--only-binary :all:` (no `setup.py` runs), for `uv` `--no-build`, for `composer` `--no-scripts --no-plugins`. The other tools have no such switch. Only offered for install commands, and only when every finding is something that turning scripts off actually neutralizes. |
| `l` | Continue once. The approval holds until any file in the project changes. |
| `p` | Always trust this project. |

`l` and `p` ask you to type `yes` when there are critical findings. For `npx`-style commands, `l` is never remembered: the package is checked every time (from the cache, so it's quick).

bael only **reads** files. It never `require`s, imports or executes anything from the project it scans.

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
