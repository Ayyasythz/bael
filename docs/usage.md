# Usage

[← Back to the README](../README.md)

Once the shims are installed, use your package manager as usual; bael runs on its own. You can also call it directly:

| Command | What it does |
|---|---|
| `bael scan [dir]` | Scan a project and print the report |
| `bael scan [dir] --json` | Machine-readable output |
| `bael scan [dir] --all` | Include info-level findings |
| `bael scan [dir] --offline` | Skip the online dependency checks |
| `bael scan [dir] --sarif <file>` | Also write a SARIF report (see [CI](ci.md)) |
| `bael scan [dir] --fail-on <level>` | Choose which severity makes the exit code non-zero |
| `bael sandbox <cmd> [args]` | Run any command in the [sandbox](sandbox.md) (macOS) |
| `bael status` | Show which tools are guarded |
| `bael trust [dir] [--remote]` / `bael untrust [dir]` | Never scan this project again, or undo that |
| `bael ignore <rule> [dir]` / `bael unignore <rule> [dir]` | Hide a rule, or undo that |
| `bael setup` / `bael uninstall` | Install or remove the shims and the git hook |

| Environment variable | Effect |
|---|---|
| `BAEL_SKIP=1` | Bypass bael for one command: `BAEL_SKIP=1 npm install` |
| `BAEL_OFFLINE=1` | Never make network requests |
| `BAEL_SANDBOX=always` | Sandbox every command in untrusted projects |
| `BAEL_NO_CACHE=1` | Don't use the scan cache |
| `BAEL_HOME` | Keep shims and state somewhere other than `~/.bael` |

`bael scan` exits with `2` for high or critical findings, `1` for medium findings and `0` otherwise, so you can use it in scripts. With `--fail-on <level>` it exits `1` when any finding is at or above that level, and `0` otherwise.

**Recommended routine for a repo from a stranger:** clone it, read the post-clone report, open it in your editor only after that, and run it with `[s]` (or `BAEL_SANDBOX=always`). Got it some other way, like a zip download? Run `bael scan` first.

## Trust and ignore

Your own projects will trip some rules: a build script that uses `child_process`, a setup script that pipes `curl` into `sh`. Two ways to quiet them:

| Command | Effect |
|---|---|
| `bael trust` | This folder is yours: skip it entirely |
| `bael trust --remote` | Trust every clone of this repo's git origin, wherever it lives |
| `bael ignore child-process` | Hide one rule in this project |
| `bael ignore pipe-to-shell --file run.sh` | Hide it in one file only |
| `bael ignore low-downloads --global` | Hide a rule everywhere |
| `bael ignore --list` | Show your ignore rules |
| `bael unignore child-process` | Show a rule again |

A rule id matches itself and everything under it: `install-hook` covers `install-hook:postinstall` and `install-hook:prepare`. The report says how many findings your ignore rules hid.

**Ignores and trust live in `~/.bael/state.json`, never in the repo.** That's deliberate: a `.baelignore` file inside the project would let the attacker who wrote the project switch off the rules that catch them.

`--remote` reads the origin URL from the repo's `.git/config` and treats SSH and HTTPS forms of the same URL as one remote. A repo you got as an archive could carry a forged `.git/config`, so only use `--remote` for repos you control, and prefer plain `bael trust` otherwise.
