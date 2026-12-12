# Limitations

[← Back to the README](../README.md)

- **The scan is heuristic.** An attacker who knows the rules can get past them. "No findings" means nothing suspicious was visible, not that the code is safe.
- **The sandbox doesn't block the network.** Code inside it can still phone home and send what it *can* read: the project itself and anything in the environment bael didn't recognize as a secret. It's not a VM; for code you have real reason to distrust, use a VM or container.
- **The sandbox is macOS only.** `sandbox-exec` is deprecated by Apple but still ships and works on current macOS.
- **It only sees what passes through git or the shims.** A repo downloaded as a zip, editors that run their own bundled Node, and absolute paths like `/opt/homebrew/bin/node server.js` skip bael. Run `bael scan` yourself in those cases, and keep VS Code's Workspace Trust (Restricted Mode) on.
- **`corepack` isn't guarded.** A `packageManager` field pointing to a URL is flagged by the scan, but `corepack` itself runs unchecked.
- **The online checks know only about malware that has already been reported.** A package published yesterday won't be in OSV yet; the low-download check is the only hint you get.
- **Wrappers inside the repo skip bael.** `./gradlew`, `./mvnw`, `./configure` and `make` are run by path or not guarded, so run `bael scan` first.
- **Activating a virtualenv and using it on one line skips bael.** In `source venv/bin/activate && pip install x`, the virtualenv's `pip` comes first in `PATH`. bael moves back to the front at the next prompt.
- **Terminals opened before `bael setup` aren't protected** until you run `source ~/.zshrc` in them.
- **Expect some false positives.** In a check of 12 popular open-source repos, 4 had high or critical findings (requests, Django, Rails, Cobra), such as public IPs in test files or `curl | sh` in a Makefile. See [Trust and ignore](usage.md#trust-and-ignore).
- **`composer`, `mvn` and `gradle` are only covered by unit tests** so far, not by runs against the real tools.
- **Non-JavaScript rules are newer and simpler.** They flag known patterns in the places listed under [Languages](detection.md#languages), and don't decode strings rebuilt at runtime.
- **Dependencies' own install scripts are not scanned.** The safe install option (`a`) turns them off.
- **No Windows support yet.** The shims are POSIX `sh` scripts.

For extra defense, turn install scripts off globally and only turn them on per project when you need them:

```sh
npm config set ignore-scripts true
```
