# Contributing

Bug reports and pull requests are welcome. For a false positive, include the rule id in brackets (`[pipe-to-shell]`) and the line that triggered it. For a missed pattern, describe it or use a harmless example: please don't attach live malware.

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

## Adding a language

1. Add a module to `src/ecosystems/` and list it in `src/ecosystems/index.js`. `rust.js` is a compact one to copy from.
2. Cover its manifests, lockfiles, the files its tools run by themselves, and the commands to guard.
3. Add tests to `test/ecosystems.test.js`: a malicious example and an ordinary project that must stay quiet.

Keep bael free of dependencies, and never run or import code from the project being scanned.
