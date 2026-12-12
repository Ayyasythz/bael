# Changelog

## 0.3.0 (2026-12-12)

- Guard Python, Rust, Go, Ruby, PHP, Java/Kotlin and .NET tools, with rules for the places where each runs code by itself. Makefiles are scanned only.
- Check every ecosystem's dependencies against OSV, and whether they exist on PyPI, crates.io, RubyGems, Packagist and NuGet.
- `bael setup` edits your shell config and starts a protected shell (`--no-rc`, `--no-shell` to opt out).
- Warn after a clone when the current terminal isn't protected.
- Sandbox: separate package caches, and registry tokens are hidden.

## 0.2.0

First tagged release.

- Guard npm, yarn, pnpm, bun, npx, pnpx, bunx and node.
- Scan repos right after `git clone`.
- Check dependencies against OSV and the npm registry.
- macOS sandbox.
- Detect strings rebuilt at runtime.
- Scan cache, trust and ignore rules, SARIF output and a GitHub Action.
