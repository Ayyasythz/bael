# CI and GitHub Actions

[← Back to the README](../README.md)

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
