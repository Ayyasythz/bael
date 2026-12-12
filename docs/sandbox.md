# Sandbox

[← Back to the README](../README.md)

A scan can miss things. The sandbox limits what the code can reach even if it gets past the scan. On macOS, bael runs the command under `sandbox-exec` with a profile that:

- **hides your home folder**, except the project itself and the tool folders installs need (`~/.nvm`, `~/.npm`, `~/.cache`, `~/Library/Caches`, pnpm/yarn/bun stores, …). SSH keys, `~/.aws`, `~/.npmrc` tokens, browser profiles, the Keychain, crypto wallets and your other repos are all unreadable.
- **blocks writes** outside the project and those caches, so the code can't add a LaunchAgent, edit `~/.zshrc` or mark itself trusted in `~/.bael`.
- **strips secrets from the environment**: variables whose name contains `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `AUTH`, `SESSION`, … or starts with `AWS_`, `GITHUB_`, `NPM_`, `OPENAI_`, `ANTHROPIC_`, …, plus `SSH_AUTH_SOCK`. bael prints the names it removed.
- **uses separate caches** for Cargo, Go, uv, pip, Maven, Gradle, NuGet and Composer, in `~/.bael/sandbox`, so the code can't tamper with sources your other projects build from. The first sandboxed build downloads its dependencies again. Gems go to the project's `vendor/bundle`.

Network access stays on, so `npm install` and dev servers keep working (a Vite dev server runs fine inside it).

Three ways to use it:

- Pick `[s]` at the prompt when bael finds something.
- Sandbox every command in projects you haven't trusted, findings or not:
  ```sh
  export BAEL_SANDBOX=always
  ```
- Sandbox any command by hand, for example in a repo you downloaded as a zip:
  ```sh
  bael sandbox npm start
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
