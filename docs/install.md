# Install

[← Back to the README](../README.md)

Requires Node.js 18 or newer, also for projects in other languages. macOS and Linux only.

## Homebrew

```sh
brew install Ayyasythz/tap/bael
bael setup
```

## From source

```sh
git clone https://github.com/Ayyasythz/bael.git ~/bael
node ~/bael/bin/bael.js setup
```

## What `bael setup` does

`setup` writes the shims (for other languages, only for tools you have; run it again after installing a new one), enables the [post-clone scan](how-it-works.md#post-clone-scan), adds one line to the end of `~/.zshrc` (or your bash config), and opens a new shell in the same terminal with bael active. A program can't change the terminal that started it, so **terminals that were already open stay unprotected** until you run `source ~/.zshrc` in them; after a clone, bael warns you if you're in one. `--no-shell` skips the new shell.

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

## Upgrade

```sh
brew upgrade bael
bael setup
```

Running `setup` again writes shims for tools the new version supports.

## Uninstall

Run `bael uninstall` (it also removes the line from your shell config and the git hook template, and unsets `init.templateDir`).
