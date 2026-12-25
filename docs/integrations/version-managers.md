---
title: mise, asdf, nvm, pyenv, tfenv and direnv with ocluso
description: How ocluso's shims sit in front of a version manager's own, the mise activate trap, why direnv and ocluso both reading .env goes wrong, and how to use ocluso without changing PATH at all.
---

# mise, asdf, nvm, pyenv, tfenv and direnv with ocluso

Version managers and ocluso both work by putting small programs first on your `PATH`. They get along, with one exception worth knowing about. direnv is different: it loads `.env` itself, and then hands your shell whatever is in the file.

![You type terraform. Ocluso's shim comes first on PATH and adds the key, then hands over to the next terraform on PATH, the version manager's shim, which picks the version for this folder and starts it. With mise activate, the version's own folder comes first and the key is skipped.](../../site/diagram-version-managers.svg)

## At a glance

| | |
|---|---|
| Works with | tfenv, asdf, mise (with shims), nvm, pyenv, rbenv, goenv and other managers with shims of their own; direnv |
| What ocluso adds | one line in your shell file that puts `~/.config/ocluso/shims` first on `PATH` |
| What changes | `which terraform` shows ocluso's shim; the version manager still picks the version |
| Set up in | nothing extra, if you use shims; one change for `mise activate` |

## If you keep the default

- **Version managers don't keep keys, but people put keys next to them.** `.tool-versions`, `.mise.toml` and `.envrc` sit in the repository, and `[env]` sections or `export` lines with keys in them get committed.
- **direnv exports every line of `.envrc` into your shell.** With `dotenv` in `.envrc`, all of `.env` lands in your shell when you `cd` in, and every program you start from there gets every key, AI agents' shells included.
- **mise's `[env]` does the same** for variables in `.mise.toml`: they are in your shell's environment, visible to everything.
- **Agents inherit the shell.** An agent started in that folder has the keys in `env`, no file reading needed.

## How the shims fit together

```bash
ocluso add GITHUB_TOKEN --for terraform
which terraform        # ~/.config/ocluso/shims/terraform
terraform plan         # tfenv still picks the version in .terraform-version
```

**What ocluso does.** Its shim adds the key, then runs the *next* `terraform` on `PATH`: tfenv's, asdf's or mise's shim, which picks the version for the folder as before. When asdf or mise has no version of their own ("system"), they look further down `PATH`, find ocluso's shim again, and ocluso sends the command on instead of back, so nothing loops.

## The mise activate trap

`mise activate` puts the version's own folder first, at every prompt. Then `terraform` is the real program, ocluso's shim is skipped, and the command runs without its key. Nothing breaks; it just fails to sign in.

```bash
ocluso doctor          # names the folder that comes before ocluso's
```

Two fixes:

```bash
# in ~/.zshrc, instead of: eval "$(mise activate zsh)"
eval "$(mise activate zsh --shims)"
```

mise's shims stay where your shell file puts them, behind ocluso's. Or keep `mise activate` and start such commands with `ocluso run -- terraform plan`.

## direnv

If `.envrc` loads `.env`, direnv puts every value in your shell:

```bash
# .envrc
dotenv
```

After `ocluso convert`, `.env` holds references (`STRIPE_KEY=ocluso://SHOP_STRIPE_KEY`), so direnv now exports the reference, not the key. That is safe, but a program started without ocluso gets the reference text. `convert` warns about `.envrc` in its plan for this reason. In zsh and bash, the terminal says what to type before such a program runs (releases after 0.15.0), and `ocluso running` lists the programs that hold a reference where a key should be.

The cleanest setup is to let direnv handle ordinary settings and ocluso the keys:

- Keep `PORT`, `NODE_ENV` and the like in `.envrc` or `.env`.
- Let ocluso fill in the keys when a command starts: the shim `convert` adds, or `ocluso run -- COMMAND`.
- Don't `export` a key in `.envrc` at all.

## Without shims in your terminal

If you'd rather nothing changed `PATH` in your terminal:

```bash
ocluso setup --agents-only                 # connect your AI tools; your shell file stays as it is
ocluso run -t GITHUB_TOKEN -- terraform plan
```

You get the same by answering `a` ("yes, but leave my terminal as it is") where `ocluso setup` asks `Apply?`. Ocluso keeps to it: a later `ocluso setup` doesn't add your terminal, and `ocluso doctor` says "left out", not "missing". `ocluso setup --only shell` connects it after all.

This is the plain route with `mise activate` and anything else that rearranges `PATH`: `ocluso run` hands the key to whichever `terraform` your version manager picks.

Claude Code puts ocluso's shims first by itself at the start of a session, so `gh` and `tofu` get their keys there as before. Every other AI tool finds the shims through your shell file; without it, a command they run gets its key with `ocluso run -- COMMAND` or through ocluso's MCP tool. The hooks that stop commands which would read a key work either way. `ocluso shims rm COMMAND` removes one shim; `ocluso convert --no-shim` doesn't add one.

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `ocluso setup` puts the shims first on `PATH` in your shell | something that rearranges `PATH` at every prompt can push them back, and keys are silently skipped | `mise activate --shims`; `ocluso doctor` after changing your shell file |
| A shim gives its key to the next program of that name on `PATH` | a program of that name earlier in a project's own `bin` folder would get it | keep project folders off the front of `PATH`; check `which` when in doubt |
| `convert` leaves `.envrc` alone and only warns | direnv still exports whatever else the file holds | move keys out of `.envrc`; keep only settings there |
| Shims are on for every folder | a linked command gets its key wherever you run it | `ocluso use` per folder, or `.ocluso.toml` with `commands =` |

## Check it works

```bash
ocluso doctor           # PATH order, the shims, and plain copies of keys in this terminal
ocluso shims list       # which commands have a shim
which -a terraform      # every terraform on PATH, in order
```

## What ocluso doesn't do

- It can't see keys direnv or mise already exported into a running shell. Close that terminal after moving them.
- It doesn't manage versions. It only stands in front of whatever does.
