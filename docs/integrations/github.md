---
title: GitHub CLI, git and GitHub Actions with ocluso
description: Keep your GitHub token out of gh's config, your shell and the remote URL. One token per client repository, Actions secrets that follow a rotation, and GitHub App tokens for one repository.
---

# GitHub CLI, git and GitHub Actions with ocluso

A GitHub token can push code, read private repositories and change workflow files. `gh auth token` hands it to any program that asks. Ocluso keeps it in your keychain, gives it to `gh` and git when they talk to GitHub, and keeps copies in Actions in step.

![You rotate a key once. Ocluso checks and stores it, then gh replaces every copy it sent to GitHub: Actions, Dependabot and environment secrets. A copy that someone changed on GitHub is left alone.](../../site/diagram-github.svg)

## At a glance

| | |
|---|---|
| Works with | `gh`, git over HTTPS, GitHub Actions secrets, Dependabot and Codespaces secrets, GitHub Enterprise, the Terraform GitHub provider |
| What ocluso keeps | a personal access token, gh's own login, or a GitHub App's private key |
| What a command gets | the token, only in `gh`'s environment or as git's answer for github.com |
| Set up in | 1 minute |

## If you keep the default

`gh auth login` and a classic personal access token give broad, long-lasting access, and any program can ask for it.

- **`gh auth token` prints it.** gh may keep the token in your system keychain, but any program you run can call `gh auth token` and get it in plain text. Without a keychain, gh writes it to `~/.config/gh/hosts.yml`.
- **The scope is everything.** gh's default login asks for `repo`, `read:org` and `gist`: read and write access to every repository you can reach, private ones included, in every organisation you belong to.
- **Classic tokens may never expire.** One made with "No expiration" works until someone deletes it.
- **Tokens end up in remotes.** `git clone https://TOKEN@github.com/…` saves the token in `.git/config`, which travels with the folder.
- **Copies in Actions fall behind.** After you replace a token, the copy in a repository's secrets is still the old one, so either a workflow breaks or the old token is never revoked.
- **Every workflow can read a repository secret**, including one a collaborator changes in a branch.

## Option 1: gh's own login

If you signed in with `gh auth login`, move that login:

```bash
ocluso logins                    # what is there
ocluso logins move gh --dry-run
ocluso logins move gh
```

**What ocluso does.** It stores gh's token and takes it out of gh's settings. When you run `gh`, the shim gives it the token. When git needs a password, it asks ocluso, which answers only when git talks to github.com. `gh auth token` now shows `[REDACTED]`.

**What changes for you.** Programs that start gh by its full path, or that call `git credential fill` to read the token, are signed out (Git LFS is fine). After a new `gh auth login`, gh uses that one; to keep it in ocluso run `ocluso logins drop gh`, then `ocluso logins move gh`.

**Undo:** `ocluso logins restore gh`.

## Option 2: a token you made yourself

Make a [fine-grained token](https://github.com/settings/personal-access-tokens) with only the repositories and rights you need, then:

```bash
ocluso add GITHUB_TOKEN --for gh,tofu,terraform       # paste at the hidden prompt
ocluso map GITHUB_TOKEN GH_TOKEN --for gh             # if gh should see it as GH_TOKEN
```

Ocluso recognises a GitHub token by its prefix and checks it with GitHub. GitHub tells it when the token runs out, and `ocluso list` warns you in time.

```bash
gh pr list
gh release create v1.2.0
```

## git over HTTPS

SSH is simpler if you can use it ([SSH keys guide](ssh-keys.md)). For HTTPS, let gh answer git:

```bash
gh auth setup-git
ocluso run -t GITHUB_TOKEN -- git push
```

Don't link `git` itself with `--for git`: shell prompts run git constantly, and each run would read the keychain. Never put a token in a remote's address, because git saves it in `.git/config`. AI agents that use ocluso's guard are stopped from doing that.

## A different token in one repository

For a client or an open-source organisation with its own account:

```bash
ocluso add github-client
cd ~/work/client-repo && ocluso use GITHUB_TOKEN=github-client
```

In that repository and its worktrees, everything that would get `GITHUB_TOKEN` or `GH_TOKEN` gets the client's token instead. If that token doesn't work, the command doesn't run, so your own account never steps in. `ocluso use` shows what applies; `ocluso use --remove GITHUB_TOKEN` undoes it.

## GitHub Actions secrets that follow a rotation

```bash
ocluso send OPENAI_API_KEY github:acme/shop                  # a repository secret for Actions
ocluso send OPENAI_API_KEY github:acme/shop --env production # only for that environment
ocluso send NPM_TOKEN github:acme/shop --app dependabot      # for Dependabot
ocluso send                                                  # every copy, and which are out of date
```

**What ocluso does.** GitHub's own tool, `gh`, encrypts the key with the repository's public key and sends it; the value reaches gh through a pipe. Ocluso shows the repository and asks the first time, and only replaces an existing secret if you say so. When you later run `ocluso rotate OPENAI_API_KEY`, the copy on GitHub is replaced too, unless somebody changed it there meanwhile. `ocluso hacked`, `where` and `rm` name the copies.

GitHub Enterprise Server: `github:HOST/OWNER/REPO`. The repository in the current folder: just `github`.

## Sign in instead of keeping a token (0.16)

In place of a token, you sign in once in the browser through a GitHub App, and commands get keys that GitHub ends after 8 hours.

```bash
ocluso sign-in-app github Iv23abc... --name my-app     # the app, named once
ocluso edit GITHUB_TOKEN --short-lived                 # sign in; keys for 8 hours
```

**What ocluso does.** It shows an address and a code, and you approve in the browser. Ocluso keeps what the sign-in gave in a sealed file, behind what guarded the token before, and refreshes it when needed. Once ocluso knows an app, `ocluso add`, `ocluso logins move` and `ocluso report` offer this for GitHub tokens, gh's own sign-in included.

**The app.** A GitHub App with *Enable Device Flow* ticked and expiring user tokens, which is the default, and with the permissions your commands need. A key from it reaches only repositories where the app is installed, and only what both you and the app may do. An organization's owner installs or approves it. No client secret is needed or kept, and AI agents can't change which app is used.

**After.** The old token still works at GitHub until you delete it there. If the sign-in ends, because it went unused for 6 months or you took back the app's access, commands get nothing and are told to sign in again. A key from the sign-in works anywhere until it ends, with everything the app may do.

## Reads go through, a push asks (0.16)

Someone who takes a GitHub key that can push code or change workflows can have a workflow print your repositories' secrets. So for such a key ocluso has rules of its own: reads go through, a push or a pull request asks for Touch ID once an hour, and admin actions such as `gh secret set`, a release or a force push ask every time.

```bash
ocluso edit GITHUB_TOKEN --read-only          # this key can't push, so nothing asks
ocluso edit GITHUB_TOKEN --no-ask-to-push     # off for this key
```

It counts for a classic or OAuth key whose last check showed it can write, and for fine-grained keys, which don't say what they may do. gh's own login, once `ocluso logins move gh` has it, asks for Touch ID once an hour for any use. Over SSH nothing can ask: reads go through, and a push is refused until you make it at the Mac. Rules you signed that name the key take the place of ocluso's, and AI agents can't switch any of this off.

## Tokens that last an hour: GitHub Apps

A GitHub App's private key can make installation tokens that end after an hour and reach only the repositories you choose:

```bash
ocluso keep ~/Downloads/my-app.2026-12-01.private-key.pem --name MY_APP
ocluso add GITHUB_TOKEN --from github-app://123456/MY_APP/acme/shop --for gh
```

Each `gh` run gets a fresh token for `acme/shop` only. Leave out `/shop` for everything the app is installed on. The private key itself stays encrypted in ocluso; AI agents may use the tokens it makes, never the key.

## After a break-in

```bash
ocluso hacked --cancel
```

GitHub lets a token cancel itself. Ocluso does that, checks that GitHub now refuses it, and tells you which copies in Actions need a new value. GitHub sends you an email for each.

## Stop a token from being committed

```bash
ocluso commit-check --install
```

Before every commit, the lines you add are checked for your stored keys and for about 35 key formats, GitHub's included. It prints the file and line, never the value.

## Check it works

```bash
gh auth status
ocluso check GITHUB_TOKEN      # asks GitHub; records the real end date
ocluso log GITHUB_TOKEN        # who used it, when, from which folder
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `logins move gh` keeps gh's own login, with all its scopes | gh can still do everything that login could | a fine-grained token for only the repositories you work on |
| Every gh command gets the token, `gh api` and `gh repo delete` included | an AI agent that may run `gh pr list` may run those too | `--no-agents`; `ocluso protect` lists tokens with `delete_repo` or admin rights and protects them |
| `ocluso send` makes a repository-wide Actions secret | every workflow in the repository can read it | `--env production`, with GitHub's environment protection rules |
| Ocluso sets no end date for a personal token | it lasts as long as GitHub lets it | an end date at GitHub, and `--rotate-every 90d` |

## What ocluso doesn't do

- It can't limit what `gh` does with the token once it runs. Use fine-grained tokens with few rights.
- A secret in Actions is out of ocluso's hands: code in a workflow can read it, and ocluso's log doesn't see it being used. In CI, prefer OIDC and GitHub's own `GITHUB_TOKEN`.
- Several gh accounts and GitHub Enterprise logins are left alone by `logins move`. Use `ocluso use` per folder instead.
