---
title: GitLab, glab and self-hosted GitLab with ocluso
description: Store a GitLab token once and use it with glab, Terraform and scripts. Self-hosted servers, automatic rotation by GitLab, and masked CI/CD variables that follow the new value.
---

# GitLab, glab and self-hosted GitLab with ocluso

GitLab is the one provider where ocluso can replace a token without you pasting anything: GitLab makes the new one and revokes the old one in the same step.

![ocluso rotate --auto asks GitLab to rotate the token. GitLab returns a new token with the same scopes and revokes the old one. Ocluso stores the new token and replaces the CI/CD variables it sent.](../../site/diagram-gitlab.svg)

## At a glance

| | |
|---|---|
| Works with | `glab`, the Terraform GitLab provider, scripts and `curl`, GitLab.com and your own GitLab server, CI/CD variables |
| What ocluso keeps | a personal, project or group access token |
| What a command gets | `GITLAB_TOKEN` in its environment only, hidden in its output |
| Set up in | 1 minute |

## If you keep the default

`glab auth login` saves your token in glab's config file, and GitLab tokens often carry the `api` scope.

- **glab keeps the token in a plain file**, `~/.config/glab-cli/config.yml`, where any program can read it.
- **`api` is nearly everything.** A token with the `api` scope reads and writes every project you can reach, and as a maintainer it can change CI/CD settings and read their variables.
- **Tokens last up to a year.** GitLab makes personal tokens expire, but often a year away, and a leaked one works until then.
- **CI/CD variables are visible by default.** A variable added in the settings isn't masked unless you choose it, so a job that prints its environment shows it in the job log.
- **Copies in CI fall behind.** After you replace a token by hand, the project variables still hold the old one.

## Set it up

Make a token with the scopes you need (`api` for glab, `read_api` if you only read), then:

```bash
ocluso add GITLAB_TOKEN --for glab,tofu,terraform --rotate-every 90d
```

Ocluso recognises a `glpat-` token and checks it with GitLab's `personal_access_tokens/self` endpoint, which also gives the real end date. A revoked or inactive token shows as invalid in `ocluso list`.

If you signed in with `glab auth login` before, remove the token glab saved in its own config (`glab auth logout`), so it isn't lying in a file next to the one ocluso keeps.

Every day:

```bash
glab mr list
glab ci status
tofu plan
```

## Your own GitLab server

The server's address belongs to the token, so ocluso never sends it anywhere else:

```bash
ocluso add GITLAB_WORK --provider gitlab --api-url https://gitlab.acme.com --env GITLAB_TOKEN --for glab
```

Use `--env` so glab still finds it as `GITLAB_TOKEN`. In a repository that talks to that server only, you can swap tokens per folder:

```bash
cd ~/work/acme-repo && ocluso use GITLAB_TOKEN=GITLAB_WORK
```

## Sign in instead of keeping a token (0.16)

In place of a token, you sign in once in the browser through a GitLab application, and commands get keys that GitLab ends after 2 hours.

```bash
ocluso sign-in-app gitlab 8f3c... --host https://gitlab.example.com    # once
ocluso edit GITLAB_TOKEN --short-lived                                 # sign in
```

**What ocluso does.** It shows an address and a code, and you approve in the browser. Ocluso keeps what the sign-in gave in a sealed file and refreshes it when needed. Once ocluso knows an application for the address, `ocluso add` and `ocluso report` offer this for GitLab tokens.

**The application.** One that is not confidential, with the rights your tokens have, on GitLab 17.3 or later. No client secret is needed or kept, and AI agents can't change which application is used.

**After.** The old token still works at GitLab until you delete it there. GitLab gives a sign-in the rights of the token it replaces, as far as an application can have them. A key from the sign-in works anywhere until it ends.

## Rotation that GitLab does itself

```bash
ocluso rotate GITLAB_TOKEN --auto
```

**What ocluso does.** It calls GitLab's rotate endpoint with the current token. GitLab creates a new token with the same scopes and revokes the old one at once. Ocluso stores the new value straight away, so you never see or paste it, and records the rotation date. Run it on a schedule, or when `ocluso list` says rotation is due.

Because the old token stops working immediately, anything that held a copy breaks. That's the point of `send` below.

## Masked CI/CD variables that follow the new value

```bash
ocluso send DEPLOY_KEY gitlab:acme/shop                 # a masked variable for protected branches
ocluso send DEPLOY_KEY gitlab:acme/shop --env staging   # only for that environment
ocluso send DEPLOY_KEY gitlab:gitlab.acme.com/acme/shop # your own server
```

Ocluso signs in to GitLab with a token kept in ocluso (`GITLAB_TOKEN` with the `api` scope and Maintainer role, or the one you name with `--login`) and talks to GitLab's API over HTTPS. The value counts for jobs that start from then on.

- The variable is masked in job logs and only for protected branches. `--all-branches` is for a new variable that every branch may use.
- GitLab can't mask values under 8 characters or with spaces, so ocluso doesn't send those.
- Ocluso notices if somebody changed the variable in GitLab, by a fingerprint of the value, and leaves it alone. For hidden variables it can't tell, so it asks.
- After `ocluso rotate`, the copy in GitLab is replaced too. Maintainers of the project can still read it.

## After a break-in

```bash
ocluso hacked --cancel --dry-run
ocluso hacked --cancel
```

GitLab lets a token revoke itself, and ocluso then checks that it is refused. For a token from your company's server that GitLab.com never knew, it says `NOT SURE` rather than guessing.

## Check it works

```bash
ocluso check GITLAB_TOKEN
glab auth status
ocluso send          # every copy, and which are out of date
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| A stored token has no rotation schedule | only GitLab's own end date reminds you | `--rotate-every 90d`, then `ocluso rotate GITLAB_TOKEN --auto` |
| glab gets the token for every command, also when an AI agent runs it | an agent can merge, change settings or read CI variables as you | `--no-agents`, or a project token with `read_api` for agents |
| `ocluso send` makes a masked variable for protected branches only | the safe default; `--all-branches` opens it to every branch | keep it, and protect the branches that deploy |
| `rotate --auto` revokes the old token at once | anything still holding the old one stops working | send copies with `ocluso send` first, so they are replaced too |

## What ocluso doesn't do

- It doesn't shorten a token's rights. Prefer project or group tokens with the narrowest scope.
- A CI/CD variable can be read by the jobs that use it and by maintainers. Ocluso keeps it current, not secret from them.
