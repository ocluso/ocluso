---
title: JFrog Artifactory access tokens with ocluso
description: Keep a JFrog access token in your keychain, check it at your own platform address, and give commands a token that ends after an hour with only its user's permissions.
---

# JFrog Artifactory access tokens with ocluso

A JFrog access token can read and publish your company's packages, and one made by an admin is an admin. Ocluso keeps it in your keychain, sends it only to your own JFrog address, and can give commands a token that ends after an hour instead.

![When a command starts, ocluso asks you for Touch ID once an hour, reads your JFrog access token from the keychain and asks your own JFrog address for a token for the same user that ends after an hour. The command gets only that token. Your own token is never handed to it.](../../site/diagram-jfrog.svg)

## At a glance

| | |
|---|---|
| Works with | scripts, curl and build tools that take `JFROG_ACCESS_TOKEN`, `JF_ACCESS_TOKEN`, `JFROG_CLI_ACCESS_TOKEN` or `ARTIFACTORY_ACCESS_TOKEN` |
| What ocluso keeps | your access token, and the address of your JFrog platform |
| What a command gets | the token; with `--short-lived`, one for the same user that ends after an hour |
| Needs | ocluso (0.16) |
| Set up in | 2 minutes |

## If you keep the default

- **The token is in your shell file or a config file**, where every program you start can read it.
- **It is often made to last a year, or with no end date.** A copy made today works until someone revokes it.
- **It acts as its user everywhere.** An admin's token can change repositories, permissions and other people's tokens.
- **Agents read files.** An AI agent that opens the file sends the token to the model provider.

## Set it up

```bash
ocluso add JFROG_ACCESS_TOKEN --api-url https://acme.jfrog.io
ocluso run -t JFROG_ACCESS_TOKEN -- sh -c \
  'curl -s -H "Authorization: Bearer $JFROG_ACCESS_TOKEN" \
     https://acme.jfrog.io/artifactory/api/system/ping'
```

**What ocluso does.** It recognises a JFrog token by its name and stores it in your keychain. Every JFrog customer has an address of their own, so `--api-url` says where yours is: `ocluso check` asks there whether the token is still active. Whose token it is, what it may do and when it ends are written in the token itself. `ocluso check` reads them from it, so `ocluso list` can warn before it ends.

For a command you run often, link it: `ocluso edit JFROG_ACCESS_TOKEN --for COMMAND`.

## A token for an hour instead

```bash
ocluso edit JFROG_ACCESS_TOKEN --short-lived --api-url https://acme.jfrog.io
```

`ocluso add` offers this for a JFrog token. Turning it on makes one token for 5 minutes, to see that JFrog allows it.

**What ocluso does.** From then on, commands get a token that JFrog makes from yours, for the same user, under the same name. It ends after an hour.

- It has the user's permissions and no more (`applied-permissions/user`), so an admin's token gives commands no admin rights.
- Your own token asks for Touch ID once an hour, and goes only to the address it was set up with. Changing that address takes a person, not an AI agent.
- One token is used again while the approval is open. `ocluso lock` ends it.
- Each token made is in the log, as `mint`, never with its value.
- If no token can be made, the command doesn't get your own token instead.

An admin of your JFrog platform can forbid this or set a shorter maximum.

## Artifactory as an npm or Docker registry

Where Artifactory stands in for a public registry, the token goes where the guide for that tool puts a registry token: [a private registry in .npmrc](node.md#a-private-registry-in-npmrc) for npm, and [Docker](docker.md) for registry logins.

## Check it works

```bash
ocluso check JFROG_ACCESS_TOKEN                # the user, the scopes and the end date
ocluso log JFROG_ACCESS_TOKEN --since 1d       # who used it, and each token made
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| A command gets your own token | a copied token works until it ends or is revoked | `--short-lived`: commands get a token for the hour |
| A token for the hour has all the user's permissions | a command can do all that user can | a JFrog user of its own for builds, with few permissions |
| AI agents may use the token | an agent can publish a package | `ocluso edit JFROG_ACCESS_TOKEN --no-agents` |
| A token for the hour is used again while the approval is open | during it, a program running as you can have tokens made | `ocluso lock` when you are done |

## What ocluso doesn't do

- It can't end a token for the hour early. JFrog keeps no record of a token that short and can't revoke one: it just ends.
- JFrog has no way for ocluso to replace or revoke your token for you. Make a new one in JFrog, then `ocluso rotate JFROG_ACCESS_TOKEN`.
- A token in JFrog's short form, a reference token, can be checked, but says nothing of whose it is or when it ends.
- Without `--api-url`, ocluso can't check the token: it doesn't know which JFrog to ask.
