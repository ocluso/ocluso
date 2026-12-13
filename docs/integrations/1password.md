---
title: 1Password with ocluso
description: Two ways to use 1Password with ocluso. Keep ocluso's keys in a 1Password vault behind Touch ID, or leave keys where your team keeps them and refer to them with op:// in .env and .ocluso.toml.
---

# 1Password with ocluso

1Password is good at keeping keys; it doesn't decide which command gets one or hide it in the output. Ocluso does that part. You can combine them in two ways, and mix both.

![npm run dev needs STRIPE_KEY, which .env gives as an op:// address. Ocluso checks that the address was approved, reads it through the 1Password app with your own sign-in, and gives the value to this run only.](../../site/diagram-1password.svg)

## At a glance

| | |
|---|---|
| Works with | the 1Password app and CLI (`op` 2.23 or later), personal and team vaults, 1Password service accounts |
| What ocluso keeps | with the store: nothing, the values live in 1Password. With references: only the `op://` address |
| What a command gets | the value, read through the 1Password app, which asks for Touch ID according to its own settings |
| Set up in | 2 minutes |

| | 1Password as ocluso's store | 1Password references |
|---|---|---|
| For | your own keys, kept in 1Password instead of the macOS keychain | keys your team already keeps in a shared vault |
| Who creates the item | ocluso, as `ocluso.NAME` | you or your team, as usual |
| Command | `ocluso backend set 1password` | `ocluso add NAME --from 'op://…'` |
| Rotation | `ocluso rotate` edits the item | change it in 1Password, then `ocluso rotate NAME --check` |

## If you keep the default

1Password keeps keys safe at rest. The usual ways of getting them into a program don't.

- **Copying out undoes it.** A key copied into `.env` or a shell export "to get it working" is a plain-text copy that 1Password knows nothing about and never rotates.
- **`op read` prints the value.** In a script or an agent's shell, the output goes wherever stdout goes: a log, the terminal's scrollback, a chat.
- **`op inject` writes a file.** It fills in a template and writes the real values to disk, where they stay.
- **One approval covers more than one command.** After you approve the CLI, 1Password lets that terminal read items for a while without asking again, and every program in it can.
- **Private references in shared files.** An `op://Private/…` reference committed by a teammate asks to read from your own private vault.

## Before you start

```bash
brew install 1password-cli
```

In the 1Password app, turn on **Settings → Developer → Integrate with 1Password CLI**. Then `op vault list` should ask for your approval once and show your vaults.

## Way 1: 1Password as ocluso's store

```bash
ocluso backend set 1password                    # new keys go to 1Password (--vault NAME: not the default vault)
ocluso migrate --to 1password                   # move the keys you already have
ocluso backend                                  # where each key lives
```

**What ocluso does.** Each key becomes an **API Credential** item titled `ocluso.NAME`, tagged `ocluso`, with the value in its concealed `credential` field. Values reach `op` on stdin, never on its command line. `migrate` copies each key, reads it back, and only then removes the keychain copy.

**What you get.** Every read goes through the 1Password app, so Touch ID or your password guards it — including a read that an AI agent sets off by running `tofu plan`. Your company's 1Password policies, sharing and activity reports apply. `ocluso rm` archives the item rather than deleting it, and `ocluso rotate` keeps 1Password's item history.

You can mix stores per key (`ocluso add NAME --store 1password`) and move back with `ocluso migrate --to keychain`.

## Way 2: references to keys your team keeps

Leave the key where it is and give ocluso its address:

```bash
ocluso add STRIPE_KEY --from 'op://Engineering/Stripe/test key'
ocluso add OPENAI_API_KEY --from 'https://start.1password.com/open/i?a=…&v=…&i=…'
```

The short way: in 1Password, open the item, choose **⋮ → Copy Private Link**, and paste that. Ocluso keeps the item's IDs, so renaming the item changes nothing, and picks the field if it is clear (or takes `--field LABEL`). Add `?account=acme.1password.com` to a reference to choose an account.

**What ocluso does.** It stores only the reference. Each time a command needs the key, it runs `op read` with your own sign-in; nothing is copied or cached. If you are signed out, `ocluso run` stops before the command starts and says what to type.

## A project that refers to a team vault

The address of a key is safe to commit. Put it in `.env` or `.env.example` in the form 1Password's own `op run` understands:

```bash
# .env.example
STRIPE_KEY="op://Engineering/Stripe/test key"
DATABASE_URL="op://Engineering/Shop Postgres/url"
```

or in `.ocluso.toml`:

```toml
[from]
STRIPE_KEY = "op://Engineering/Stripe/test key"
```

One person sets the project up:

```bash
ocluso convert --example --vault Engineering    # finds the keys in that vault, writes their addresses
```

Everybody else runs once:

```bash
ocluso trust        # lists every address in full and asks; the default is no
npm run dev
```

- Nothing is read from 1Password before `trust`. If a later commit changes an address, it isn't used until you approve the new one, shown next to the old.
- An address in a private vault (`op://Private/…`) gets a warning and can't be approved with `--yes`. A repository can't choose your account, use variables or ask for more than 50 addresses.
- A key you already have under that name is used instead.

## What the guard stops

AI agents that use ocluso's guard are refused `op read`, `op inject`, `op document get`, `op run --no-masking`, and `op item get` with `--reveal`, `--fields`, `--otp` or `--format`. `op item create`, `op item edit` and `op item move` are refused with `--reveal` or `--format` too: as JSON, all four print values even without `--reveal`. Without those flags they hide concealed values and still work, as does `op item list --format json`, and so do the commands that need the key, through ocluso. The guard is a seatbelt, not a wall: it stops the usual ways, not an agent set on getting around it.

## Background work stays quiet

The app's regular checks, cron jobs, `ocluso seen` and agents' `check_tokens` without names don't read keys from 1Password, so nothing asks for Touch ID out of the blue. Run `ocluso check` in a terminal to check those keys.

## CI

In CI, set `OP_SERVICE_ACCOUNT_TOKEN` and a vault, and use 1Password's own `op run` or GitHub Action. Ocluso is for developers' machines.

## Check it works

```bash
ocluso backend                   # where each key lives
ocluso check STRIPE_KEY          # reads it once (Touch ID), asks the provider
ocluso log STRIPE_KEY            # every read, with the command and folder
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| With 1Password as the store, prompts follow 1Password's own settings | after one approval, more reads in that session aren't asked | lock 1Password sooner (Settings → Security), and lock it when you step away |
| AI agents may use keys kept in 1Password | an agent's `tofu plan` sets off a prompt you might approve without reading | read the prompt; `--no-agents` on keys agents don't need |
| Keys in 1Password aren't searched for in commits, chat pastes and stand-in requests | such a key in a diff or a pasted message isn't caught by its value | well-known key formats are still caught; keep high-value keys out of files entirely |
| Repository references need `ocluso trust`, and the default answer is no | the safe default | read every address before you approve |

## What ocluso doesn't do

- It never signs you in to 1Password or keeps your 1Password password.
- After you approve a read, the command has the key. Read the Touch ID prompt: it says who asks.
