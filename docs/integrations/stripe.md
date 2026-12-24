---
title: Stripe keys, the Stripe CLI and webhooks with ocluso
description: Keep live Stripe keys behind Touch ID and away from AI agents, give development the test key, run the Stripe CLI without its login file, and replace every copy of a key in one step.
---

# Stripe keys, the Stripe CLI and webhooks with ocluso

A live Stripe secret key can refund every payment and move your balance. Ocluso treats it as the most dangerous key you have: it asks for Touch ID at every use and keeps AI agents away from it, while the test key works without friction.

![A live key typed into ocluso add is recognised by its sk_live_ prefix and put behind Touch ID, out of reach of AI agents. The test key goes to npm run dev as usual. Copies of the live key on Vercel are replaced when you rotate.](../../site/diagram-stripe.svg)

## At a glance

| | |
|---|---|
| Works with | the Stripe CLI, Stripe's libraries for Node, Python, Ruby and others, webhook signing secrets, Vercel, Netlify and other hosts |
| What ocluso keeps | `sk_test_` and `sk_live_` secret keys, `rk_` restricted keys, `whsec_` webhook secrets |
| What a command gets | the key in its environment; the live key only after Touch ID |
| Set up in | 2 minutes |

## If you keep the default

- **The live key sits next to the test key.** `.env` files often hold both, or a live key "just for this test", and AI agents read `.env`.
- **A secret key can do almost everything.** Refunds, payouts, customer data and creating more keys. A leaked one is used fast.
- **`stripe login` writes keys to a file.** The Stripe CLI keeps its keys in `~/.config/stripe/config.toml`, where any program can read them.
- **Live keys live in many places**: your laptop, CI, Vercel, a teammate's `.env`. Rolling a key in the dashboard breaks the ones nobody remembered.
- **Webhook secrets are copied by hand** from `stripe listen` output into `.env`, and then into the host.

## Test and live keys

```bash
ocluso add STRIPE_SECRET_KEY                 # paste the sk_test_ key
ocluso add STRIPE_LIVE_KEY --env STRIPE_SECRET_KEY   # paste the sk_live_ key; asks to set up Touch ID
ocluso edit STRIPE_LIVE_KEY --no-agents
```

**What ocluso does.** It recognises a Stripe key by its prefix and checks it with Stripe. A live secret key (`sk_live_`, `rk_live_`) typed into `ocluso add` in a terminal gets the strongest protection by itself: on a Mac, Touch ID at every use (without Touch ID, it is made off-limits to AI agents). Leave the options off when you add it, or this doesn't happen. Then `--no-agents` makes sure no AI agent can use it, even if you approve a prompt by habit.

Every day, development uses the test key:

```bash
ocluso run -t STRIPE_SECRET_KEY -- npm run dev
```

A one-off job against live data asks you first:

```bash
ocluso run -t STRIPE_LIVE_KEY -- node scripts/backfill-invoices.js
```

Better still, make a [restricted key](https://docs.stripe.com/keys#limit-access) with only the rights a job needs, and store that instead.

## .env files

```bash
ocluso convert
```

Stripe keys are recognised by their format, so they are stored and replaced by references even under unusual variable names. Publishable keys (`pk_`) and variables named `PUBLISHABLE` stay: they are meant to be public.

The moved key is still the same key, and its old value may be in git history or a backup. `convert` then offers to replace it, and `ocluso replace` does so later. Stripe has no API that rotates a key: its page is opened, you choose **Rotate key** with Expiration set to **Now**, and paste the new key. Ocluso then asks Stripe with the old one and says whether it is refused.

## The Stripe CLI

The CLI reads `STRIPE_API_KEY` from the environment, so you can skip `stripe login`:

```bash
ocluso map STRIPE_SECRET_KEY STRIPE_API_KEY --for stripe
ocluso edit STRIPE_SECRET_KEY --for stripe
stripe customers list
stripe listen --forward-to localhost:3000/api/webhooks
```

If you logged in before, `stripe logout` removes the keys from its config file.

## Webhook signing secrets

`stripe listen` prints a `whsec_` secret. Store it once instead of pasting it into `.env`:

```bash
ocluso add STRIPE_WEBHOOK_SECRET          # paste at the hidden prompt
```

For production, the endpoint's secret from the dashboard goes to your host with `send` (below).

## Live keys on your host

```bash
ocluso send STRIPE_LIVE_KEY vercel:acme/shop --as STRIPE_SECRET_KEY
ocluso send STRIPE_WEBHOOK_SECRET vercel:acme/shop
```

When you roll the key in Stripe's dashboard, paste the new one once and every copy follows:

```bash
ocluso rotate STRIPE_LIVE_KEY --check
```

Stripe can keep the old key working for a while when you roll it; let it expire after your next deployment. See [deploy platforms](deploy-platforms.md).

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| Only a live key typed into `ocluso add` gets Touch ID by itself | a live key found by `ocluso` or `convert` in a `.env` file is used without asking | `ocluso protect`, which lists such keys and protects them |
| AI agents may use the test key | an agent can create test data, which is usually fine | `--no-agents` if your test account holds anything real |
| A secret key has every right | whatever runs with it can refund, pay out and read customers | restricted keys per job |
| `--for stripe` gives the CLI the key for every command | `stripe` commands an agent runs act on that account | keep the CLI on the test key |

## Check it works

```bash
ocluso check STRIPE_SECRET_KEY STRIPE_LIVE_KEY
ocluso send                         # where the live key was sent, and which copies are old
ocluso log STRIPE_LIVE_KEY          # every use, and every refused one
```

## What ocluso doesn't do

- Once you approve Touch ID, that command has the live key. Read the prompt: it says which command and folder ask.
- It doesn't see Stripe's own logs. Check the dashboard's API request log after a leak.
