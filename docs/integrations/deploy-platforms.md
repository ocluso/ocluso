---
title: Vercel, Cloudflare, Netlify, Fly.io, Railway and Supabase with ocluso
description: Put a key into a hosting platform's environment variables from your keychain, keep every copy up to date when you rotate it, and use the platforms' CLIs without a login file.
---

# Vercel, Cloudflare, Netlify, Fly.io, Railway and Supabase with ocluso

Your app runs on a platform, so the platform needs its own copy of your Stripe or OpenAI key. That copy is the one people forget when they rotate. `ocluso send` puts the key there, remembers it did, and replaces it the next time you run `ocluso rotate`.

![You rotate a key once on your computer. Ocluso knows every place it sent the key and replaces the copies at Vercel, Cloudflare and Fly.io through their APIs. Copies you noted by hand get a reminder instead.](../../site/diagram-deploy-platforms.svg)

## At a glance

| | |
|---|---|
| Works with | Vercel, Cloudflare Workers, Netlify, Fly.io, Railway, Supabase Edge Functions (and GitHub, GitLab and Kubernetes, in their own guides) |
| What ocluso keeps | the key, a platform token to sign in with, and a list of where each copy went |
| What the platform gets | the key as an encrypted or secret environment variable |
| Set up in | 2 minutes per platform |

## If you keep the default

Each platform's CLI keeps a login on your machine, and its dashboard keeps a copy of your app's keys.

- **CLI logins are plain files.** `vercel login`, `netlify login` and `wrangler login` save a token in the CLI's settings folder, and it usually reaches every project in your account.
- **`env pull` writes keys to disk.** `vercel env pull` writes a project's variables into `.env.local` in plain text, where AI agents and backups find them.
- **Dashboard copies are forgotten.** A key pasted into Vercel or Netlify months ago doesn't change when you rotate it, so either the app breaks or the old key is never revoked.
- **Variables are readable by the team.** Unless a variable is marked sensitive or sealed, anyone with access to the project can read it in the dashboard.

## 1. Store a token for the platform

Ocluso signs in with a token you keep in ocluso, not with the login of the platform's CLI:

| Platform | Place | Token ocluso signs in with | The new value counts |
|---|---|---|---|
| Vercel | `vercel:TEAM/PROJECT` | `VERCEL_TOKEN` | from your next deployment |
| Cloudflare Workers | `cloudflare:WORKER` or `cloudflare:ACCOUNT_ID/WORKER` | `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit) | **at once**: Cloudflare deploys the Worker again |
| Netlify | `netlify:SITE` | `NETLIFY_AUTH_TOKEN` | from your next build and deploy |
| Fly.io | `fly:APP` | `FLY_API_TOKEN` (a deploy token) | from your next deploy, or `fly secrets deploy` |
| Railway | `railway:PROJECT_ID/SERVICE` | `RAILWAY_API_TOKEN` | from your next deployment |
| Supabase | `supabase:PROJECT_REF` | `SUPABASE_ACCESS_TOKEN` | **at once** |

```bash
ocluso add VERCEL_TOKEN --for vercel
ocluso add CLOUDFLARE_API_TOKEN --for wrangler,tofu
ocluso add NETLIFY_AUTH_TOKEN --for netlify
ocluso add FLY_API_TOKEN --for fly,flyctl
```

Linking the token with `--for` also lets you use the platform's CLI as usual: `vercel deploy`, `wrangler deploy`, `netlify deploy`.

## 2. Send the key

```bash
ocluso send STRIPE_SECRET_KEY vercel:acme/shop                       # production
ocluso send STRIPE_SECRET_KEY vercel:acme/shop --env preview
ocluso send OPENAI_API_KEY cloudflare:shop-api
ocluso send OPENAI_API_KEY netlify:acme-shop
ocluso send DATABASE_URL fly:shop-api
ocluso send RESEND_API_KEY railway:4f1c…/web
ocluso send OPENAI_API_KEY supabase:abcdefghijklmnopqrst
```

Before the first send, ocluso shows where the key goes, who can read it there and when the new value counts, and asks. `--as NAME` uses another variable name on the platform; `--login NAME` picks the signing-in token if several fit.

**What ocluso does.** It talks to the platform's API itself, over HTTPS, and only to that platform; redirects are not followed. It remembers where each copy went, so `rotate`, `hacked`, `where` and `rm` can name them.

- Vercel and Netlify get it as a secret that isn't shown again. If a readable variable of that name already exists, ocluso leaves it alone.
- At Railway, people with access to the environment can see it until you choose **Seal** there.

## 3. Rotate once, everywhere

```bash
ocluso rotate STRIPE_SECRET_KEY --check     # paste the new key; every copy is replaced
ocluso send                                 # every copy, and which are out of date
ocluso send STRIPE_SECRET_KEY               # bring old copies up to date
```

If somebody changed a copy on the platform since ocluso sent it, ocluso leaves that copy alone and tells you. Where it can't tell, it asks; a rotation without a terminal then skips that copy and says so.

**Order matters.** Platforms that wait for your next deployment still use the old key until then. Deploy first, then revoke the old key at the provider.

## A Cloudflare token for an hour (0.16)

A Cloudflare token that may create tokens can stay in ocluso, while commands get one that ends after an hour:

```bash
ocluso edit CF_MAKER --short-lived --like CLOUDFLARE_API_TOKEN
```

**What ocluso does.** It asks Cloudflare for the token's rights and makes tokens with the same rights, except making tokens. A token from Cloudflare's template *Create additional tokens* has no other rights, so `--like` names a token in ocluso that has the rights the new ones need. Each new token ends after an hour, and ocluso deletes it at the first use after that. The token they are made from asks for Touch ID once an hour in each terminal or AI agent conversation. `ocluso add` offers this when it gets such a token.

## Copies ocluso can't reach

Pasted the key into Cursor's settings, a teammate's server or a dashboard ocluso doesn't know? Note it:

```bash
ocluso send OPENAI_API_KEY --by-hand "staging VM"
```

After you rotate, ocluso reminds you of every copy noted by hand.

## The platform CLIs' own logins

`vercel login` and `wrangler login` write a token that the CLI renews and writes back, so ocluso can't move it. Use a token of your own instead:

```bash
vercel logout && ocluso add VERCEL_TOKEN --for vercel
wrangler logout && ocluso add CLOUDFLARE_API_TOKEN --for wrangler
```

Or for Wrangler: `wrangler login --use-keyring`, which keeps its login in your OS keychain.

## After a break-in

```bash
ocluso hacked
```

Lists every key with every place it was sent, so you know which platform copies to replace after you revoke it. Vercel tokens can cancel themselves; for the others ocluso opens the right page.

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `--for vercel` gives the token to every vercel command | an AI agent can run `vercel env pull` and download the project's variables | `--no-agents` on platform tokens; a token scoped to one team or project |
| `send` to Vercel, Netlify and Railway targets production unless you say `--env` | a key meant for testing lands in the live app | `--env preview` or `--env development` |
| Cloudflare and Supabase use a sent key at once | a wrong key breaks the live app straight away | send to a staging Worker or project first |
| A rotation replaces the copies, but doesn't revoke the old key | the old key works until you revoke it at the provider | revoke it after the platforms that need a deployment have had one |
| At Railway, a sent variable is readable by the project's members | until it is sealed | choose **Seal** in Railway |

## What ocluso doesn't do

- A copy on a platform is out of ocluso's hands: your deployed code can read it, and ocluso's log doesn't see it being used. Give each platform its own key with as few rights as possible.
- It doesn't deploy for you. For platforms where the value counts from the next deployment, that's your step.
