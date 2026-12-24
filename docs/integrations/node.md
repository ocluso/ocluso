---
title: Node.js, npm and .env files with ocluso
description: Run Next.js, Vite and Express apps with real keys while .env holds only references. Private registries in .npmrc, npm publish logins, monorepos, and installs that get no keys.
---

# Node.js, npm and .env files with ocluso

A Node project's `.env` is read by your app, and by every AI agent that opens the folder. Ocluso turns it into a file of references, so `npm run dev` still gets real keys and the file itself is safe to show.

![.env holds a reference. npm run dev starts through ocluso, which fills in the references from .env and .env.local and starts the app with the real values. npm install gets none of the app's keys.](../../site/diagram-node.svg)

## At a glance

| | |
|---|---|
| Works with | npm, pnpm, yarn, bun; Next.js, Vite, Express, node's own `--env-file`, dotenv; `.npmrc` and `.yarnrc.yml` |
| What ocluso keeps | the keys from `.env`, your registry token, npm's login |
| What a command gets | the real keys in the environment of `npm run …`, `pnpm dev` and the like; the registry token for installs |
| Set up in | 1 minute per project |

## If you keep the default

Every Node framework reads `.env`, and the file is plain text in the project folder.

- **AI agents read `.env`.** Coding agents open files to understand a project. `.gitignore` keeps `.env` out of git, not out of the agent's context, so the keys go to the model provider with the conversation.
- **Install scripts get your environment.** With keys exported in your shell, `npm install` hands them to the install script of every dependency, including one that was compromised yesterday.
- **`npm login` tokens publish.** The token in `~/.npmrc` can publish every package you maintain. Stolen ones are how malicious versions of popular packages get released.
- **Keys leak into the bundle.** A variable named `NEXT_PUBLIC_…` or `VITE_…` is compiled into JavaScript that every visitor downloads.
- **`.env` spreads.** It gets sent in Slack to new teammates, copied into Docker images and kept in backups.

## Convert the project's .env

```bash
cd shop
ocluso convert --dry-run     # the plan, with a reason for each line
ocluso convert               # asks once
```

Afterwards:

```bash
# .env
PORT=3000
NEXT_PUBLIC_SITE_URL=http://localhost:3000
STRIPE_SECRET_KEY=ocluso://SHOP_STRIPE_SECRET_KEY
OPENAI_API_KEY=ocluso://OPENAI_API_KEY
```

```bash
npm run dev       # works as before, with the real keys
```

**What ocluso does.** It stores each secret, reads it back, then writes the reference in its place in one step. Comments, quotes, order and line endings stay. A key you already have in ocluso is reused; a new one is named after the folder, so a cloned project's key never becomes "your" `OPENAI_API_KEY` elsewhere. `convert` also links the project's runner (npm, pnpm, yarn or bun), so `npm run dev` fills in the references without a prefix.

When `npm run dev` starts, ocluso reads `.env` and `.env.local`, fills in only the references and puts the real values in the environment. Your app's own loader (dotenv, Next.js, Vite, `node --env-file`) leaves variables alone that are already set, so it uses them.

**Left as they are, with the reason:** ordinary settings like `PORT`, values with `$`, `\` or `#` that loaders read differently, a variable that `.env.test` or another mode file also sets, and AWS keys (they would win over your AWS profile). Choose such a variable yourself with `--only VAR`.

## What reads the file without ocluso

A program started without ocluso gets the text `ocluso://SHOP_STRIPE_SECRET_KEY`, and so do programs that read only the file:

- `dotenv` with `override: true`
- Docker Compose's `env_file:` (see [Docker](docker.md))
- a Makefile, direnv or script that sources `.env`

The plan warns about those it finds in the folder. To start anything with the references filled in: `ocluso run -- COMMAND`.

In zsh and bash your terminal says so before the program runs, once per project and terminal (releases after 0.15.0):

```
$ node server.js
ocluso: started this way, node gets no keys: .env has references (ocluso://…) that only ocluso fills in. Type instead:
  ocluso run -- node server.js      To have plain `node` get them: ocluso shims add node
```

`npm install`, `node --version` and other commands that don't start your app get no hint. `npx` gets one without the second half: ocluso gives a linked `npx` no keys, because it runs packages from the internet. `export OCLUSO_NO_START_HINT=1` switches the hint off. A program started by an IDE's run button, a script or CI gets no hint: see [the README](../../README.md#keys-in-env-files) for the list.

## Installs get no keys

`npm install`, `npx`, `yarn add`, `pnpm add` and `bun install` run code from every dependency. Without a prefix they get none of your app's keys. If an install really needs one, say so: `ocluso run -t NAME -- npm install`.

## A private registry in .npmrc

```bash
ocluso convert .npmrc
```

The project's `.npmrc` keeps `${NPM_TOKEN}`:

```ini
//npm.pkg.github.com/:_authToken=${NPM_TOKEN}
@acme:registry=https://npm.pkg.github.com
```

`npm install` in that folder gets the registry's token and none of your app's keys; `npm run dev` gets it the other way round. Started without ocluso, the registry refuses you. Yarn 2+ works the same with `.yarnrc.yml`. pnpm ignores variables in a project's `.npmrc`, and a variable in `~/.npmrc` would be open to every project you download, so both are left alone.

Use a read-only token here: every package's install script runs while it is in the environment.

## npm's own login (publishing)

`npm login` writes a token into `~/.npmrc`. Move it:

```bash
ocluso logins move npm
npm publish
```

`npm publish`, `npm whoami` and the like get the token. An install gets none, because its scripts could read it. For private packages: `ocluso run -t NPM_LOGIN -- npm install`. pnpm, yarn and bun are signed out of that registry. In a project whose own `.npmrc` sets a token for registry.npmjs.org, or has a backslash in it, npm doesn't get yours by itself.

## Monorepos

```bash
ocluso shims add node
```

Each package gets the keys of its own `.env`, by the folder `node` runs in.

## Teammates

```bash
ocluso convert --example        # writes .env.example: names and references, no values
git add .env.example
```

A teammate types `ocluso` in the project, which makes the `.env` from it, shows every reference and asks; references that came with a repository do nothing before that. If a key is missing, `ocluso run` names it and doesn't start the command, and `ocluso add NAME` fills the gap. To get keys from your 1Password vault instead, see [1Password](1password.md). `ocluso project check` lists keys the code reads that nobody has written down, with file and line.

## AI calls that never see the key

For OpenAI and Anthropic SDKs in Node, a stand-in keeps the real key out of your process altogether:

```bash
ocluso edit OPENAI_API_KEY --stand-in
npm run dev
```

See [Python and AI SDKs](python-ai.md) for how that works; it is the same for Node.

## Check it works

```bash
ocluso convert --dry-run         # which keys the env files refer to, and which are still plain text
ocluso doctor
ocluso log --since 1h            # which keys `npm run dev` got, from which folder
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `convert` links npm (or pnpm, yarn, bun) in the project | every `npm run` script there gets the keys: `test` and `lint` too, which run third-party tools | `convert --no-shim`, then `ocluso run -- npm run dev` only where keys are needed |
| AI agents may use the project's keys through `npm run` | an agent can start the app with live keys, and the app can print them | `--no-agents` on live keys; test keys for development |
| The app gets the real key | your app, its dependencies and its logs hold it | `--stand-in` for OpenAI, Anthropic, Gemini and Groq keys |
| `logins move npm` keeps your publishing token | `npm publish` on this machine publishes as you | a granular token for one package, and two-factor publishing at npm |
| References that came with a repository do nothing before `ocluso trust` | the safe default | read the list before you approve it |

## What ocluso doesn't do

- Your app holds the real key while it runs, and can log it. Ocluso hides keys in terminal output, not in your app's log files.
- `NEXT_PUBLIC_` and `VITE_` variables are built into the browser bundle by design. Never put a secret there.
