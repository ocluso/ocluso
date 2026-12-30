---
title: Vault, AWS, Google, Azure, Doppler and other secret managers with ocluso
description: Keep keys in HashiCorp Vault, AWS Secrets Manager, Google Secret Manager, Azure Key Vault, Doppler, Infisical, Bitwarden and others, and let local commands read them with your own sign-in. Nothing copied, nothing cached.
---

# Vault, AWS, Google, Azure, Doppler and other secret managers with ocluso

If your company already keeps a key in a secret manager, the worst thing a developer can do is copy it into a `.env` file. With ocluso they don't have to: ocluso keeps only the key's address and asks the manager each time a command needs it.

![Ocluso keeps only the address of a key. When a command needs it, ocluso runs the manager's own CLI with your own sign-in, which reads the secret from Vault, AWS, Google or Azure, and the command gets the current value for that run.](../../site/diagram-secret-managers.svg)

## At a glance

| | |
|---|---|
| Works with | HashiCorp Vault, OpenBao, AWS Secrets Manager, AWS Parameter Store, Google Secret Manager, Azure Key Vault, Doppler, Infisical, Bitwarden, Keeper, Proton Pass, Dashlane, LastPass ([1Password](1password.md) has its own guide) |
| What ocluso keeps | the reference, such as `vault://secret/shop#stripe` |
| What a command gets | the current value, read with the manager's own CLI and your own sign-in |
| Set up in | 1 minute per key, once you are signed in to the manager |

## If you keep the default

The manager keeps the key safe. The danger is in what developers do to use it on their own machine.

- **The value gets copied out.** `vault kv get` into `.env`, or a Secrets Manager value pasted into a shell export, makes a copy that never rotates with the original.
- **Your session is a plain file.** `~/.vault-token` holds your Vault token, often valid for days, and `gcloud auth application-default login` writes a refresh token that keeps working until revoked. Any program can read them, and they open more than one secret.
- **Developer sessions are broad.** The policy a developer signs in with often reads production paths too.
- **Rotation misses copies.** When the platform team rotates a secret, every local copy keeps the old value, or the old value stays alive because nobody dares to revoke it.

## How it works

```bash
ocluso sources       # the managers, whether their CLI is installed, and an example each
```

```bash
ocluso add STRIPE_KEY --from 'vault://secret/shop#stripe' --for node
npm run dev
```

When `npm run dev` starts, ocluso runs `vault kv get` with your Vault token, takes the value, gives it to that one command and hides it in the output. Nothing is written to disk or cached between runs, so when someone rotates the key in Vault, your next command gets the new one.

**Ocluso never signs you in.** If your session has run out, `ocluso run` stops before the command starts and says what to type (`vault login`, `aws sso login`, `gcloud auth login`…). A linked command stops too, unless you said that its key is optional (`ocluso shims optional COMMAND`). A manager that doesn't answer is stopped after 30 seconds.

## References for each manager

| Manager | Reference | Read with |
|---|---|---|
| HashiCorp Vault, OpenBao | `vault://mount/path#field` (KV v1 and v2) | `vault kv get`, `bao kv get` |
| AWS Secrets Manager | `aws-sm://name-or-arn#field?region=…&profile=…` | `aws secretsmanager get-secret-value` |
| AWS Parameter Store | `aws-ssm://path/name?region=…&profile=…` | `aws ssm get-parameter` |
| Google Secret Manager | `gcp-sm://project/secret[/version]` | `gcloud secrets versions access` |
| Azure Key Vault | `azure-kv://vault/secret[/version]` | `az keyvault secret show` |
| Doppler | `doppler://project/config/NAME` | `doppler secrets get` |
| Infisical | `infisical://project-id/env/[folder/]NAME` | `infisical` |
| Bitwarden | `bw://item/field` | `bw get item` |
| Keeper | `keeper://RECORD-UID/field/NAME` | `ksm secret notation` |
| Proton Pass | `pass://SHARE-ID/ITEM-ID/field` | `pass-cli item view` |
| Dashlane | `dl://ITEM-ID/field` | `dcli read` |
| LastPass | `lastpass://ENTRY-ID/field` | `lpass show` |

Keep the reference in single quotes. `#field` picks one field of a JSON secret (AWS, Google, Azure). For AWS, add `profile=` so the same account is always used.

## Examples

```bash
# Vault: a KV v2 secret with several fields
ocluso add DB_PASSWORD --from 'vault://secret/shop/postgres#password'

# AWS Secrets Manager, one field of a JSON secret
ocluso add STRIPE_KEY --from 'aws-sm://prod/shop#stripe_key?region=eu-west-1&profile=dev'

# Google Secret Manager, latest version
ocluso add SENDGRID_KEY --from 'gcp-sm://acme-shop/sendgrid-key'

# Azure Key Vault
ocluso add MAPS_KEY --from 'azure-kv://acme-kv/maps-key'

# Doppler: the dev config of the backend project
ocluso add OPENAI_API_KEY --from 'doppler://backend/dev/OPENAI_API_KEY'
```

To move a key you already stored into a manager's keeping: `ocluso edit NAME --from 'REF'`. To take one into the keychain after all: `ocluso migrate --to keychain NAME`.

## Your sign-in to the manager

Sign in to the manager the way you always do (`vault login`, `aws sso login`, `doppler login`). Ocluso runs the manager's CLI in your home folder with its own settings and session, and gives it none of your other keys. So keep that session where the CLI expects it, not in ocluso: a `VAULT_TOKEN` stored in ocluso would not reach the `vault` that reads your references.

## A project that says where its keys are

Commit the addresses, not the values:

```toml
# .ocluso.toml
[from]
DB_PASSWORD = "vault://secret/shop/postgres#password"
STRIPE_KEY  = "aws-sm://dev/shop#stripe_key?region=eu-west-1"
```

A teammate types `ocluso` in the project, which shows every address in full and asks with no as the default. After that, `ocluso run -- npm run dev` reads each key with their own sign-in. Someone without access to that path in Vault simply doesn't get it. If a later commit changes an address, nothing is read until they approve the new one.

## Rotation

Change the key in the manager as usual, then:

```bash
ocluso rotate STRIPE_KEY --check     # reads the new value and asks the provider whether it works
```

Ocluso records the rotation date, so `ocluso list` stops warning.

## Writing to a manager

In Vault and OpenBao, AWS Secrets Manager and Parameter Store, Google Secret Manager, Azure Key Vault, Doppler and Infisical, ocluso can also write. The value goes to the manager's own tool on its standard input, never as an argument, and is read back afterwards. Only a person can do this: an AI agent is refused. The other managers are only read.

```bash
ocluso rotate GITHUB_TOKEN                             # the new value goes to the manager
ocluso backend set 'vault://secret/team'               # new keys are kept there
ocluso add STRIPE_KEY --store 'aws-sm://team/prod?region=eu-west-1'
ocluso migrate --to 'vault://secret/team' NPM_TOKEN    # move one that ocluso has
ocluso convert --vault 'vault://secret/team'           # find this project's keys
```

A **place** is where several keys are kept, written like a reference without the key's name. `ocluso sources` shows one for each manager:

| Manager | Place | A key called `NAME` is kept at |
|---|---|---|
| HashiCorp Vault, OpenBao | `vault://mount/folder` | `vault://mount/folder/NAME#value` |
| AWS Secrets Manager | `aws-sm://prefix?region=…&profile=…` | `aws-sm://prefix/NAME?…` |
| AWS Parameter Store | `aws-ssm://path?region=…&profile=…` | `aws-ssm://path/NAME?…`, as a SecureString |
| Google Secret Manager | `gcp-sm://project` | `gcp-sm://project/NAME`, replicated automatically |
| Azure Key Vault | `azure-kv://vault` | `azure-kv://vault/NAME`, with `_` and `.` as `-` |
| Doppler | `doppler://project/config` | `doppler://project/config/NAME` |
| Infisical | `infisical://project-id/env[/folder]` | `infisical://project-id/env[/folder]/NAME`, shared |

- **`rotate`** asks before it writes, because everyone who reads that secret gets the new value. Only what the reference names changes: the other fields of a Vault secret or a JSON secret stay. A secret that is gone is not made again.
- **New keys.** After `backend set PLACE`, `ocluso add NAME` writes the key there once and keeps the reference. Everyone who can read the place can read those keys, so choose one that is meant for them. What is there already is never overwritten. Program logins, key files, keys behind Touch ID and a key an AI agent adds stay on this computer. `ocluso backend set keychain` stops it.
- **`migrate --to PLACE NAME…`** moves the keys you name there, checks them, then removes the copy here. It never moves all keys at once.
- **`convert --vault PLACE`** lists what is kept there and matches it to the project's variables by name.

For each manager:

- **Vault:** changing one field needs KV version 2. On version 1 ocluso says so and changes nothing.
- **AWS:** changing one field of a JSON secret reads the secret and writes it back, so a change a teammate makes to another field in that same second is lost. A parameter keeps its type.
- **Google and Azure:** a reference that names a version can't be written to. Azure makes a new version, with the content type and tags of the one before.
- **Infisical:** written with your own `infisical login` only.

**Tried for real:** HashiCorp Vault 2.2.3 as a local dev server, with KV version 2 and version 1, and AWS Secrets Manager and Parameter Store in a real account. Google, Azure, Doppler and Infisical were built from each tool's documentation and tried with stand-in tools, not yet with real accounts. OpenBao's `bao` was not tried.

## A Vault token of its own for each command

This is about a Vault token your commands use, not the session that reads your references. A Vault token in ocluso (`VAULT_TOKEN`, `hvs.`) can give each command a token of its own, made from it, that ends within the hour:

```bash
ocluso edit VAULT_TOKEN --short-lived --api-url https://vault.example:8200
```

With `$VAULT_ADDR` set, `--api-url` can be left out.

- The command's token is revoked as soon as the command ends, when ocluso waits for it, as `ocluso run` does. Otherwise it ends after the hour. Vault revokes what was read with a token along with it, so credentials from `vault read database/creds/…` end with the command too.
- The token in ocluso asks for Touch ID once an hour in each terminal or AI agent conversation, and is sent only to the address it was set up with, never to the `$VAULT_ADDR` that a command finds.
- Its policies need `update` on `auth/token/create`, and the command's token `update` on `auth/token/revoke-self`. Turning it on makes one token and revokes it, to see that both work. A batch token (`hvb.`) can't make tokens.

## Google Cloud sign-in as a short-lived token

Not a secret manager, but the same idea: instead of a service account key file, give tools your gcloud sign-in as a token for one hour.

```bash
ocluso add GOOGLE_OAUTH_ACCESS_TOKEN --from gcloud://active --for tofu,terraform
```

## Notes on some managers

- **Keeper** needs its Secrets Manager CLI (`ksm`, not Commander) with a profile made once by `ksm profile init`.
- **Proton Pass** needs `pass-cli login`.
- **Dashlane** keeps its master password in the OS keychain. If `dcli` asks for it, run any `dcli` command in a terminal once, then try again.
- **LastPass** needs `lpass login` and its agent running (`LPASS_AGENT_TIMEOUT=0` keeps it).
- **KeePassXC** isn't supported: its CLI asks for the database password on every call, and ocluso never keeps or asks for that password itself.

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| ocluso reads with your own session, with all its rights | a command can read any path your session can, if a reference points there | narrow developer policies at the manager |
| AI agents may use keys read from a manager | an agent's command makes ocluso read the secret for it | `--no-agents` |
| Keys kept in a manager can't be put behind Touch ID by ocluso | reads don't ask you | short sessions at the manager; `--no-agents` |
| The manager's own session files stay where they are | `~/.vault-token` and the like are still plain text | short token lifetimes; `vault token revoke -self` when you are done |

## What ocluso doesn't do

- It doesn't manage the secret manager: access policies, audit and rotation stay there.
- Background work (the app's checks, cron, `seen`) doesn't read these keys, so nothing prompts you unexpectedly. Run `ocluso check` in a terminal to check them.
- For servers and clusters, read the manager directly (Vault Agent, External Secrets). Ocluso is for developers' machines.
