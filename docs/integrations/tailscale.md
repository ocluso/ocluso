---
title: Tailscale API keys and OAuth clients with ocluso
description: Keep both halves of a Tailscale OAuth client together and behind Touch ID, and give Terraform and scripts an API key that Tailscale ends after an hour.
---

# Tailscale API keys and OAuth clients with ocluso

A Tailscale key can change who is on your network: devices, access rules and the keys that let new machines join. Ocluso keeps the two halves of an OAuth client together, and can give commands a key that Tailscale ends after an hour instead of the client's secret.

![When tofu starts, ocluso asks you for Touch ID once an hour, reads the OAuth client's two halves from the keychain and asks Tailscale for an access token that ends after an hour. The real tofu gets only that token, as TAILSCALE_API_KEY. The client's secret is never handed to the command.](../../site/diagram-tailscale.svg)

## At a glance

| | |
|---|---|
| Works with | the Terraform and OpenTofu Tailscale provider, scripts and curl against Tailscale's API |
| What ocluso keeps | an API key, or an OAuth client's ID and secret together |
| What a command gets | the key or the client; with `--short-lived`, an access token for an hour as `TAILSCALE_API_KEY` |
| Needs | ocluso (0.16) |
| Set up in | 2 minutes |

## If you keep the default

- **`TAILSCALE_OAUTH_CLIENT_SECRET` in your shell file** goes to every program you start, not just Terraform.
- **An OAuth client's secret doesn't end by itself.** A copy made today works until someone revokes the client.
- **An API key acts as the person who made it.**
- **Two values travel apart.** The client's ID and its secret end up in different notes and files, and one without the other is of no use.
- **Agents read files.** An AI agent that opens your shell file or a `.tfvars` sends the secret to the model provider.

## Set it up

An OAuth client, for Terraform:

```bash
ocluso add TAILSCALE_OAUTH_CLIENT_ID --pair --for tofu,terraform    # asks for both
tofu plan
```

**What ocluso does.** `--pair` asks for both halves and stores both or neither. In the app, paste one half into **Add Key** and it asks for the other. When `tofu` starts, the shim gives it `TAILSCALE_OAUTH_CLIENT_ID` and `TAILSCALE_OAUTH_CLIENT_SECRET` for that run. The names `TS_API_CLIENT_ID` and `TS_API_CLIENT_SECRET`, and `TS_OAUTH_CLIENT_ID` and `TS_OAUTH_CLIENT_SECRET`, work the same way.

An API key by itself:

```bash
ocluso add TAILSCALE_API_KEY --for tofu,terraform
```

## A key for an hour instead of the secret

```bash
ocluso edit TAILSCALE_OAUTH_CLIENT_SECRET --short-lived
```

`ocluso add` offers this when it gets both halves of a client, and `ocluso report` lists the clients you have that could do it.

**What ocluso does.** From then on, commands get an API access token as `TAILSCALE_API_KEY`, which the Terraform provider reads, in place of the client's ID and secret. Tailscale ends it after an hour.

- The client's secret asks for Touch ID: once an hour in each terminal or AI agent conversation, and again after the screen locks. Without that, any program running as you could have ocluso make new keys.
- One key is used again while it has more than 15 minutes left and the approval is open. `ocluso lock` ends both.
- Each key made is in the log, as `mint`, never with its value.
- If no key can be made, the command doesn't get the client's secret instead.

**What can't use it.** Tools that need the client itself, such as `get-authkey` or Tailscale's Kubernetes operator. Give them a client of their own.

## Kubernetes through Tailscale

`tailscale configure kubeconfig` writes a user called `tailscale-auth` into your kubeconfig. Its token is a stand-in (`unused`): Tailscale signs you in. `ocluso kube` knows that and doesn't list it as a login in plain text. See [Kubernetes](kubernetes.md).

## Check it works

```bash
ocluso check TAILSCALE_OAUTH_CLIENT_SECRET            # asks Tailscale for a token
ocluso log TAILSCALE_OAUTH_CLIENT_SECRET --since 1d   # each key made, as mint
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| A command gets the client's ID and secret | a copied secret works until the client is revoked | `--short-lived`: commands get a key for the hour |
| A key for the hour has every scope of the client | a command can do all the client can | make the client with only the scopes Terraform needs |
| Linked commands get the key in every folder | any repository's `tofu` uses it | link only what needs it; `ocluso use` per folder |
| AI agents may use the key | an agent's `tofu apply` changes your tailnet | `ocluso edit TAILSCALE_OAUTH_CLIENT_SECRET --no-agents` |
| A key for the hour is used again while the approval is open | during it, a program running as you can have keys made | `ocluso lock` when you are done |

## What ocluso doesn't do

- It can't give a key for the hour fewer scopes than the client has.
- It can't end a key for the hour early. It works anywhere until Tailscale ends it.
- `ocluso check` says whether a key or a client works, not whose it is, what it may do or when it ends.
- Tailscale has no way for ocluso to replace or revoke a key for you. After a break-in, revoke it in Tailscale's admin console.
- The `tailscale` program's own login on this computer is not a key ocluso handles.
