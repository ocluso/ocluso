---
title: Azure, az and Terraform's azurerm with ocluso
description: Keep a service principal's client secret out of your shell and out of az's plain-text file, give scripts an Azure token that ends within the hour, and read Key Vault with your own sign-in.
---

# Azure, az and Terraform's azurerm with ocluso

Azure's own tools keep what signs you in as plain text: `az login` writes your sign-ins, and any service principal's secret, to files in `~/.azure`. Ocluso keeps a service principal's three values together in your keychain, gives scripts a token that ends within the hour, and shows you which of az's files it has to leave alone.

![az keeps and renews your sign-in. When a script starts, ocluso asks az for an access token, which Microsoft makes for at most an hour, and gives it to that one command as AZURE_ACCESS_TOKEN. No client secret is involved.](../../site/diagram-azure.svg)

## At a glance

| | |
|---|---|
| Works with | the Terraform and OpenTofu azurerm provider, Azure's SDKs, scripts and REST calls, `az`, `kubectl` on AKS, Key Vault |
| What ocluso keeps | a service principal's client ID, secret and tenant ID; references to Key Vault; nothing for your az sign-in, which az keeps itself |
| What a command gets | the three values of a service principal, or an access token for at most 60 minutes |
| Needs | ocluso (0.16) |
| Set up in | 3 minutes |

## If you keep the default

- **`az login` writes your sign-ins to a plain file.** `~/.azure/msal_token_cache.json` holds what az needs to keep signing in as you. On a Mac and on Linux it is plain text, and any program can read it.
- **A service principal's secret is in a file too.** After `az login --service-principal`, the secret is in `~/.azure/service_principal_entries.json`, and az reads it from there each time.
- **`ARM_CLIENT_SECRET` in your shell file** goes to every program you start, not just Terraform.
- **A client secret works from anywhere** until its end date, or until someone deletes it.
- **Three values travel apart.** The client ID, the secret and the tenant ID end up in different notes and files, and one without the others is of no use.
- **Agents read files.** An AI agent asked to "fix the Azure auth error" opens `~/.azure`, and what it reads goes to the model provider.

## Pick the path that fits

| You have | Run | Commands get |
|---|---|---|
| Terraform or OpenTofu, and you sign in with `az login` | nothing: azurerm uses az's sign-in itself | no secret from ocluso |
| A service principal with a secret | `ocluso add ARM_CLIENT_ID --pair --for tofu,terraform` | its three values, for that run |
| A script or curl that calls Azure's REST APIs | `ocluso add AZURE_ACCESS_TOKEN --from azure://arm` | a token for at most 60 minutes |
| App secrets in Key Vault | `ocluso add NAME --from 'azure-kv://VAULT/SECRET'` | the secret, read with your own az sign-in |

## A service principal: three values, kept together

```bash
ocluso add ARM_CLIENT_ID --pair --for tofu,terraform     # asks for all three
tofu plan
```

**What ocluso does.** `--pair` asks for all three values and stores all of them or none. In the app, paste one into **Add Key** and it asks for the others. When `tofu` starts, the shim gives it `ARM_CLIENT_ID`, `ARM_CLIENT_SECRET` and `ARM_TENANT_ID` for that run. `ARM_SUBSCRIPTION_ID` is no secret: leave it in the provider block or in your shell.

Azure's SDKs read the same three values under other names:

```bash
ocluso add AZURE_CLIENT_ID --pair
ocluso run -t AZURE_CLIENT_ID -t AZURE_CLIENT_SECRET -t AZURE_TENANT_ID \
  -- python deploy.py
```

A second service principal gets a suffix, and its parts stay together: `AZURE_CLIENT_ID_CI` goes with `AZURE_CLIENT_SECRET_CI` and `AZURE_TENANT_ID_CI`.

**Then take the secret out of az's file**, if az had it:

```bash
az logout --username APP_ID
```

## Your az sign-in as a token for scripts

```bash
az login                                              # as usual
ocluso add AZURE_ACCESS_TOKEN --from azure://arm
ocluso run -t AZURE_ACCESS_TOKEN -- sh -c \
  'curl -s -H "Authorization: Bearer $AZURE_ACCESS_TOKEN" \
     "https://management.azure.com/subscriptions?api-version=2022-12-01"'
```

**What ocluso does.** When the command starts, ocluso runs `az account get-access-token` with your own sign-in and gives the token to that one command. Microsoft ends it after at most 60 minutes. Nothing is stored: the reference is all ocluso keeps, so a fresh token is made each time.

The word after `azure://` says what the token is for:

| Reference | A token for |
|---|---|
| `azure://arm` | Azure Resource Manager |
| `azure://graph` | Microsoft Graph |
| `azure://storage`, `azure://keyvault`, `azure://sql`, `azure://devops` | those services |
| `azure://batch`, `azure://data-lake`, `azure://media`, `azure://oss-rdbms` | those services |
| `azure://management.azure.com` | any host, for its `.default` scope |

Add `?tenant=…` or `?subscription=…` for another tenant or subscription than az's current one.

**Only scripts and REST calls can use it.** Terraform's azurerm provider and az itself take no access token. They sign in themselves, azurerm through az with `ARM_USE_CLI`.

## Key Vault

Your app's own secrets can stay in Azure Key Vault:

```bash
ocluso add STRIPE_KEY --from 'azure-kv://shop-vault/stripe-key'
ocluso run -t STRIPE_KEY -- npm run dev
```

Ocluso keeps the reference and runs `az keyvault secret show` with your sign-in each time. It can also write there (0.16): `ocluso rotate STRIPE_KEY` puts the new value in the vault as a new version, after asking. See [secret managers](secret-managers.md#writing-to-a-manager).

## What az keeps itself

Some of az's files can't be moved without breaking az. `ocluso logins` and `ocluso report` show them, with the reason:

| File | Why it stays | Better |
|---|---|---|
| `~/.azure/msal_token_cache.json`, your sign-ins | az renews them and writes them back | on a Mac with Company Portal: `az config set core.enable_broker_on_mac=true` (az 2.91 or later, a preview), `az account clear`, then `az login`, and the broker keeps them. Otherwise `az logout` where you don't need it |
| `~/.azure/service_principal_entries.json` | az reads the secret from the file itself, and can't ask another program | `az logout --username APP_ID`, and give Terraform and the SDKs the secret from ocluso, as above |
| `~/.azure/accessTokens.json` | left over from az before 2.30, which no newer az reads | delete it |

AI agents that use ocluso's guard are stopped from reading these files.

## AKS

What `az aks get-credentials` writes depends on the cluster. With Entra sign-in it is a command, `kubelogin`, and there is no key to move. Without it, the kubeconfig holds a certificate and a token with full rights over the cluster, and `ocluso kube move` takes both. See [Kubernetes](kubernetes.md#aks).

## Check it works

```bash
ocluso check ARM_CLIENT_SECRET          # asks Microsoft for a token
ocluso check AZURE_ACCESS_TOKEN         # asks az for a token now
ocluso logins                           # az's files still on disk
ocluso log --since 1h
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| Linked commands get the service principal in every folder | any repository's `tofu` uses it | link only what needs it; `ocluso use` per folder |
| AI agents may use the service principal | an agent's `tofu apply` runs with its rights | `ocluso edit ARM_CLIENT_SECRET --no-agents`, and a principal with few rights for agents |
| The `azure://` token is made with your own sign-in | a script can do anything you can | sign in to az with a less powerful account for everyday work |
| A command gets the client secret itself | a copied secret works from anywhere until its end date | a short end date in Entra, and `ocluso rotate` when you replace it |
| az's own sign-in stays in `~/.azure`, in plain text | any program can use az as you, or copy the file | the broker, on a Mac with Company Portal; `az logout` on machines you don't use for Azure |

## What ocluso doesn't do

- It can't take over az's own sign-in, and it can't give az or azurerm an access token.
- It makes no short-lived key from a service principal's secret: a command that needs the principal gets the secret.
- `ocluso check` says whether a service principal works, not what it may do or when its secret ends. Look those up in Entra.
- In CI, use [workload identity federation](https://learn.microsoft.com/entra/workload-id/workload-identity-federation) so no secret exists at all.
