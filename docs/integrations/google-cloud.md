---
title: Google Cloud, gcloud and GKE with ocluso
description: Give Terraform, scripts and tools a Google token that ends within an hour instead of a service account key file. Service account files kept encrypted, Secret Manager references, and what stays with gcloud.
---

# Google Cloud, gcloud and GKE with ocluso

Google Cloud's worst habit is the service account key: a JSON file that never expires and works from anywhere. Ocluso lets most tools use your own gcloud sign-in as a token for one hour instead, and keeps the key files you can't avoid encrypted.

![gcloud keeps and renews your sign-in. When tofu starts, ocluso asks gcloud for an access token, which Google makes for one hour, and gives it to that one command as GOOGLE_OAUTH_ACCESS_TOKEN. No key file is involved.](../../site/diagram-google-cloud.svg)

## At a glance

| | |
|---|---|
| Works with | the Terraform and OpenTofu Google provider, scripts that call Google's APIs, `gcloud`, `kubectl` on GKE, Secret Manager |
| What ocluso keeps | nothing for your gcloud sign-in, which gcloud keeps itself; service account files, encrypted; references to Secret Manager |
| What a command gets | an access token for one hour, or the path of a temporary copy of a key file |
| Set up in | 2 minutes |

## If you keep the default

Google's tools make long-lived keys easy to download and easy to forget.

- **Service account keys never expire.** A JSON key from the console works until someone deletes it, from any computer in the world. They sit in `~/Downloads`, in repositories and in backups.
- **They are often far too powerful.** A key made "to get it working" often has Editor or Owner on the whole project.
- **Application default credentials are a file.** `gcloud auth application-default login` writes a refresh token to `~/.config/gcloud/application_default_credentials.json`. Any program can read it and keep making tokens as you until you revoke it.
- **`GOOGLE_APPLICATION_CREDENTIALS` points at a plain file**, and every program you start with it set can read the key.
- **Agents read files.** An AI agent asked to "fix the Google auth error" will happily open the key file, and its contents go to the model provider.

## Option 1: your gcloud sign-in as a one-hour token (best)

```bash
gcloud auth login                     # as usual; gcloud keeps and renews this itself
ocluso add GOOGLE_OAUTH_ACCESS_TOKEN --from gcloud://active --for tofu,terraform
tofu plan
```

**What ocluso does.** When `tofu` starts, ocluso runs `gcloud auth print-access-token` with your own sign-in and gives the token to that one command as `GOOGLE_OAUTH_ACCESS_TOKEN`, which the Google provider reads. The token ends within an hour. Nothing is stored: the reference is all ocluso keeps, so a fresh token is made each time.

For another account than the active one: `--from gcloud://me@example.com`.

**Then remove the file the libraries read**, if only Terraform needed it:

```bash
gcloud auth application-default revoke
```

`ocluso logins` lists both gcloud files and says why it leaves gcloud's own login where it is: gcloud keeps and renews it itself, so a copy would stop working.

## Option 2: a service account key you can't avoid

Some tools insist on a key file. Keep it in ocluso instead of on disk:

```bash
ocluso keep ~/Downloads/acme-shop-3f2a1b.json --name GCP_DEPLOY
ocluso run -t GCP_DEPLOY -- python deploy.py
```

**What ocluso does.** It stores the file encrypted, reads it back, then deletes it. Ocluso recognises a service account file and passes it as `GOOGLE_APPLICATION_CREDENTIALS`, pointing at a temporary copy that only you can read and that is deleted when the command ends. Key files are off-limits to AI agents unless you say `--agents`.

## Secret Manager

Your app's own secrets can stay in Google Secret Manager:

```bash
ocluso add STRIPE_KEY --from 'gcp-sm://acme-shop/stripe-key'          # latest version
ocluso add DB_PASSWORD --from 'gcp-sm://acme-shop/db-password/7'      # a fixed version
ocluso run -t STRIPE_KEY -t DB_PASSWORD -- npm run dev
```

Ocluso keeps the reference and runs `gcloud secrets versions access` with your sign-in each time. See [secret managers](secret-managers.md).

Ocluso can also write there (0.16), which adds a new version: see [writing to a manager](secret-managers.md#writing-to-a-manager). That was tried with a stand-in for gcloud, not yet with a real account.

## GKE

A GKE kubeconfig signs in with `gke-gcloud-auth-plugin`, which uses your gcloud sign-in. That is already a command rather than a stored token, so `ocluso kube move` leaves it alone. To keep AI agents out of a production cluster, give them a separate, read-only login; see [Kubernetes](kubernetes.md).

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| The token is made with your own sign-in, with all your rights | a command can do anything you can in every project | a gcloud configuration with a less powerful account for everyday work |
| AI agents may use the `gcloud://` token | an agent's `tofu apply` runs with your rights | `--no-agents`, and a service account with few rights for agents |
| Linked commands get the token in every folder | any repository's `tofu` uses your account | link only what needs it; `ocluso use` per folder |
| A kept key file is handed out as a temporary copy | other programs of yours can read it while the command runs | replace key files with Option 1 where the tool allows it |
| gcloud's own login stays in `~/.config/gcloud` | any program can still use gcloud as you | `gcloud auth revoke` on machines you don't use for Google Cloud |

## Check it works

```bash
ocluso check GOOGLE_OAUTH_ACCESS_TOKEN      # asks gcloud for a token now
ocluso logins                               # gcloud files still on disk
ocluso log --since 1h
```

## What ocluso doesn't do

- It can't take over gcloud's own login. Programs that read `~/.config/gcloud` themselves still get it.
- Google's client libraries for Python, Node and Go don't read `GOOGLE_OAUTH_ACCESS_TOKEN`. For them, use a kept key file or their own sign-in.
- In CI, use [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation) so no key exists at all.
