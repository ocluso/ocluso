---
title: Terraform and OpenTofu with ocluso
description: Give Terraform and OpenTofu providers their keys without TF_VAR_, plain .tfvars or a token in ~/.terraform.d. GitHub, AWS, Google and Cloudflare providers, HCP Terraform and Scalr logins.
---

# Terraform and OpenTofu with ocluso

A provider needs a key, and the usual ways to give it one leave that key in a file, in your shell or in the plan. Ocluso hands it to `tofu` or `terraform` when they start, and to nothing else.

![tofu plan resolves to ocluso's shim, which reads the linked keys from the keychain and starts the real tofu with GITHUB_TOKEN for that run only. The key never goes into .tfvars, a plan or state, and the output reaches your terminal with the key hidden.](../../site/diagram-terraform.svg)

## At a glance

| | |
|---|---|
| Works with | `terraform`, `tofu`, `terragrunt`; any provider that reads its key from the environment; HCP Terraform, Terraform Enterprise, Scalr and other remote backends |
| What ocluso keeps | provider keys, and the login `terraform login` would write in plain text |
| What a command gets | the provider's own variable (`GITHUB_TOKEN`, `CLOUDFLARE_API_TOKEN`…) in its environment only, with the value hidden in its output |
| Set up in | 1 minute per provider |

## If you keep the default

Terraform gives you several easy places to put a key, and each keeps it longer than you think.

- **`terraform.tfvars` gets committed.** It is a plain file in the repository folder. One `git add .` and the key is in the history for good, also after you delete the line.
- **`TF_VAR_` ends up in plan files and state.** Variable values are saved in plan files, and in state as soon as a resource or output uses them. State lives in S3 or HCP Terraform, readable by everyone with access to it. `sensitive = true` only hides the value on screen.
- **`terraform login` keeps a long-lived token in plain text**, in `~/.terraform.d/credentials.tfrc.json`. It can usually start runs and read the state of every workspace you can.
- **Debug logs can contain keys.** With `TF_LOG=DEBUG`, providers may log request headers, and those logs get pasted into issues and chats.
- **Exported keys reach everything.** `export GITHUB_TOKEN=…` hands the token to every program in that shell, not just Terraform.

## Provider keys: link the key to tofu

Leave the provider block empty. Most providers read their key from the environment:

```hcl
provider "github" {}        # reads GITHUB_TOKEN
provider "cloudflare" {}    # reads CLOUDFLARE_API_TOKEN
```

```bash
ocluso add GITHUB_TOKEN --for tofu,terraform,terragrunt     # paste at the hidden prompt
ocluso add CLOUDFLARE_API_TOKEN --for tofu,terraform
```

Open a new terminal. From then on:

```bash
tofu plan
terraform apply
```

**What ocluso does.** `tofu` now resolves to a small shim in `~/.config/ocluso/shims`. The shim reads the key from your keychain, starts the real `tofu` with the key in its environment, and runs the output through a filter, so `TF_LOG=DEBUG` shows `[REDACTED:GITHUB_TOKEN]` instead of the token. Colours and the `apply` prompt behave as normal. `echo $GITHUB_TOKEN` in the same terminal prints nothing, because the key was never in your shell.

**Why not `TF_VAR_github_token`?** The provider reads `GITHUB_TOKEN` inside its own process, so the value never enters Terraform's graph, plan file or state. A variable does. Masking can clean what appears on screen, not a zipped plan or a remote state object.

## Several providers, several clouds

| Provider | Key | Set up |
|---|---|---|
| GitHub | `GITHUB_TOKEN` | `ocluso add GITHUB_TOKEN --for tofu,terraform` |
| Cloudflare | `CLOUDFLARE_API_TOKEN` | `ocluso add CLOUDFLARE_API_TOKEN --for tofu,terraform` |
| AWS | temporary credentials | `ocluso add aws-dev --aws-profile dev --for tofu,terraform` ([AWS guide](aws.md)) |
| Google Cloud | your gcloud sign-in, as a token for an hour | `ocluso add GOOGLE_OAUTH_ACCESS_TOKEN --from gcloud://active --for tofu,terraform` |
| Datadog | `DD_API_KEY` and `DD_APP_KEY` | `ocluso add DD_API_KEY --pair --for tofu,terraform`, which asks for both |
| Tailscale | an OAuth client: `TAILSCALE_OAUTH_CLIENT_ID` and `TAILSCALE_OAUTH_CLIENT_SECRET` | `ocluso add TAILSCALE_OAUTH_CLIENT_ID --pair --for tofu,terraform` ([Tailscale guide](tailscale.md)) |
| Azure | a service principal: `ARM_CLIENT_ID`, `ARM_CLIENT_SECRET` and `ARM_TENANT_ID` | `ocluso add ARM_CLIENT_ID --pair --for tofu,terraform`, which asks for all three ([Azure guide](azure.md)) |
| PagerDuty, others | their own variable | `ocluso add PAGERDUTY_TOKEN --for tofu,terraform` |
| GitLab | `GITLAB_TOKEN` | `ocluso add GITLAB_TOKEN --for tofu,terraform` |

For Google, ocluso asks `gcloud` for a fresh access token each time, so the Google provider never sees a service account key file.

Some providers take a key of two values, and one without the other is of no use. `--pair` asks for both and stores both or neither; in the app, paste one half into **Add Key** and it asks for the other. `ocluso check` then tries the two together. For a Tailscale OAuth client, add `--short-lived` and commands get a key that Tailscale ends after an hour, as `TAILSCALE_API_KEY`; the client's secret then asks for Touch ID once an hour.

An Azure service principal needs a third value, the tenant ID, and `--pair` asks for it too. `ARM_SUBSCRIPTION_ID` is no secret: leave it in the provider block or in your shell. If you sign in with `az login` instead, there is no secret to store, and nothing to set up here.

## One repository, declared in the repository

So that teammates know what a repository needs, commit a file with names only:

```bash
ocluso project init
```

That lists the keys your providers and scripts read, asks which you need, and suggests `tofu` and `terraform` as the commands that get them. To name them yourself: `ocluso project init GITHUB_TOKEN CLOUDFLARE_API_TOKEN --commands tofu,terraform`. The result:

```toml
# .ocluso.toml
tokens   = ["GITHUB_TOKEN", "CLOUDFLARE_API_TOKEN"]
commands = ["tofu", "terraform"]
```

A teammate who clones it types `ocluso` in that folder. It shows what the file asks for, asks whether to trust it, connects `tofu`, and takes the missing keys. Until then, `tofu plan` gets nothing the file declares and says why. `ocluso project check` lists what is missing on their machine.

## Variables of your own

Sometimes a module really needs a variable, such as a database password. Map the key to `TF_VAR_` for tofu only:

```bash
ocluso add DB_PASSWORD
ocluso map DB_PASSWORD TF_VAR_db_password --for tofu
```

Then **delete the line from `terraform.tfvars`**: a value in that file wins over `TF_VAR_`, so the old password would still be used. Mark the variable `ephemeral = true` where your provider supports it (Terraform 1.10 and later, current OpenTofu), because a normal variable can end up in state.

To move every secret out of a `.tfvars` file in one go:

```bash
ocluso convert terraform.tfvars     # shows the plan, asks once
tofu plan
```

Each value is stored, and the file keeps a comment where it was. `tofu` and `terraform` in that folder get `TF_VAR_name`. Started without ocluso, they ask for the value or stop. A variable stays where it is, with the reason, if it has a default or is set in another `.tfvars` file, because Terraform would quietly use the wrong value.

## HCP Terraform, Terraform Enterprise and Scalr

`terraform login` writes the token to `~/.terraform.d/credentials.tfrc.json`. Move it:

```bash
ocluso logins move terraform --dry-run
ocluso logins move terraform
```

**What ocluso does.** It stores the token and sets itself up as a [credentials helper](https://developer.hashicorp.com/terraform/internals/credentials-helpers) in a `.tfrc` file of its own, so your `.terraformrc` stays as it is. Terraform and OpenTofu ask it for the token of the host they are about to talk to, and get only that one. A new `terraform login` is kept in ocluso as well. `terraform logout` doesn't delete it; `ocluso logins drop terraform:HOST` does.

The `tfe` provider doesn't use the helper. Give it the token as a variable for one run:

```bash
ocluso run -e TFE_TOKEN=TERRAFORM_LOGIN_APP_TERRAFORM_IO -- terraform apply
```

If you already use another credentials helper, ocluso leaves Terraform alone, since two helpers are an error.

## Output that is data

On screen, a hidden key is fine. In a file it would break the file. So when `tofu output -json`, `tofu state pull` and similar commands get a key that came from a config file and their output goes to a pipe or file, ocluso doesn't run them and tells you how to save the output instead.

## AI agents

An agent can run `tofu plan` and see the masked output, without ever holding the key. To keep production out of its reach:

```bash
ocluso edit CLOUDFLARE_API_TOKEN --no-agents
```

## Check it works

```bash
TF_LOG=DEBUG tofu plan 2>&1 | grep REDACTED   # the key is used and hidden
ocluso log GITHUB_TOKEN --since 1d            # every use, with folder and command
ocluso where GITHUB_TOKEN                     # which repositories use it
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| A linked `tofu` gets the key for every subcommand: `plan`, `apply` and `destroy` alike | an AI agent that may run `tofu plan` may also run `tofu apply` | `--no-agents` on keys that can change production, or `--touch-id` so every run asks you |
| AI agents may use the key. Only one you type into `ocluso add` with PROD, LIVE, ADMIN or ROOT in its name asks for Touch ID by itself, and an agent can still use it once you approve | plans and applies run by an agent with real rights | as above, and `ocluso protect` for keys found by `ocluso` or `convert` |
| `ocluso map NAME TF_VAR_name` passes the key as a variable | Terraform can still write it to plan files and state | the provider's own variable; `ephemeral = true` on your variables |
| Output is masked on screen | a value a resource uses still lands in state | an encrypted backend with few readers |
| `logins move terraform` answers for each host with your own token | any configuration you apply uses that token, with all its rights | a team token with fewer rights |

## What ocluso doesn't do

- It can't keep a value out of state once a resource or output uses it. Only provider variables, `ephemeral` variables and write-only arguments do that.
- It doesn't encrypt state. Use a remote backend with few readers, or OpenTofu's [state encryption](https://opentofu.org/docs/language/state/encryption/).
- In CI, use the runner's OIDC login instead.
