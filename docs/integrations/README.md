---
title: Integrations
description: Step-by-step guides to using ocluso with AWS, Terraform, GitHub, GitLab, Kubernetes, Docker, Node, Python and AI SDKs, AI coding agents, 1Password, Vault and cloud secret managers, deploy platforms and SSH keys.
---

# Integrations

How to set up ocluso with the tools you already use. Each guide says what goes wrong if you keep the tool's own default, what to run once, what changes day to day, what ocluso does underneath, which of ocluso's defaults to tighten, and where its protection ends. Each one stands on its own.

## How ocluso reaches a tool

Every guide uses one or more of these five ways: four hand a key to a command on your computer, the fifth keeps a copy elsewhere up to date. None of them puts the key in your shell, a file you edit, or an AI agent's conversation.

![The key stays in your keychain, 1Password or Vault. When a command starts, ocluso checks who asks and reads it, then hands it over in one of four ways: a shim, ocluso run, a helper the tool asks, or a reference in a file. Only that command gets the key, and its output reaches your screen or the agent's chat with the key hidden.](../../site/diagram-overview.svg)

| Way | How it works | Used for |
|---|---|---|
| A linked command | `ocluso add NAME --for tofu` puts a small shim first on your `PATH`. When you type `tofu`, the shim reads the key, starts the real `tofu` with it, and hides the key in the output | gh, glab, terraform, tofu, aws, vercel, wrangler, npm |
| `ocluso run` | `ocluso run -t NAME -- COMMAND` does the same for one command you name | Python scripts, curl, anything not linked |
| A helper the tool asks | the tool's own plug-in point: AWS `credential_process`, Docker `credHelpers`, Terraform credentials helpers, kubeconfig `exec`, git credential helpers, the SSH agent protocol | the AWS SDKs, registries, HCP Terraform, kubectl, ssh |
| A reference in a file | `.env`, `.tfvars`, `compose.yaml` or any config holds `ocluso://NAME` or `op://…`; ocluso fills it in when the program starts | Node and Python projects, Compose, Kubernetes manifests |
| A tracked copy | `ocluso send` puts a key where your machine can't reach (CI, a hosting platform) and replaces it when you rotate | GitHub Actions, GitLab CI, Vercel, Cloudflare, Kubernetes Secrets |

## Cloud and infrastructure

- [AWS CLI, SDKs and ~/.aws](aws.md): SSO profiles, keys in `~/.aws/credentials`, one-hour keys, several accounts.
- [Google Cloud, gcloud and GKE](google-cloud.md): your gcloud sign-in as a one-hour token instead of service account files, Secret Manager.
- [Azure, az and azurerm](azure.md): a service principal's three values kept together, your az sign-in as a token for scripts, Key Vault, what az keeps in plain text.
- [Terraform and OpenTofu](terraform.md): provider keys without `TF_VAR_`, `.tfvars`, HCP Terraform and Scalr logins.
- [Pulumi](pulumi.md): the access token and config passphrase out of `~/.pulumi` and your shell, short-lived cloud credentials.
- [kubectl, Helm and kubeconfig](kubernetes.md): logins out of `~/.kube/config`, agents out of production, Secrets without a file.
- [Docker, Compose and registries](docker.md): registry logins, Compose environment, builds that get no keys.
- [JFrog Artifactory](jfrog.md): an access token checked at your own address, tokens for an hour with only its user's permissions.
- [Tailscale](tailscale.md): an OAuth client's two halves kept together, API keys for an hour for Terraform.

## Code hosting

- [GitHub CLI, git and Actions](github.md): gh's login, one token per repository, Actions secrets that follow a rotation, GitHub App tokens.
- [GitLab and glab](gitlab.md): self-hosted servers, rotation that GitLab does itself, masked CI/CD variables.

## Building apps

- [Node.js, npm and .env files](node.md): `.env` as references, private registries, npm publish, monorepos.
- [Python and AI SDKs](python-ai.md): OpenAI, Anthropic, Gemini and Groq with a stand-in, company AI gateways, Hugging Face, PyPI.
- [Postgres, MySQL, Redis and MongoDB](databases.md): connection strings out of `.env` and `~/.pgpass`, Touch ID for production.
- [Stripe](stripe.md): live keys behind Touch ID and away from agents, the Stripe CLI, webhook secrets.
- [Vercel, Cloudflare, Netlify and others](deploy-platforms.md): send a key to a platform and keep every copy current.
- [Heroku, DigitalOcean and Render](heroku-digitalocean-render.md): their CLIs without a login file, one token each.

## AI agents

- [Claude Code, Codex, Cursor and others](ai-agents.md): what `ocluso setup` adds, the guard, the MCP server, keys in MCP settings, what an agent saw.
- [VS Code and JetBrains](ides.md): run and debug with keys, without putting them in `launch.json` or run configurations.

## Secret managers

- [1Password](1password.md): 1Password as ocluso's store, or `op://` references to a team vault.
- [Vault, AWS, Google, Azure, Doppler and others](secret-managers.md): leave keys where they are and read them with your own sign-in.

## Keys that are files

- [SSH keys, Apple .p8 keys and other key files](ssh-keys.md): ssh and git keep working, other tools get a temporary copy.

## Your shell and scripts

- [mise, asdf, nvm, pyenv, tfenv and direnv](version-managers.md): how the shims fit together, the `mise activate` trap, direnv and `.env`.
- [Shell scripts, curl, Make and cron](scripts-cron.md): API calls without the key in your history, scripts with only the keys they need, scheduled jobs.

## Your company's log tools

- [Splunk, Datadog, Grafana Loki, Elasticsearch and OpenTelemetry](log-tools.md): send ocluso's activity log off the laptop, and trace a leaked key back to who used it.

## Every service ocluso knows

Ocluso recognises a key of these services by its form or its usual name, and can ask the service about it. The list is what `ocluso providers` prints; [the README has it as a table](../../README.md#providers-and-checks), with what each mark depends on.

<!-- services -->

A `*` means not for every key, or that it needs more, such as the other half of a key of two parts. "Replaces it" is `ocluso rotate NAME --auto`, and "cancels it" is `ocluso hacked --cancel`. Keys that end by themselves come with ocluso (0.16), except for AWS; Kubernetes service accounts and your gcloud and az sign-ins can give them too.

A key of any other service works like the rest: ocluso stores it, hands it to commands and hides it in their output, and checks it with a command or an address of your own (`--check-cmd`, `--check-url`).
