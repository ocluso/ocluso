---
title: AWS CLI, SDKs and ~/.aws with ocluso
description: Use ocluso with the AWS CLI, the SDKs, Terraform and EKS. SSO profiles, keys in ~/.aws/credentials, one-hour keys and several accounts, without a long-lived key in a file.
---

# AWS CLI, SDKs and ~/.aws with ocluso

AWS keys are the ones attackers look for first, and `~/.aws/credentials` is the first place they look. Ocluso takes the key out of that file and gives every AWS tool a key that ends within an hour.

![An AWS tool needs credentials, finds credential_process in ~/.aws/credentials and runs ocluso, which reads the long-lived key from the keychain, asks AWS STS for a key that ends within an hour, and hands only that back.](../../site/diagram-aws.svg)

## At a glance

| | |
|---|---|
| Works with | `aws`, every AWS SDK (boto3, JavaScript, Go, Java), the Terraform and OpenTofu AWS provider, CDK, SAM, `kubectl` on EKS |
| What ocluso keeps | nothing at all for an SSO profile, or your access key pair in the keychain |
| What a command gets | temporary credentials that end within an hour |
| Set up in | 2 minutes |

## If you keep the default

`aws configure` writes your access key to `~/.aws/credentials`, and an IAM user's key never expires.

- **Any program can read the file.** It is plain text, protected only by file permissions that every program running as you passes. A malicious package's install script, a compromised editor extension, or an AI agent asked to "check the AWS setup" can read both halves and send them anywhere.
- **The key lasts until someone deletes it.** A key copied today still works next year, from any computer in the world.
- **It is usually too powerful.** Keys made for a quick test often carry `AdministratorAccess`. Whoever has one can create users, run machines on your bill, or delete backups.
- **Exports win over your profile.** With `AWS_ACCESS_KEY_ID` exported in `~/.zshrc`, every program you start gets it, it sits in your shell history, and the SDKs use it ahead of the profile you meant, so a command meant for `dev` quietly runs in another account.
- **Copies spread.** `.env` files, notebooks and backups (Time Machine, iCloud Drive) keep old copies you won't find when it is time to rotate.

## Pick the path that fits

| You have | Run | Commands get |
|---|---|---|
| SSO (IAM Identity Center) or role profiles in `~/.aws/config` | `ocluso add NAME --aws-profile PROFILE` | temporary credentials from the AWS CLI each time. Nothing is stored |
| Access keys in `~/.aws/credentials` | `ocluso logins move aws` | a key for one hour, made from the stored one. Every SDK, no prefix |
| Access keys exported in a shell file or `.env` | `ocluso`, or `ocluso add` with `--short-lived` | a key for one hour |
| App secrets in Secrets Manager or Parameter Store | `ocluso add NAME --from 'aws-sm://…'` | the secret, read with your own AWS login |

## SSO and role profiles (best)

If you sign in with IAM Identity Center, there is no long-lived key at all. Keep your profile as AWS documents it:

```ini
# ~/.aws/config
[profile dev]
sso_session    = acme
sso_account_id = 111122223333
sso_role_name  = Developer
region         = eu-west-1

[sso-session acme]
sso_start_url = https://acme.awsapps.com/start
sso_region    = eu-west-1
```

Then link the profile to the commands that need it:

```bash
ocluso aws-profiles                                     # the profiles ocluso sees
ocluso add aws-dev --aws-profile dev --for aws,tofu,terraform
ocluso login aws-dev                                    # sign in when the SSO session has run out
```

Every day you type the command as before:

```bash
aws s3 ls
tofu plan
```

**What ocluso does.** When `aws` or `tofu` starts, the shim asks the AWS CLI for the profile's temporary credentials and passes them to that one command as `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`. It unsets `AWS_PROFILE`, so the command can't wander to another profile, and sets `AWS_REGION` from the profile if you haven't set one. Ocluso stores only the profile's name. Role profiles (`role_arn` with `source_profile`) and profiles with a `credential_process` work the same way.

**Programs that aren't linked**, such as a Python script, get the profile with a prefix:

```bash
ocluso run -t aws-dev -- python sync.py
```

## Keys in ~/.aws/credentials

If you have access keys (an IAM user), let ocluso take them over:

```bash
ocluso logins                     # which profiles hold a plain key
ocluso logins move aws --dry-run  # what would change
ocluso logins move aws            # asks first
```

Afterwards the file holds no key:

```ini
# ~/.aws/credentials
[default]
credential_process = /opt/homebrew/bin/ocluso aws-login default
```

The path is written in full on purpose. AWS tools started outside your terminal, such as an editor or a scheduled job, don't have Homebrew's folder on their `PATH`, and a full path can't be answered by another program that calls itself `ocluso`. It is the path that stays the same when ocluso is upgraded. On an Intel Mac or on Linux it is a different one.

**What ocluso does.** It first checks that the key can make temporary keys, then stores both halves in your keychain and only then replaces the two lines. [`credential_process`](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html) is AWS's own way to get a key from a program: the CLI and every SDK run it when they need credentials. Ocluso answers with a temporary key for one hour and writes a line to its audit log. It answers AWS tools only, never a person typing `ocluso aws-login` in a terminal.

**What changes for you.** Temporary keys can't call IAM, and regions you have to switch on first may refuse them. For those, use the stored key itself, under the names `ocluso logins` shows:

```bash
ocluso run -t AWS_ACCESS_KEY_ID -t AWS_SECRET_ACCESS_KEY -- aws iam list-users
```

**Left alone, with the reason:** temporary keys (they end by themselves), keys AWS refuses, profiles that already have a `credential_process`, and profiles ocluso can't read with certainty.

**Undo:** `ocluso logins restore aws` writes every key back, or `ocluso logins restore aws:PROFILE` one profile.

**Other files in ~/.aws.** `ocluso report` looks at every small file there, not only `credentials`: copies such as a bare file that holds only a secret key, and the temporary keys and SSO sign-ins the AWS CLI caches there. It names the profiles, lists temporary keys apart (they end by themselves, so they are not in its total), and says when other users of the computer can read a file, with the `chmod` that stops it. `logins move` takes over profiles in `credentials` only; for a copy that nothing uses, delete the file.

**Old keys.** `ocluso logins check aws` asks AWS about each key in `~/.aws/credentials` with
[`sts:GetCallerIdentity`](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html), and only when you run
it. Each profile's key works, is dead (AWS has no record of it, or a temporary key's time is up), is refused for another reason,
or couldn't be checked: no network, or a profile in AWS China or GovCloud, which ocluso doesn't ask. A key is only called dead or refused
when AWS said so. At a terminal it then offers to delete those profiles; `--delete` does it without asking. A copy of the file is kept
first, with every key blanked out, and the command says where. Settings for the profile in `~/.aws/config` stay.

## Keys exported in your shell or a .env file

The quickest way is to let ocluso find them:

```bash
cd ~ && ocluso            # shows the plan, asks once
```

Or by hand, from a terminal where the variables are still set:

```bash
ocluso add AWS_ACCESS_KEY_ID --from-env --for aws,tofu
ocluso add AWS_SECRET_ACCESS_KEY --from-env --for aws,tofu
ocluso edit AWS_SECRET_ACCESS_KEY --short-lived    # covers both halves
ocluso cleanup                                     # remove the export lines and history entries
```

With `--short-lived`, a command gets a key for one hour and never the stored one. If no temporary key can be made, the command doesn't get the real key instead.

## A new key from the AWS console

A key you have just made is two values, and only both are of any use. Store them in one step:

```bash
ocluso add AWS_ACCESS_KEY_ID --pair --short-lived --for aws,tofu
```

It asks for the access key ID, then for the secret, and stores both or neither. The secret gets the name that goes with the ID's: `AWS_ACCESS_KEY_ID_WORK` goes with `AWS_SECRET_ACCESS_KEY_WORK`. In the app, paste the ID into **Add Key** and it asks for the secret too. If the console's "Download .csv file" is still in Downloads, `ocluso keep` takes both halves from it.

## Several AWS accounts

Store each account as its own profile key:

```bash
ocluso add aws-dev    --aws-profile dev    --for aws,tofu
ocluso add aws-client --aws-profile client
cd ~/work/client && ocluso use aws-dev=aws-client   # in this folder only
```

In `~/work/client` and its subfolders, everything that would get `aws-dev` gets the client's account. If that login doesn't work, the command doesn't run, so your own account never steps in by accident.

## Production accounts and AI agents

```bash
ocluso add aws-prod --aws-profile prod --no-agents
```

`--no-agents` keeps the key away from Claude Code, Codex, Cursor and every other agent ocluso recognises. They get a message to ask you instead. Give agents a read-only role of their own rather than your admin one.

## App secrets in Secrets Manager and Parameter Store

Your app's database password or Stripe key may already live in AWS. Leave it there:

```bash
ocluso add STRIPE_KEY --from 'aws-sm://prod/stripe#api_key?region=eu-west-1&profile=dev'
ocluso add DB_URL     --from 'aws-ssm://myapp/dev/db-url?region=eu-west-1&profile=dev'
ocluso run -t STRIPE_KEY -t DB_URL -- npm run dev
```

Ocluso keeps only the reference and runs `aws secretsmanager get-secret-value` or `aws ssm get-parameter` with your own login each time. `#field` picks one field of a JSON secret, and a Parameter Store name gets its leading `/` by itself. Add `profile=` so the same account is always used.

Ocluso can also write there (0.16): `ocluso rotate STRIPE_KEY` puts the new value in the secret, after asking, and leaves a JSON secret's other fields as they are. See [writing to a manager](secret-managers.md#writing-to-a-manager).

## EKS

The `aws eks get-token` line in your kubeconfig needs AWS credentials. Link kubectl to the profile key:

```bash
ocluso edit aws-dev --for aws,tofu,kubectl,helm
kubectl get pods
```

More in [Kubernetes and Helm](kubernetes.md).

## After a break-in

```bash
ocluso hacked --cancel --dry-run
ocluso hacked --cancel
```

AWS is one of the providers where ocluso can switch a key off by itself. At AWS it is deactivated, not deleted, so you can switch it on again; the key needs the right `iam:UpdateAccessKey`. Ocluso then checks that AWS really refuses it.

## Check it works

```bash
aws sts get-caller-identity        # through the shim
ocluso log --since 1h              # who used which AWS key, from which folder
ocluso doctor                      # PATH, shims, keychain, plain copies left over
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `ocluso add` with access keys passes the stored, long-lived key to the command | the command, or anything it starts, can keep a key that never ends | `--short-lived`, or `ocluso logins move aws`, which gives one-hour keys |
| AI agents may use an AWS key or profile. A profile you add yourself with PROD, LIVE, ADMIN or ROOT in its name is kept from them by itself; such an access key asks for Touch ID instead, which an agent gets past once you approve | an agent can run `aws` with all the rights of that key or role | `--no-agents` on anything that can change production; `ocluso protect` for keys that came in another way; a read-only role for agents |
| A linked command gets the key in every folder | a script in a cloned repository that calls `aws` uses your account | link only the commands you use; `ocluso use` for a client's folder |
| The profile's role decides what a command may do | ocluso doesn't narrow the role | a role per job, with the least rights |
| A temporary key lasts an hour | a copy taken while a command runs works until it ends | shorter SSO sessions at AWS |

## What ocluso doesn't do

- It can't stop a program from using the key while that program runs. A temporary key limits how long a stolen copy is worth anything.
- Programs that read `~/.aws/credentials` with their own parser instead of an AWS SDK don't understand `credential_process`. Use `ocluso run` for them.
- In CI, don't use ocluso: use [OIDC](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services) so the pipeline has no key at all.
