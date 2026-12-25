---
title: kubectl, Helm and kubeconfig with ocluso
description: Take the tokens and private keys out of ~/.kube/config, keep AI agents out of production clusters, and apply Secrets and Helm values without writing the password to disk.
---

# kubectl, Helm and kubeconfig with ocluso

A kubeconfig often holds a bearer token or a client private key in plain text, readable by every program you run. Ocluso moves the login into your keychain, gives it only to Kubernetes clients talking to the right cluster, and can keep AI agents away from a context.

![kubectl reads the context in ~/.kube/config, whose login is now an exec entry that runs ocluso. Ocluso checks that a Kubernetes client is about to talk to the right cluster, refuses agents in a protected context, and otherwise reads the login from the keychain for kubectl to sign in with.](../../site/diagram-kubernetes.svg)

## At a glance

| | |
|---|---|
| Works with | `kubectl`, `helm`, `k9s`, any client that supports kubeconfig `exec` logins; EKS, GKE and AKS through their own login commands |
| What ocluso keeps | tokens and client keys from your kubeconfig, or the AWS profile behind EKS |
| What a client gets | the login, through kubeconfig's own `exec` mechanism, only for the cluster it belongs to |
| Set up in | 2 minutes |

## If you keep the default

A kubeconfig from your cloud console or a cluster installer usually holds an admin login in plain text.

- **The file is a master key.** `~/.kube/config` often holds a client certificate and key, or a bearer token, with cluster-admin rights. Any program running as you can copy it, and with it read every Secret in the cluster.
- **Client certificates can't be revoked.** Kubernetes has no way to cancel one client certificate before it expires, often a year away. A leaked admin certificate means replacing the cluster's certificate authority.
- **The current context is a trap.** Every command goes to the context you selected last. A `kubectl delete` meant for staging, or run by an AI agent, lands in production if that is where you left it.
- **Agents get your rights.** An agent that runs `kubectl` has exactly your login: admin, if that is what the file holds.
- **A Secret manifest isn't secret.** Its values are base64, which is encoding, not encryption, and `kubectl apply` copies them into an annotation.

## See what is in plain text

```bash
ocluso kube
```

It lists every context in `~/.kube/config` and the files in `KUBECONFIG`, and says which logins are a plain token or key, which already use a command (EKS, GKE, AKS), and which it would leave alone.

It also names other kubeconfig files in `~/.kube` that kubectl doesn't use, such as an old `config.bak` or a copy in a folder there (not kubectl's `cache` and `http-cache`), with how many logins each holds in plain text and whether other users of the Mac can read it. A forgotten copy keeps its logins long after you have moved the ones in use. Ocluso leaves these files as they are: delete an old copy, or `chmod 600` one you keep.

**Tailscale:** `tailscale configure kubeconfig` writes a user called `tailscale-auth` whose token is the stand-in `unused`. The token is never used: Tailscale's API server proxy knows who you are from your Tailscale identity. So there is nothing to protect, and ocluso leaves it out of `move`.

## Move the logins

```bash
ocluso kube move --dry-run
ocluso kube move                  # or: --context staging for just one
```

**What ocluso does.** Only the login changes; the rest of the file stays byte for byte. In place of the token or key comes an `exec` entry, a command kubectl runs to sign in. That command is ocluso, which hands the login over only to a Kubernetes client that is about to talk to the cluster the login belongs to, checked by the cluster's address and certificate. After moving, kubectl signs in once to make sure it works; if it can't, your file is put back (`--no-check` skips that).

Every day nothing changes:

```bash
kubectl get pods
helm upgrade shop ./chart
k9s
```

**When a cluster changes.** If a cluster gets a new address or certificate, ocluso stops answering for it until you confirm with `ocluso kube approve`. A client ocluso doesn't recognise, such as Lens or a Terraform provider, needs `ocluso kube allow /path/of/program` once.

**Test clusters.** kind, Docker Desktop and similar tools add a context, a cluster and a login for each cluster on your computer, and they often stay after the cluster is deleted. The plan shows them on one line. If one is gone (its server is at an address on this computer, and nothing answers there now), `ocluso kube move` offers to take its context out of kubeconfig, with the cluster and login no other context uses. It asks first, in a terminal, and keeps a copy of the file as it was (`config.before-ocluso-DATE`). It never tries an address that is not on this computer, never takes out the current context, and leaves a cluster at 127.0.0.1 alone unless its context name is a test tool's, since that may be a real cluster through a tunnel.

**Left alone, with the reason:** user name and password logins (kubectl can't get those from a command), kubeconfigs inside a git repository, unusual layouts, and logins that already use a command.

**Undo:** `ocluso kube restore NAME` writes one login back. It asks first, in a terminal.

## A service account's token for an hour (0.16)

A service account's token from a Secret never ends. Once `ocluso kube move` has it, kubectl and the other clients can get one for the same account that ends after an hour instead:

```bash
ocluso edit kube-deployer --short-lived
```

**What ocluso does.** It asks the cluster's TokenRequest API for a token, with the one that doesn't end. That one then asks for Touch ID once an hour in each terminal or AI agent conversation. `ocluso kube move` and `ocluso report` say which logins could do this.

The account must be allowed to ask for its own tokens: `create` on `serviceaccounts/token`, for its own name. Without it kubectl gets nothing, and the message has the Role and RoleBinding an admin can apply. Logins with a certificate, or that are a person's (OIDC, `aws eks get-token`), aren't offered: they end already, or the cluster can't make tokens for them.

## Keep AI agents out of production

```bash
ocluso kube protect production
```

From then on, an AI agent that runs `kubectl` or `helm` as agents usually do can't use the `production` context through ocluso; it is told to ask you. `ocluso kube move --no-agents` does the same for every login you move.

This stops well-behaved agents, not determined ones: an agent that calls kubectl by its full path with another login, such as an EKS one, isn't stopped. The real answer is a separate login for agents with read-only rights.

## EKS

An EKS kubeconfig runs `aws eks get-token`, which needs AWS credentials. Link kubectl and helm to your AWS profile key:

```bash
ocluso add aws-dev --aws-profile dev --for aws,kubectl,helm
kubectl get pods
```

Each command gets temporary AWS credentials. See [AWS](aws.md).

## AKS

What `az aks get-credentials` writes depends on the cluster:

| The cluster | In your kubeconfig | What to do |
|---|---|---|
| With Entra sign-in | a command, `kubelogin` | nothing: there is no key. `kubelogin convert-kubeconfig -l azurecli` uses your `az login` |
| Without it | a certificate and a token with full rights over the cluster, valid for years | `ocluso kube move` |

```bash
az aks get-credentials --resource-group shop-rg --name shop-az
ocluso kube move --context shop-az
```

`move` takes the certificate's key and the token together, and kubectl gets both, as before. They are too large for the keychain's own tool, so they are kept encrypted in `~/.config/ocluso/keyfiles`, with a key that is in your keychain. `get-credentials` writes a plain login again each time, so run `move` again after it; the login in ocluso is then replaced.

Moving doesn't end the old login. If somebody may have copied it, [rotate the cluster's certificates](https://learn.microsoft.com/azure/aks/certificate-rotation). If the cluster is yours, the better fix is to [turn on Entra sign-in and then turn off local accounts](https://learn.microsoft.com/azure/aks/local-accounts): Azure then gives out no such login any more.

## Secrets without a password on disk

Put a reference in the manifest, using `stringData:`:

```yaml
# secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: shop-db
stringData:
  password: ocluso://DB_PASSWORD
```

```bash
ocluso trust secret.yaml                                    # once
ocluso run --file secret.yaml -- kubectl apply -f {}
```

kubectl reads the real file from a pipe; nothing is written to disk. The same works for Helm values:

```bash
ocluso run --file values.yaml -- helm upgrade shop ./chart -f {}
```

Note that `kubectl apply` keeps a copy of what it applied in the object's annotations, and Helm keeps the values in the cluster, so anyone who can read Secrets there can read the key.

## Or: send the key into a Secret and keep it in step

```bash
ocluso send DB_PASSWORD k8s:staging/shop/shop-db            # context/namespace/secret
ocluso send DB_PASSWORD k8s:staging/shop/shop-db --as password
```

kubectl sends the key with your own login, through a pipe, and nothing of it stays in an annotation. A missing Secret is created, and other values in it stay. When you `ocluso rotate DB_PASSWORD`, the Secret is updated too. Pods that read it as a variable see the new value after a restart.

- The copy is tied to the cluster's address. If the context later points at another cluster, the key isn't sent.
- Secrets managed by Argo CD, Flux, Helm, External Secrets or Sealed Secrets are left alone. Change those where they are managed.
- You need the rights to get, create and patch Secrets in that namespace.

## Private Helm charts

```bash
ocluso add REGISTRY_TOKEN
ocluso run -t REGISTRY_TOKEN -- sh -c 'printf %s "$REGISTRY_TOKEN" | helm registry login ghcr.io -u me --password-stdin'
```

The single quotes keep your own shell from filling in the value; Helm then remembers the login itself.

## Inside the cluster

Ocluso is for developers' machines. For workloads, keep the key in Vault or your cloud's secret manager and let the cluster read it with [External Secrets Operator](https://external-secrets.io). Developers can read the same secret with `ocluso add NAME --from 'vault://…'` ([secret managers](secret-managers.md)).

## Check it works

```bash
ocluso kube                     # everything moved shows as kept in ocluso
kubectl auth whoami
ocluso log --since 1h           # each sign-in, with the client and context
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `kube move` lets AI agents use the moved logins | an agent can run any kubectl command with your rights, in any context | `ocluso kube protect CONTEXT`, or `kube move --no-agents` |
| ocluso hands a login to any Kubernetes client that talks to its cluster | kubectl, helm and k9s may do whatever the login allows | a separate, read-only login for everyday and agent use |
| Logins that already use a command (EKS, GKE, AKS) are left alone | those clients still sign in without ocluso, and `kube protect` doesn't stop an agent that calls them directly | link kubectl to an AWS profile key (EKS); a limited login for agents |
| `ocluso run --file secret.yaml -- kubectl apply -f {}` puts the real value in the cluster | the object keeps a copy in its annotations | `ocluso send NAME k8s:…`, which leaves none |

## What ocluso doesn't do

- The login is for Kubernetes clients only. `ocluso run -t`, `.env` files and config files can't use it.
- Anyone who can read Secrets or start pods in a namespace can read the keys there.
