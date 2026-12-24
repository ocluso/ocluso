---
title: Docker, Compose and container registries with ocluso
description: Take registry logins out of ~/.docker/config.json, give Compose services their keys without a plain .env, and keep keys out of docker build.
---

# Docker, Compose and container registries with ocluso

Docker keeps registry logins in `~/.docker/config.json` as base64, which is plain text with extra steps. Compose projects keep app keys in `.env`. Ocluso handles both, and keeps keys away from image builds.

![docker pull asks the credential helper named for ghcr.io in ~/.docker/config.json. That helper is ocluso, which reads only ghcr.io's login from the keychain, and docker signs in.](../../site/diagram-docker.svg)

## At a glance

| | |
|---|---|
| Works with | `docker`, `docker compose`, `podman`, `buildah`, `skopeo`, `crane`, `nerdctl`, `cosign`, `trivy`, `helm` (registry logins); Compose `environment:`; `docker run -e` and `--env-file` |
| What ocluso keeps | registry passwords and tokens, and your app's keys |
| What a program gets | a registry's login only for that registry, through Docker's credential helper mechanism; app keys in the environment of `docker compose` |
| Set up in | 2 minutes |

## If you keep the default

`docker login` keeps your registry password in `~/.docker/config.json`, and Compose projects keep app keys in `.env`.

- **base64 is not encryption.** Without a credential store, which is common on Linux, on CI runners and with Docker setups other than Docker Desktop, the login sits in `config.json` as base64. Anyone who reads the file has your registry password.
- **A push token runs code everywhere.** With a token that can push, an attacker can replace `shop:latest` with an image of their own, and every server that pulls it runs their code.
- **Build arguments stay in the image.** `ARG` and `ENV` values are kept in the image's history, visible to anyone who can pull it.
- **`.env` goes wherever Compose does.** AI agents read it, a careless `COPY . .` puts it in an image, and `docker compose config` prints every value.
- **Containers show what you give them.** `docker inspect` shows every environment variable of a running container to anyone who can talk to Docker.

## Registry logins

```bash
ocluso logins                       # docker logins in plain text, per registry
ocluso logins move docker --dry-run
ocluso logins move docker
```

**What ocluso does.** For each registry it takes the login out of the `auths` section and adds a line under `credHelpers` that names ocluso's helper for that registry only. Docker, podman, skopeo and the others then ask ocluso when they talk to that registry, and get that registry's login and no other. A `credsStore` you had stays in charge of everything else. A new `docker login -u NAME` for such a registry is kept in ocluso too.

```bash
docker pull ghcr.io/acme/private-image
docker push registry.acme.com/shop:1.4
```

**A Docker Hub token that a script reads.** Some scripts and Terraform providers take the login from `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` instead of Docker's file. Store the two together, and `ocluso check` asks Docker Hub whether they still work:

```bash
ocluso add DOCKERHUB_USERNAME --pair       # asks for the username, then the access token
ocluso run -t DOCKERHUB_USERNAME -t DOCKERHUB_TOKEN -- ./publish.sh
```

For an organization access token, the username is the organization's name.

**Left alone, with the reason:** registries that already use `credsStore` or another helper, logins that end by themselves (Amazon ECR, Google Artifact Registry, Azure), and a Docker Hub login made in the browser.

**What changes for you.** Programs in Python, Node or Java that read Docker's file themselves, and apps that don't use your `PATH`, are signed out of the moved registries. `docker logout` doesn't delete a moved login; `ocluso logins drop docker:ghcr.io` does. `ocluso logins restore docker:ghcr.io` puts one back, and if nobody changed the file since, it is byte for byte what it was.

## App keys in a Compose project

Move the keys in `compose.yaml` and `.env` into ocluso:

```bash
cd shop
ocluso convert compose.yaml       # environment: entries
ocluso convert                    # .env
```

In `compose.yaml`, a secret value becomes a variable, named after the service and the setting, that stops Compose if ocluso didn't start it:

```yaml
services:
  api:
    environment:
      STRIPE_KEY: ${API_STRIPE_KEY:?start it with ocluso}
```

```bash
docker compose up
```

`convert` links `docker` in that folder, so you can leave out a prefix. Started without ocluso, Compose stops and names the variable instead of starting with a blank key.

**Keys from `.env`.** List them under `environment:` by name only:

```yaml
services:
  api:
    environment:
      - STRIPE_KEY
      - DATABASE_URL
```

Compose's `env_file:` and `docker run --env-file .env` read the file themselves, so the container would get the text `ocluso://SHOP_STRIPE_KEY`. Give them the real file through a pipe instead:

```bash
ocluso run --file .env -- docker run --env-file {} shop:latest
```

If you type `docker run --env-file .env shop:latest` in zsh or bash, the terminal says that line before the container starts, once per project and terminal (releases after 0.15.0). `docker compose up` gets `ocluso run -- docker compose up`, unless `docker` is linked. A service with `env_file:` still gets the reference text either way, so list its keys under `environment:`.

## One container

```bash
ocluso run -t STRIPE_KEY -- docker run -e STRIPE_KEY shop:latest
```

`-e STRIPE_KEY` without `=` takes the value from the environment, so the key never appears in the command line that other programs on your machine can see.

## docker build gets no keys

Without a prefix, `docker build` gets none of your keys: a build runs code from every dependency in the Dockerfile. If a build really needs one (a private package registry), give it as a BuildKit secret, which isn't stored in the image:

```bash
ocluso run -t NPM_TOKEN -- docker build --secret id=npm,env=NPM_TOKEN .
```

```dockerfile
RUN --mount=type=secret,id=npm,env=NPM_TOKEN npm ci
```

## Output that is data

`docker compose config` prints the resolved file, keys included. When its output goes to a file or a pipe and it got a key from a config file, ocluso doesn't run it and says how to save the output instead. On screen, keys show as `[REDACTED:NAME]`.

## Check it works

```bash
ocluso logins                     # moved registries show as kept in ocluso
docker compose up
ocluso log --since 1h             # which registry login and which keys were used
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `logins move docker` gives a registry's login to any Docker client that talks to that registry, AI agents included | an agent can push images under your name | `ocluso edit NAME --no-agents` on the moved login (`ocluso list` shows its name); a pull-only token for everyday use |
| `convert` links `docker` in the project folder | every docker command there gets the project's keys, not just `compose up` | `convert --no-shim`, then `ocluso run` only for what needs keys |
| `docker build` gets no keys | nothing, unless you start it with `ocluso run` | then pass keys with `--secret`, never `--build-arg` |
| A key you pass into a container stays there while it runs | `docker inspect` shows it | Compose or Swarm `secrets:` for anything long-running |

## What ocluso doesn't do

- Keys inside a running container are the container's. Anything that can `docker exec` or `docker inspect` it can read them.
- It doesn't scan images for baked-in secrets. Don't `COPY .env` into an image.
