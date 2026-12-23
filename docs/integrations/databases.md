---
title: Postgres, MySQL, Redis and MongoDB passwords with ocluso
description: Keep database passwords and connection strings out of .env, ~/.pgpass and shell history. Run psql, migrations and ORMs with the real URL, and keep AI agents off production data.
---

# Postgres, MySQL, Redis and MongoDB passwords with ocluso

A database password is a key to your customers' data. It usually lives in a connection string in `.env`, where every tool and AI agent in the project can read it. Ocluso keeps the string in your keychain and hands it to the command that connects.

![.env holds a reference instead of DATABASE_URL. When you run a migration through ocluso, it fills in the real connection string for that command only. A production URL asks for Touch ID first, and AI agents are refused it.](../../site/diagram-databases.svg)

## At a glance

| | |
|---|---|
| Works with | `psql`, `mysql`, `redis-cli`, `mongosh`; Prisma, Drizzle, Django, Rails, Alembic, Flyway and other tools that read a URL or password from the environment |
| What ocluso keeps | connection strings (`DATABASE_URL`) and passwords (`PGPASSWORD`, `MYSQL_PWD`…) |
| What a command gets | the real value in its environment, hidden in its output |
| Set up in | 2 minutes |

## If you keep the default

- **The password is in `.env`, in plain text.** `DATABASE_URL=postgres://app:…@db.example.com/shop` is read by AI agents opening the project, copied into Docker images and sent to teammates in Slack.
- **`~/.pgpass` and `~/.my.cnf` are plain files** that any program running as you can read, and they often hold every database you've ever connected to.
- **Passwords end up in shell history.** `psql "postgres://admin:…@prod…"` and `mysql -p…` are saved in `~/.zsh_history`, and other programs can see a command's arguments while it runs.
- **Production is one variable away.** The same `.env` pattern for staging and production means a migration, a seed script or an AI agent's "let me check the data" can run against production.
- **Database passwords rarely rotate.** Unlike API keys, they often stay the same for years, shared by people who have long since left.

## Move the connection strings out of .env

```bash
cd shop
ocluso convert --dry-run
ocluso convert
```

**What ocluso stores, and what it leaves.** A URL with a real password in it (`postgres://app:Xk29…@db.example.com/shop`) is stored whole and replaced by a reference. So is a variable whose name says it is a password, such as `DB_PASSWORD`. Ocluso leaves these alone, each with the reason in the plan:

- a URL without a password, or one to `localhost` or `127.0.0.1`: there is nothing to protect
- a short or ordinary password such as `postgres`: hiding it would also hide the word wherever a program prints it
- placeholders such as `changeme`

To store one of those anyway: `ocluso convert --only DATABASE_URL`.

Afterwards your tools work as before:

```bash
npm run dev                         # the runner convert linked
ocluso run -- npx prisma migrate deploy
ocluso run -- python manage.py migrate
```

## psql, mysql and the other clients

```bash
ocluso add PG_STAGING --env PGPASSWORD
ocluso run -t PG_STAGING -- psql -h db.staging.example.com -U app shop
```

`psql` reads `PGPASSWORD`, so the password never appears in the command line or your history. For MySQL use `--env MYSQL_PWD`; for Redis, `redis-cli` reads `REDISCLI_AUTH`. A whole URL works too: `ocluso run -t DATABASE_URL -- sh -c 'psql "$DATABASE_URL"'`, with single quotes so your own shell doesn't fill it in.

Don't link `psql` itself with `--for psql`: it would hand the same password to every `psql` you run, against any server.

Then empty `~/.pgpass` and `~/.my.cnf` of the passwords you moved.

## Production: Touch ID, and no agents

```bash
ocluso add PROD_DATABASE_URL --env DATABASE_URL
```

Typed into `ocluso add` in a terminal, a key with PROD in its name gets the strongest protection there is by itself: on a Mac, Touch ID at every use. To do the same for a key that came another way:

```bash
ocluso protect PROD_DATABASE_URL
ocluso edit PROD_DATABASE_URL --no-agents
```

Then a production migration asks you first, and says which command and folder ask:

```bash
ocluso run -t PROD_DATABASE_URL -- npx prisma migrate deploy
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `convert` leaves `localhost` URLs and short passwords in `.env` | they stay readable in the file | fine for a local database; `--only VAR` for anything else |
| `convert` links the project's runner, so every `npm run` script there gets the URL | a test or lint script gets your database too | `convert --no-shim`, and `ocluso run` only for what connects |
| AI agents may use a stored connection string. One added with PROD, LIVE, ADMIN or ROOT in its name asks for Touch ID first, but an agent can still use it once you approve | an agent can query or change the data that string reaches | `--no-agents` on anything but a disposable local database |
| Only production-like names get Touch ID by themselves | a staging database with real customer data doesn't ask | `ocluso edit NAME --touch-id` |
| Output is masked | a query result can still show the data itself | use a read-only database user for looking around |

## Check it works

```bash
ocluso convert --dry-run       # which values in the env files are references, which are still plain
ocluso log PROD_DATABASE_URL  # every use, with the command and folder
```

## What ocluso doesn't do

- It can't limit what a connected client does. Use database users with only the rights each job needs, and a read-only user for exploring.
- The data itself isn't a key: rows a query prints are shown as they are.
- A URL with a password ocluso doesn't recognise as one (no host with a dot, say) is left in the file unless you name it with `--only`.
