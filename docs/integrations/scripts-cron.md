---
title: Shell scripts, curl, Make and cron with ocluso
description: Call APIs with curl without leaving the key in your history or the process list, give Makefiles and scripts only the keys they need, and run scheduled jobs with keys from the keychain.
---

# Shell scripts, curl, Make and cron with ocluso

Most keys end up in scripts: a `curl` to an API, a Makefile target, a nightly cron job. These are the places where a key slips into shell history, a process list or a log. Ocluso gives the script the key for the length of one run.

![You start a script through ocluso run with the keys it needs. Ocluso reads them from the keychain and starts the script with only those keys, optionally with a clean environment. Its output is masked, and the run is logged with the script's name and folder.](../../site/diagram-scripts-cron.svg)

## At a glance

| | |
|---|---|
| Works with | `curl`, `httpie`, `sh`/`bash` scripts, Make, just, Task, cron, launchd |
| What ocluso keeps | any API key or token |
| What a command gets | the keys you name, in its environment, with the values hidden in its output |
| Set up in | 1 minute |

## If you keep the default

- **Keys typed on the command line are saved.** `curl -H "Authorization: Bearer sk-…"` goes into `~/.zsh_history`, and while it runs, other programs can read it in the process list (`ps`).
- **Scripts export everything.** A script that `source`s a secrets file or `.env` hands every key to every program it starts, whether it needs it or not.
- **Make prints commands.** By default Make echoes each command before running it, so `curl -H "Authorization: …$(API_KEY)"` prints the key into the terminal and CI logs.
- **Cron jobs need the key on disk.** A crontab can't prompt, so the key goes into the crontab itself, a script, or a file next to it, readable by anything running as you.
- **Debug output leaks.** `curl -v` and `set -x` print headers and expanded variables, keys included.

## curl and other one-off API calls

```bash
ocluso add API_KEY
ocluso run -t API_KEY -- sh -c 'curl -sS -H "Authorization: Bearer $API_KEY" https://api.example.com/v1/me'
```

The single quotes matter: your own shell must not fill in `$API_KEY` (it doesn't have it); the `sh` that ocluso starts does. The key still appears in that `sh`'s arguments for a moment, so for anything long-running prefer a header file curl reads from stdin:

```bash
ocluso run -t API_KEY -- sh -c 'printf "Authorization: Bearer %s\n" "$API_KEY" | curl -sS -H @- https://api.example.com/v1/me'
```

## Scripts

```bash
ocluso run -t GITHUB_TOKEN -t SLACK_WEBHOOK -- ./release.sh
ocluso run --clean-env -t GITHUB_TOKEN -- ./release.sh
```

`--clean-env` starts the script with nothing from your shell except basics such as `PATH` and `HOME`, plus the keys you name. Anything else you exported stays out.

In the script, read the key from its variable as usual (`"$GITHUB_TOKEN"`), and never `echo` it or turn on `set -x` around it. If it does get printed, ocluso hides it in the output.

## Make, just and Task

Link the tools the targets call, and the targets need nothing special:

```bash
ocluso add GITHUB_TOKEN --for gh
make release           # its `gh release create` gets the token by itself
```

If a target reads a key itself, give the whole run the key:

```bash
ocluso run -t NPM_TOKEN -- make publish
```

Prefix such lines with `@` in the Makefile, so Make doesn't echo the command with the key in it.

For a repository, declare the keys once so teammates get the same:

```bash
ocluso project init NPM_TOKEN GITHUB_TOKEN
ocluso run -- make publish        # injects everything .ocluso.toml declares
```

## cron and launchd

```cron
0 3 * * *  /opt/homebrew/bin/ocluso run -t BACKUP_TOKEN -- /Users/me/bin/backup.sh >> /Users/me/backup.log 2>&1
```

- Use full paths: cron has almost no `PATH`.
- **On a Mac, the keychain answers only while the Mac is unlocked.** A job that runs while it is locked or at the login screen can't get the key and fails. ocluso says so in the job's output and leaves a `failed` line in its log.
- A key behind Touch ID never works in a scheduled job: nobody is there to approve it.

**Watching keys from cron.** `ocluso check` and `ocluso list --exit-code` return 0 for fine, 1 for a warning (expiring soon, rotation due), 2 for a problem (expired, invalid) and 3 when a provider couldn't be reached:

```cron
0 8 * * 1-5  /opt/homebrew/bin/ocluso check --quiet || /Users/me/bin/notify "ocluso: keys need attention"
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `ocluso run` keeps the rest of your environment | keys you still export in your shell go to the script too | `--clean-env`; `ocluso cleanup` to remove old exports |
| Output is hidden only on its way to the screen | a script that writes the key to a file or sends it somewhere does so | review scripts that handle keys; never log headers |
| A linked command gets the key wherever it runs | a Makefile in a cloned repository that calls `gh` uses your token | link only what you use; `ocluso trust` shows what a repository's `.ocluso.toml` asks for |
| AI agents may run `ocluso run` with any key they may use | an agent can write a script that sends a key elsewhere, then run it | `--no-agents` on keys that matter; stand-ins for AI provider keys |

## Check it works

```bash
ocluso log --since 1d              # each run, with the script and folder
ocluso log --event failed          # keys a job wanted and didn't get
```

## What ocluso doesn't do

- Once the script has the key, it can do anything with it. Masking hides it from the screen, not from the script.
- In a project whose `.env` holds references, a program started without ocluso gets the text `ocluso://…`. Typed in zsh or bash, `make dev` or `./start.sh` gets a hint first with what to type (releases after 0.15.0). A cron job, a launchd job and a program started inside another script get none: put `ocluso run --` in the crontab line or the script.
- `sh -c '…$KEY…'` puts the key in that shell's arguments while it runs. Prefer stdin or a header file for long-running commands.
