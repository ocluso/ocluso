# For companies: are there API keys in plain text on our laptops?

`ocluso report --summary --json` answers with numbers only, so your device management (Jamf, Kandji,
Intune…) can collect it. There is no Ocluso server, and Ocluso never sends these numbers itself.

By itself, Ocluso asks GitHub once a day which release is the newest, to tell the person about it. The request
holds nothing about the person, their keys or the laptop. If you handle updates yourself, set
`OCLUSO_NO_UPDATE_CHECK=1` on the laptops ([how](../README.md#new-versions)).

```json
{"schema":1,"ocluso":"0.3.0","at":"2026-12-07T09:00Z","plain_text_keys":3,"possible_keys":1,"removed_keys":9,
 "places":{"config_files":0,"env_files":1,"history":1,"mcp":0,"programs":0,"saved_commands":0,"shell_files":1},
 "stored_keys":7,"overdue_keys":1,"keys_off_limits_to_agents":2,
 "ai_agents":2,"ai_agents_guarded":2,"folders_looked_in":12,"folders_skipped":1,"running_not_from_ocluso":1}
```

| Number | Meaning |
|---|---|
| `plain_text_keys` | Different keys that any program on the laptop could read. Only keys Ocluso is sure of: a stored key's value, a known key format or a private key. From 0.16, temporary AWS keys (with a session token, and what the AWS CLI caches for SSO and roles) are not in it: they end by themselves, and `places` counts them as `aws_temporary` |
| `possible_keys` | Values that only a variable's name, or a command, says are keys. Not in `plain_text_keys` or `places` |
| `removed_keys` | Keys Ocluso has taken out of such files on this laptop, counted from version 0.6 on. A key that lay in several files counts once, until it is replaced |
| `places` | Where: shell files, shell history, `.env` files, other project config files (from 0.6: tfvars, `.npmrc`, `.yarnrc.yml`, compose), MCP settings, commands Claude Code saved with "don't ask again" (from 0.15), other programs' sign-in files. From 0.16, `aws` counts the keys that last in every small file in `~/.aws`, not only `credentials` (before, those were in `programs`), and `aws_temporary` the temporary ones. One key can count in several |
| `overdue_keys` | Keys in Ocluso that have expired, were rejected or are past their replacement date |
| `ai_agents`, `ai_agents_guarded` | `ai_agents`: AI tools that run commands and are installed. `ai_agents_guarded`: those with a guard (Claude Code, Codex, Cursor, Gemini CLI, VS Code with Copilot, Devin, JetBrains Junie) that are fully connected to Ocluso. opencode, Zed, Cline, Amp and goose count in the first number only: they have no guard |
| `running_not_from_ocluso` | Programs running as the user that hold a key Ocluso keeps without Ocluso having given it, programs that claim Ocluso did but the log doesn't show it, and Docker containers, running or stopped, with a variable named like a key. Helpers of one program count once. Names only; while Docker isn't running its containers aren't counted. The user sees which with `ocluso running`. Not in reports from 0.15 and older |
| `folders_skipped` | Projects in Documents, Desktop, Downloads, Library or on other disks, where macOS would ask the user |

## What is never in it

No key, key name, file, folder, project, command, user name or computer name. Your device management adds
which laptop it ran on. The person whose laptop it is can run the same command, and sees each collection in
`ocluso log --event report`. Tell them before you switch it on, and tell them the fix: type `ocluso`.

## What it doesn't prove

"0" means none were found in the places above. It doesn't mean the laptop is compliant: keys in other
files, other projects or password-like text aren't found, and someone can avoid it on purpose. Use it to help a team get to
zero and to notice when that changes, next to your other controls.

## Rules for every laptop

A file that only root can write sets rules the user can't switch off in Ocluso:

- macOS: `/Library/Application Support/Ocluso/policy.json`
- Linux: `/etc/ocluso/policy.json`

```json
{
  "version": 1,
  "contact": "it@example.com",
  "require_stand_in": ["openai", "anthropic"],
  "allowed_upstreams": ["https://ai.example.com"],
  "outgoing": "block",
  "no_agents": ["*_PROD"],
  "forbid_no_mask": true,
  "ca_file": "/etc/ssl/corp-root.pem"
}
```

| Rule | Meaning |
|---|---|
| `require_stand_in` | Providers, or key names with `*`, that programs may only use through a stand-in. A key that can't have one is refused. Neither the command line nor the app copies these keys |
| `allowed_upstreams` | The only addresses stand-ins send to. Include `https://api.anthropic.com` if that is allowed |
| `outgoing` | Keys found in requests: `redact` or `block` |
| `no_agents` | Key names AI agents may not use |
| `approve` | Key names, with `*`, that AI agents get only after a person said yes. From ocluso 0.10; older versions refuse a policy with it, so update first. See [APPROVALS.md](APPROVALS.md) |
| `approve_at` | The https address of the server that asks that person. Needed with `approve`. For each use it is sent the key's name, the user name, the agent, the program's name, the time and the device's id |
| `approve_token` | That server's token. Everybody on the laptop can read this file, so it must only allow making requests and reading one by its id |
| `forbid_no_mask` | No unmasked output |
| `ca_file` | Extra root certificates for your gateway, log receiver and approval server, in a file only root can write |
| `log_to` | Send activity there: `https://…`, `syslog+tls://host:6514`, or from ocluso 0.11 `splunk+https://`, `datadog+https://`, `loki+https://`, `elastic+https://` or `otlp+https://`. From ocluso 0.5; older versions refuse a policy with it, so update first. See [LOGS.md](LOGS.md) |
| `log_level` | `names` (time, key name, who, result) or `full` (also the program's name and the folder, not its arguments). From ocluso 0.11 also `trace`: the user's and the computer's name, the AI session, where a key went, why one was refused, and key fingerprints. Older versions refuse a policy with it. See [LOGS.md](LOGS.md#levels-what-each-one-sends) |
| `log_token` | The receiver's token. Everybody on the laptop can read this file, so it must only allow adding lines |
| `log_required` | If lines were lost because the queue was full, or the queue can't be used: `warn` says so in `ocluso policy`, `block` stops ocluso from using keys until that is solved |
| `key_formats` | Your own key formats, found and masked like the ones Ocluso knows. See [below](#its-own-key-formats). From the release after ocluso 0.15; older versions refuse a policy with it, so update first |

All rules are optional. Send the file with your device management, owned by root, mode 644. Every
folder above it must belong to root too and be closed to others, or the file is ignored. `ocluso policy` shows
what applies. A file with a mistake or an unknown rule stops Ocluso from giving out keys, so try it on
one laptop first.

**What it can't do.** It binds Ocluso, not the laptop. Someone can use a key without Ocluso, read it
from their own keychain, or run another program. To enforce where traffic goes, use your network and your
gateway's own keys. If your company manages Claude Code's settings with its own `ANTHROPIC_BASE_URL`, that
wins, and `run --stand-in` says so and does not start it.

### Its own key formats

Keys of your own services can count like a GitHub token everywhere Ocluso looks: commit-check stops them, `ocluso report` and
cleanup find them, and they are masked in Ocluso's log and in requests sent to AI providers through a stand-in. Each format has
the fields of a Gitleaks rule, written as JSON:

```json
{
  "version": 1,
  "key_formats": [
    {"id": "acme-deploy", "description": "Acme deploy token", "regex": "acme_dep_[A-Za-z0-9]{32}",
     "keywords": ["acme_dep_"], "entropy": 3.5}
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Needed, and different for each format. A user's format with the same id in their `rules.toml` is not used: yours counts |
| `description` (or `name`) | What a key of this format is called in findings |
| `regex` | A Go (RE2) regular expression. In JSON, a backslash is written twice: `"\\bacme_"` |
| `prefix` | Fixed text in every key, if the regex doesn't start with it |
| `keywords` | Optional: the line must hold one of these, in any case |
| `entropy` | Optional: the key must have more Shannon entropy than this, in bits for each character |
| `secretGroup` | Optional: the regex group that is the key. Without it, the first group that matched, or else the whole match |
| `tags` | Accepted and not used |

Every key must start with fixed text of at least 3 characters: the start of the regex, or `prefix`. A format without one,
with a regex Go can't read, or with an id used twice, is skipped; the rest of the file still counts, and `ocluso formats` on
the laptop says what is wrong. A field Ocluso doesn't know, such as Gitleaks' `path` or `allowlists`, is a mistake in the
file, which stops Ocluso from giving out keys like any other. Try formats on sample files first:
`ocluso formats test FILE`, which prints the file, the line and the format, never the key.

Users can add formats of their own in `rules.toml`, and can't take yours away. Formats only add to what Ocluso looks for:
they don't mask keys Ocluso doesn't store in other programs' output.

## Collect it on macOS

This runs as root, as device management does, and asks the signed-in user's Ocluso. The output is a Jamf
extension attribute; for other tools, drop the `<result>` tags. Try it on one laptop first. It was tested with stand-ins, not
with each product.

```sh
#!/bin/sh
# Ocluso summary: numbers only, read-only.
user=$(stat -f %Su /dev/console)
if [ -z "$user" ] || [ "$user" = root ] || [ "$user" = loginwindow ]; then
  echo "<result>nobody signed in</result>"; exit 0
fi
home=$(dscl . -read "/Users/$user" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')
IFS=:
for d in ${OCLUSO_DIRS:-/opt/homebrew/bin:/usr/local/bin:$home/.local/bin}; do
  [ -x "$d/ocluso" ] || continue
  # As the user, never as root: the program lies in a folder the user can change.
  out=$(cd / && launchctl asuser "$(id -u "$user")" sudo -u "$user" -H env HOME="$home" "$d/ocluso" report --summary --json 2>/dev/null </dev/null)
  echo "<result>${out:-failed}</result>"; exit 0
done
echo "<result>not installed</result>"
```
