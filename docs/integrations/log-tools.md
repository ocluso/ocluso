---
title: Splunk, Datadog, Grafana Loki, Elasticsearch and OpenTelemetry with ocluso
description: Send ocluso's activity log from developers' laptops to your company's log tool. What each level sends, the token each product needs, and how to trace a leaked key back to the laptop and AI session that used it.
---

# Splunk, Datadog, Grafana Loki, Elasticsearch and OpenTelemetry with ocluso

Ocluso writes a line every time a key is used: who, which key, which program, and whether it was refused. That log lives on the laptop, where its owner, or malware running as them, can change it. Sending a copy to your company's log tool puts it where the laptop can't reach.

![Each use of a key adds a line to ocluso's log on the laptop. A small process sends the lines in batches to the company's log tool over HTTPS, with a write-only token, and keeps them until the tool confirms they are stored. No key is ever in a line.](../../site/diagram-log-tools.svg)

## At a glance

| | |
|---|---|
| Works with | Splunk (HTTP Event Collector), Datadog Logs, Grafana Loki, Elasticsearch, OpenTelemetry (OTLP/HTTP), Axiom, Better Stack, Sumo Logic, syslog over TLS, any HTTPS endpoint |
| What is sent | one JSON line per event: time, event, who, key names, result; more at higher levels. Never a key, a command's arguments or free text |
| Who turns it on | the person, with `ocluso log --to`, or the company, with a policy file |
| Set up in | 10 minutes, mostly making a write-only token |

## If you keep the default

- **The log stays on the laptop.** If a laptop is compromised, the attacker can edit `~/.config/ocluso/audit.log` like any of the owner's files. Ocluso mirrors it to the system log and `ocluso log --verify` compares the two, but both are on the same machine.
- **Nobody sees across laptops.** When a key leaks, the question "which machine, which AI session used it" has to be asked of every developer by hand.
- **Off is off.** Nothing is sent anywhere unless someone turns it on. That is deliberate: it shows who worked on what, and when.

## Turn it on for yourself

In the Mac app (from 0.15): click **Send to…** on the Activity page. Pick the kind of server, or paste a whole address such as `loki+https://…`, add the token, and see your last use of a key as it would arrive. After that the page says when lines were last sent and what is wrong, if anything.

In a terminal:

```bash
ocluso log --to --preview                                  # exactly what would be sent
ocluso log --to splunk+https://splunk.example.com:8088     # asks whether it needs a token, then for the token, hidden
ocluso log --to                                            # where it goes, last success, what is waiting
ocluso log --to off
```

## Turn it on for a company

Put a policy file on each laptop with your device management:

- macOS: `/Library/Application Support/Ocluso/policy.json`
- Linux: `/etc/ocluso/policy.json`

```json
{
  "log_to": "loki+https://logs-prod-012.grafana.net",
  "log_level": "full",
  "log_token": "123456:glc_…"
}
```

Everybody on the laptop can read that file, so the token must only allow adding lines. People can always see that it is on: `ocluso log --to`, `ocluso doctor`, `ocluso policy` and the app's Activity page say so.

## Addresses and tokens

| Product | Address | Token that can only add |
|---|---|---|
| Splunk | `splunk+https://splunk.example.com:8088` | an HEC token, limited to the indexes you allow |
| Datadog | `datadog+https://http-intake.logs.datadoghq.eu` (your site's host) | an API key, which is **not** limited to logs: put a collector in between |
| Grafana Loki | `loki+https://logs-prod-NNN.grafana.net` | Grafana Cloud `USER:TOKEN` with only `logs:write` |
| Elasticsearch | `elastic+https://es.example.com:9243/ocluso-activity` | an API key with only `create_doc` and `auto_configure` on that index |
| OpenTelemetry | `otlp+https://collector.example.com:4318` | a Bearer token, or `USER:TOKEN` |
| Anything else | `https://…` or `syslog+tls://host:6514` | a Bearer token |

Where a product has no token that can only add lines, send to a collector of your own (Vector, the OpenTelemetry Collector) and keep the product's key there.

## What each level sends

| Level | Sent |
|---|---|
| `names` (the default) | time, what happened, who (the person or which AI agent), the key's name, how it ended |
| `full` | also the program's name, the folder, how long it took, and an id linking start to end |
| `trace` | also the user's and computer's name, the AI agent's session, where a key went, why one was refused, and a fingerprint of the key |

Tell people before you choose `trace`.

**What ocluso does.** Commands don't wait: a small process sends the lines in batches over HTTPS, tries again later if the tool is down, and keeps them until the tool confirms they are stored. Each line has a random device id and a sequence number, so gaps and doubles show. A daily sign of life says how many lines were lost or removed from the local log.

## A key leaked. Who used it?

```bash
ocluso log --leaked        # paste the key at the hidden prompt; nothing is stored or sent
```

It prints the key's fingerprint (or the AWS access key id). Search your log tool for it in `keys.print` or `keys.id` (sent at the `trace` level). The lines tell you the user, host, AI session, program and where the key went. Then look in the provider's own audit log for what was done with it.

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| Nothing is sent | the only record is on the laptop | `ocluso log --to`, or a company policy |
| The `names` level | you know which key, not which program or folder | `full`; `trace` only with people's knowledge |
| A laptop that is off sends nothing, and so looks like a quiet one | a silent device is not proof of nothing | watch for missing daily signs of life |
| The token is on every laptop | anybody with it can add false lines | write-only tokens; never treat a single line as proof |

## Check it works

```bash
ocluso log --to            # last success and what is waiting
ocluso log --to --send     # send what is waiting now
ocluso doctor
```

More detail, including an example receiver, is in [LOGS.md](../LOGS.md).

## What ocluso doesn't do

- It logs what goes through ocluso. A program that reads the keychain directly, or a key copied before ocluso had it, leaves no line.
- From 0.15, Splunk, Loki, Elasticsearch and the OpenTelemetry Collector are tested against the real products in Docker (`make logtools-test`). Datadog is still tested only with a stand-in that behaves like its documentation.
