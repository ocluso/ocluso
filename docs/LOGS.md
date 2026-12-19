# Collecting ocluso's activity log

Tell the people whose laptops these are. They can always see it: `ocluso log --to`, `ocluso doctor`,
`ocluso policy` and the app's Activity page.

## What arrives

One JSON object per line, up to 500 lines per request (`Content-Type: application/x-ndjson`, `Authorization:
Bearer TOKEN`). Answer 2xx once the lines are stored. Anything else means "try again later", and
redirects are not followed. The rest of your answer is ignored.

```json
{"device":"5f2c…","seq":41,"time":"2026-12-07T09:00:00Z","event":"access","actor":"claude-code","via":"shim","tokens":["GITHUB_TOKEN"]}
{"device":"5f2c…","seq":42,"time":"2026-12-07T09:00:02Z","event":"end","actor":"claude-code","via":"shim","tokens":["GITHUB_TOKEN"],"result":"exit 0"}
```

| What you see | What it means |
|---|---|
| A number comes twice with the same text | A retry. Keep one |
| A number comes twice with different text | Keep both. The laptop was set back to an earlier state, for example a virtual machine |
| A number is missing | The line was lost, or somebody removed it |
| `event: heartbeat` | Sent on every day ocluso is used. `dropped`: lines given up because the queue was full. `removed`: lines of the last 24 hours missing from the local log, by the system log's copy. `refused`: lines your receiver refused while it took the ones after them, and `refused_seq` the numbers of the last ten (from ocluso 0.15) |
| `event: device` | A new id, with the one from `before` if known: a new laptop, a restored backup or a deleted queue |
| `event: log-to`, `result: off` | The person switched their own address off. This event is always about their own address, never about the company's, which is in its policy |
| `seq: 0` | The test when somebody switches it on |

To know which laptop an id belongs to, collect `ocluso log --to --json` with your device management. Run
`ocluso log --to --send` daily from there too, as the user, if you want a sign of life from laptops where
nobody types ocluso commands.

## Levels: what each one sends

| Level | Sent |
|---|---|
| `names` (the default) | Time, what happened, who (the person or which AI agent), the key's name, how it ended |
| `full` | Also the program's name, the folder, how long it took, and `id`, which links the start of a command to its end |
| `trace`, from ocluso 0.11 | Also the fields below, so that you can find out later who used a key, from where, in which AI session, and where it went |

No level sends a key, a command's arguments or free text. `names` and `full` send exactly what they did before there was a
`trace`. Ocluso before 0.11 refuses a policy with `"log_level": "trace"`, so update first. Tell people before you switch it on: it
shows who worked on what, and when.

```json
{"device":"5f2c…","seq":43,"time":"2026-12-09T09:00:00Z","event":"access","actor":"claude-code","via":"run","tokens":["GITHUB_TOKEN"],
 "id":"a1b2c3d4e5f6","program":"gh","cwd":"/Users/jane/shop","user":"jane","host":"Janes-MacBook","session":"0b7f9c9e-3a55-4b7e-9a51-6f1f0d6f2f11",
 "keys":[{"name":"GITHUB_TOKEN","provider":"github","print":"sha256:ZYBtpvP9xoXsjZE6F0GavU0bTMvcif9eeBnFEfc3C7w="}]}
```

| Field of `trace` | Meaning |
|---|---|
| `user`, `host` | The account's and the computer's name, as the system has them. Also in heartbeats, so you know whose laptop an id is |
| `session` | The conversation's id, as Claude Code and Codex give it to the commands they start. An MCP server can keep the id it was started with |
| `client` | Which MCP client asked, if it is a well-known one. Others are `another client` |
| `program` | Also for MCP, git, Kubernetes, AWS and `ocluso send`. `sh` for a longer line of shell. It is the program ocluso started or answered, not what that program started |
| `to` | Where the key went, if ocluso knows for sure: `github:acme/shop` after `ocluso send`, the host after a git or Kubernetes login, a stand-in or the [broker](BROKER.md). Missing for everything else: a program that has a key can send it anywhere |
| `reason` | Why a key was not given: `off-limits`, `not-for-agents`, `policy`, `approval`, `guard`, `paused`, `touch-id`, `not-trusted`, `asking-program`, `host-not-allowed`, `unknown-cluster`, `stand-in`, `short-lived`, `not-stored`, `not-readable`, `log-not-sent`, `other-settings`, `prints-values`, `key-in-commit`, `key-in-message`, `other` |
| `keys` | Which key was behind the name. `print` is its SHA-256 in base64, only for random keys in a provider's known format, never for passwords. `id` is the AWS access key id, or an SSH key's fingerprint as sshd logs it |
| `extra` | A line that only this level has: events `failed` (a key was wanted and not given) and `read` (ocluso read a key for something without a line of its own) |

If you go back to a lower level, lines that were already waiting lose these fields, and a waiting `extra` line arrives as an empty heartbeat.

The clock of a laptop can be wrong, so note the time of arrival too.

The broker's entries (`via: broker`) are sent like all others while it runs as the user. If it runs as its own user, it has its own log, queue and
device id. It can read the company's policy, so a `log_to` there works, but not what a user set with `ocluso log --to`: that setting and its token
are in the user's home folder and keychain. The system then doesn't show it the caller's variables either, so there is no `session`, and `actor` is
`unverified` unless it recognises an agent. `user` is the person the broker works for. Running as its own user is a preview and was not tried.

### A key turned up somewhere. Who used it?

1. On any computer with ocluso, a person runs `ocluso log --leaked` and pastes the key at the hidden prompt. It is not stored or sent.
   This prints its fingerprint, or the AWS access key id, and lists the uses that this computer's own log knows.
2. Search your receiver for that text in `keys.print` or `keys.id`. The lines tell `user`, `host`, `session`, `program` and `to`.
   `id` finds the end of the same use. The lines `add` and `rotate` have the fingerprint too, so you see since when a laptop had the key.
3. What was done with it is in the provider's log:
   - GitHub: search the organization's audit log for `hashed_token:"…"`, with the text after `sha256:`. Git events are not in that search; export
     them. See [GitHub's page](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/identifying-audit-log-events-performed-by-an-access-token).
   - AWS: CloudTrail's `accessKeyId`. Commands that got a temporary key have its `ASIA…` id here.
   - SSH: the fingerprint in the server's log.

Without a receiver, `ocluso log --session ID` shows one conversation and `ocluso log --id ID` one use. The log on the laptop keeps
10 files of 10 MB, about 130,000 uses: more than a year at 300 a day, six weeks at 3,000. It was a fifth of that before 0.11.

## Your company's receiver and your own, both at once

From ocluso 0.15 a person can send to an address of their own while the company's policy sends to the company's. Before, the policy's
address replaced theirs. Each place has its own queue, device id, numbers and level, so each receiver sees a series without holes; neither
sees the other's id. `ocluso log --to` shows both, and `--json` lists them under `destinations` (its top-level fields are the company's, as
before). `ocluso log --to off` switches off only the person's own; the company's can't be changed on the laptop.

In the Mac app, the Activity page shows each address with when it last took lines, what is waiting and what went wrong, and "Send to your own too"
sets one up: it shows one of your last uses as it would arrive at each level, and sends a test line before it switches on.

## A server that signs its own certificate

A log server on the internet needs nothing here. If yours has a certificate from your company or from yourself, give ocluso that certificate, or that
of who signed it: in the app's sheet with "Add the server's own certificate", or with `ocluso log --to URL --ca-file FILE`. PEM and DER (`.cer` from
Keychain Access) both work. It is trusted for this address only, next to the system's. Ocluso keeps its own copy of the certificates in the file, so
you can delete the file. The certificate stays when you change the level or the path, is left out for another host, and is taken away with
`--ca-file ""`. Before 0.15, ocluso read the file you named every time, and only PEM. For your company's `log_to`, use `ca_file` in the
[policy](COMPANIES.md).

## Log products

From ocluso 0.11, it speaks to these itself. The part before `+https` says which. Older versions refuse a policy with such an address, so
update first; if you set one yourself and go back to an older version, that one sends nothing. `--stdin` reads the token from a pipe.

| Product | Address | Token |
|---|---|---|
| Splunk (HTTP Event Collector) | `splunk+https://splunk.example.com:8088`, Splunk Cloud `splunk+https://http-inputs-NAME.splunkcloud.com` | An HEC token. It can only add events, to the indexes you allow it |
| Datadog Logs | `datadog+https://http-intake.logs.datadoghq.eu` (the host of [your site](https://docs.datadoghq.com/api/latest/logs/)) | An API key. **Not limited to logs**: it can add any kind of data, such as metrics and events. Reading takes an application key as well |
| Grafana Loki | `loki+https://logs-prod-NNN.grafana.net` | Grafana Cloud: `USER:TOKEN`, with an access policy that has only `logs:write`. Your own Loki has no sign-in; put a proxy before it that lets through `/loki/api/v1/push` only |
| Elasticsearch | `elastic+https://es.example.com:9243/ocluso-activity` (the index or data stream) | The `encoded` form of an API key that has only `create_doc` and `auto_configure` on that index: it can't read, change or delete documents |
| OpenTelemetry (OTLP/HTTP with JSON) | `otlp+https://collector.example.com:4318`, Grafana Cloud `otlp+https://otlp-gateway-REGION.grafana.net/otlp` | `TOKEN` (sent as Bearer) or `USER:TOKEN` (Basic). What it may do depends on the product; with Grafana Cloud, `logs:write` only |

With `--level trace`, OpenTelemetry records also carry a trace id for each AI session and a span id for each use of a key, so
the receiver (Grafana, Datadog, Honeycomb…) can show an agent's session as one trace. Records without a session have none.

The token lies on every laptop, and with a policy everybody there can read it. Where the product has none that can only add lines (Datadog, many
OTLP products), or wants another header than `Authorization`, send to a collector of your own, such as Vector or the OpenTelemetry Collector, and
keep the product's key there. Anybody with the token can add false lines, so don't take a single line for proof.

When does a line count as stored? Until then it stays in the queue, and all of a batch is sent again.

| Product | Stored means | Doubles after a retry |
|---|---|---|
| Splunk | `code` 0. Splunk says so before the event is on its disks. With indexer acknowledgment on the token, ocluso waits for that too, up to 5 minutes. Splunk Cloud doesn't offer it here | Possible. Remove them by `device` and `seq` |
| Datadog | 202. Datadog may still drop lines later, for example by a quota | Possible |
| Loki | 204 only. A Loki that was told to stop taking lines answers 260. A Loki that refuses some lines (400) stores the others | Loki drops them. A line older than 30 minutes only if the retry comes within the same ten minutes |
| Elasticsearch | Every item of the answer was created, or was there already | None in the same index: the document's id is made of `device`, `seq` and the text |
| OTLP | 2xx and no `rejectedLogRecords`. The protocol says not to repeat a partly refused request. Ocluso does, because a double is better than a missing line | Possible |

If a receiver refuses a request as wrong (400, 422, 413, or a product that names the lines it did not store), ocluso sends smaller
batches until it has the line. Then it sends the lines after it, one by one: once one of them is stored, the refused line is set aside, so that
it holds up nothing more, and the next heartbeat tells its number (`refused`, `refused_seq`). If none of the next five is stored, or there is no
line after it yet, it counts as the receiver's problem and nothing is set aside. `ocluso log --to`, `ocluso doctor` and the
app's Activity page show the lines refused in the last 24 hours and what the receiver said. Before 0.15, a line that was always refused held up everything after it. After any other failure ocluso waits
one minute, then longer, up to an hour. A batch that is too large (413) is made smaller. Redirects are not followed.

- Datadog and Loki refuse lines that are some hours or days old, and a laptop can be off for longer. So the date there is the time of arrival (Loki,
  OTLP: if the line is older than 30 minutes; Loki: rounded down to ten minutes). The time on the laptop is in the field `time`.
- Datadog: the fields are attributes under `ocluso`, for example `@ocluso.user:jane` or `@ocluso.keys.print:"sha256:…"`. The message says in short
  what happened (`access GITHUB_TOKEN by claude-code via shim: exit 0`), the host is the computer's name at level `trace` and the device id
  otherwise, and `status` is `warn` for refused keys. Before 0.15, the whole line was the message.
- OpenTelemetry: the body is the line, and from 0.15 every field is an attribute too: OpenTelemetry's names where there are some (`user.name`,
  `host.name`, `session.id`, `process.executable.name`, `process.working_directory`) and `ocluso.…` for the rest (`ocluso.device`, `ocluso.seq`,
  `ocluso.event`, `ocluso.tokens`, `ocluso.keys.print`, `ocluso.keys.id`, `ocluso.to`, `ocluso.reason`…).
- Elasticsearch: the fields are under `ocluso`, for example `ocluso.user`. The API key (`auto_configure` lets it make the index and add fields that are
  new; leave it out if you make the index and its mapping yourself):

```
POST /_security/api_key
{"name":"ocluso","role_descriptors":{"add":{"indices":[{"names":["ocluso-activity"],"privileges":["create_doc","auto_configure"]}]}}}
```

- Loki: the stream is `{service_name="ocluso"}`. `| json` gives the fields.

From 0.15 these are tested against the products themselves, in Docker: Grafana Loki 3.4, Elasticsearch 8.17 (with the API key above), the
OpenTelemetry Collector 0.120 and Splunk Enterprise 9.4 (with and without indexer acknowledgment). The tests send through ocluso's own code and
read the lines back with each product's search: `make logtools-test`, and `make logtools-down` to stop them. Datadog needs an account, so it is
tested with a stand-in that behaves like its documentation; with `OCLUSO_LOGTOOLS_DATADOG=http-intake.logs.datadoghq.eu` and `DD_API_KEY` set,
the test sends there too, but can't read the lines back.

### Products that take the plain lines

| Product | Settings |
|---|---|
| Axiom | `https://us-east-1.aws.edge.axiom.co/v1/ingest/DATASET` or `https://eu-central-1.aws.edge.axiom.co/v1/ingest/DATASET`. A basic API token, which can only add to the datasets you choose. Its answer to a partly refused batch counts as success here |
| Better Stack | `https://` and the source's ingesting host. The source token |
| Sumo Logic | The HTTP source's address with the code in it, `https://ENDPOINT/receiver/v1/http/CODE`, and no token. Whoever knows the address can add lines. It is shown in `ocluso log --to`. Switch off "One Message Per Request" |

Amazon S3: see below.

## Example receiver

[log-receiver/main.go](log-receiver/main.go) is about 70 lines of Go without dependencies. It adds lines to one file per
device and prints gaps and silent devices. It forgets both when it restarts. Put the files where nobody can change
them later, for example in an S3 bucket with Object Lock. ocluso has no `s3://` of its own: one object per
batch and a key on every laptop would be costly and hard to keep write-only.

## Reading the file instead

A collector that is on the laptop anyway can read `~/.config/ocluso/audit.log`. That file has more than is ever
sent: whole commands. Known keys are hidden in them, but a key in an unusual format that somebody typed may not be. It
has no device ids and numbers. It must run as that user or as root, because nobody else may read the file. These
settings follow the products' documentation and were not tried with the products.

Vector:

```toml
[sources.ocluso]
type = "file"
include = ["/Users/*/.config/ocluso/audit.log", "/home/*/.config/ocluso/audit.log"]

[transforms.ocluso_json]
type = "remap"
inputs = ["ocluso"]
source = ". = parse_json!(.message)"

[sinks.out]
type = "http"
inputs = ["ocluso_json"]
uri = "https://logs.example.com/ocluso"
encoding.codec = "json"
framing.method = "newline_delimited"
```

Datadog Agent, with `logs_enabled: true` in `datadog.yaml`, as `conf.d/ocluso.d/conf.yaml`:

```yaml
logs:
  - type: file
    path: /Users/*/.config/ocluso/audit.log
    service: ocluso
    source: ocluso
```
