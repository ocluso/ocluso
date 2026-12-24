# Keychain watch (preview, never run for real)

A root daemon, installed with the Vault, watches every program that starts on the Mac, and
writes down each one that reads a secret with a command line tool, outside ocluso:

- `security find-generic-password` and `find-internet-password` with `-w` or `-g` (they print the value)
- `security dump-keychain -d` (every item, with the values)
- `security -i` (interactive: what it is told on its input can't be seen, so it counts as a read)
- `op read`, `op inject`, `op document get`, anything with `--reveal` or `--no-masking`, and `op item get`
  (also create, edit, move) with `--fields`, `--format` or `--otp`: the same commands the `op()` shell
  function refuses in agent shells
- `secret-tool lookup` and `search`

However they were started: by a person, a script, `python -c`, an AI agent's shell or one that bypassed the
guard hooks. Each read goes to ocluso's log as `keychain-read`, and the first read of an item by a program
becomes an alert. It is a seatbelt, not a wall: it tells, after the fact, and never stops anything.

**It does not see a program that asks the keychain itself**, through Apple's Security framework
(`SecItemCopyMatching`), as most apps and libraries do: Python's `keyring`, `git-credential-osxkeychain`,
Docker's and AWS's helpers, Swift and Objective-C programs. No program starts, so there is nothing to see.
Only a program that runs one of the tools above is seen.

What is built: `internal/eswatch` (reads eslogger's lines, keeps a table of processes, decides), the hidden
command `ocluso _keychain-watch`, and its LaunchDaemon in the Vault's install (`ocluso broker install
--keychain-watch`, below). **eslogger itself has never been run with it**: that needs root and Full Disk Access.
Everything was tested with hand-written eslogger lines and stand-in scripts for eslogger.

```sh
# what the root daemon runs (its LaunchDaemon, below): it starts eslogger itself
ocluso _keychain-watch --eslogger /usr/bin/eslogger --vault /Library/LaunchDaemons/com.ocluso.broker.plist
# what the person's ocluso runs, from the sweep (the app's, every minute, and ocluso alerts)
ocluso _keychain-watch --collect
# trying it on a file of eslogger's lines: straight to your log and alerts
ocluso _keychain-watch --from lines.jsonl
```

## Is eslogger's output stable enough?

**Not as a promise.** Its man page (macOS 26.2) says it is "NOT API in any sense", that the structure may
change from release to release without warning, that there are no guarantees across `schema_version`
changes, and that new events may come without a new `schema_version`. It is "modelled after es_message_t",
with the same field names as Apple's Endpoint Security headers.

It is good enough for an opt-in preview if the watch relies on few fields, and says so loudly when they move.
The watch reads only these, by their names in `es_message_t`:

| Field | What for | If it is missing |
|---|---|---|
| `schema_version` | Is this the output it was written for (1)? | A warning once an hour; it goes on |
| `event.exec`, `event.fork`, `event.exit` | Which kind of event | Counted as another kind, not looked at |
| `process.audit_token.pid`, `process.executable.path` | Who started the program | Counted, warned; a watched tool is still reported |
| `event.exec.target.executable.path`, `.signing_id` | Which program started: `security`, `op`, `secret-tool` | Counted, warned |
| `event.exec.args` | What it was asked | A watched tool is reported as a read whose arguments are unknown, never left out |
| `process.ppid`, `event.fork.child` | The chain of programs above it | The chain is shorter |
| `process.signing_id`, `.team_id`, `.codesigning_flags` | Is it ocluso, or a program known to read its own item? | Not trusted: reported |
| `event.exec.cwd.path`, `time`, `audit_token.ruid` | Where, when, whose | Left empty; the time it was read |
| `global_seq_num` | Did the system drop events? | Drops can't be counted |

The rule is that a change must make it say more, not less. An unknown `schema_version`, an event without a
field it needs, a line that isn't JSON and a gap in `global_seq_num` are counted, written to the log as
`keychain-watch`, and (except a line that isn't JSON, which is what eslogger leaves when it is stopped) become
one alert, "The keychain watch may miss reads", whose repeats count up. A program it watches whose arguments
it can't read is reported as a read. When trust can't be checked (no signature flags), the read is reported.

The fixtures in `internal/eswatch/testdata` are hand-written from Apple's documented shape and the jq example
in the man page. **No eslogger was run** (it needs root). Before this goes further, capture a few real lines
and check them against `esMessage` in `internal/eswatch/watch.go`.

The lasting answer is ocluso's own Endpoint Security client, below.

## Who counts as ocluso

ocluso reads its own keys with `/usr/bin/security find-generic-password -s ocluso -a NAME -w`, and those
reads are in its log already. The watch leaves a read out only when all of these hold:

1. **The program that started it is ocluso.** By its signature: Developer ID, the team given with
   `--ocluso-team` (the daemon reads its own with `codesign -dv` when it isn't given), signing id
   `dev.ocluso.cli` or `dev.ocluso.app`, and the kernel's `CS_VALID` flag. Or by its exact file
   (`--ocluso-path`, and the watch's own), **if only root can change that file and every folder above it**:
   `/Library/PrivilegedHelperTools/com.ocluso.broker` and the watch's own copy are. A program that calls
   itself `dev.ocluso.cli`, signed ad hoc, is not trusted: anyone can sign so.

   Anything running as you can replace `~/.local/bin/ocluso` or a Homebrew file with another program. So a
   read of ocluso's own item by a file like that, or by any program whose file is named `ocluso`, is not left
   out by the root side: it is marked *unproven*, and your ocluso decides, from your log, the way
   `ocluso running` checks the programs above a process. It is ocluso's when the log has a line from that
   process: its pid, written after it started (es_process_t's `start_time`; a pid is used again) and no later
   than five minutes after the read. ocluso starts a tool by forking itself, so the pid looked for is that of
   the process the fork came from as well. For this, while the watch is on (its status file is there), each
   ocluso process writes one line, `keychain-own` (level trace), before it first starts `security`, `op` or
   `secret-tool`. A read the log doesn't back becomes an alert: "the program is named ocluso or is at
   ocluso's path, but ocluso's log has no line from it (pid N), so it may not be ocluso". Like everything in
   your log, a program running as you could write such a line too: a clue, not a lock.
2. **ocluso wasn't asked to run that command.** `ocluso run -t KEY -- security find-generic-password ...`
   and the shims start the person's own commands; when ocluso's own arguments end with the command, it is
   the person's read, and reported ("ocluso started it because it was asked to run this command"). Anything
   started below that (a shell, python) is never ocluso.
3. **It is one of ocluso's items**: service `ocluso`, `tokenward` or `ocluso-lockdown`, or one given with
   `--service`. Started with `OCLUSO_SERVICE` set to another app's service, ocluso would read that app's item:
   that is reported. For `op`, ocluso reads its own items and the ones you linked (`ocluso sources`), so any
   `op` read by ocluso is left out. `security -i` by ocluso is how the broker unlocks its keychain: left out.

A program that started before the watch did has no known arguments; then rule 2 can't be checked and the
read is left out if rules 1 and 3 hold.

## Programs that read their own item

Claude Code keeps its login in the keychain and reads it with
`security find-generic-password -a USER -w -s "Claude Code-credentials"`, each time its 30-second cache runs
out (seen in the code of Claude Code 2.1.308). Without a rule, every session would be news. Signed by
Anthropic's team (`Q6L2SF6YDW`, `com.anthropic.claude-code`) and reading an item whose service starts with
`Claude Code`, its reads are written down once an hour by the daemon and once a day in your log, with no alert
(`eswatch.Readers`). Installed with npm it runs in node, has no signature of its own, and is a program like
any other.

gh is different from what was expected: it keeps its login with go-keyring, which also runs
`security find-generic-password -s gh:github.com -wa USER` (its binary holds the words). With ocluso's shim, gh
gets `GITHUB_TOKEN` and doesn't read the keychain. gh from Homebrew is signed ad hoc, so it gets no rule: its
first read is one alert.

## What becomes an alert

- The first time a program reads an item (a program in a folder, for scripts: `python in shop`): one alert.
  Later reads of that item by that program go to the log only.
- Every `dump-keychain -d`, `security -i` and read whose arguments couldn't be seen: an alert, whose repeats
  within a day count up.
- A warning of the watch's own: an alert, as above.

The log line names the command (masked like every command in the log), the folder, the process and the
chain above it (`python < zsh`), and the agent if one is in the chain. The alert says the same in words:
"python in shop read a keychain item outside ocluso: service OPENAI_API_KEY". These are level `trace` lines
(`extra`), so a company's log receiver gets them only at that level.

## How often, in a normal week

For someone like this project's owner (Claude Code installed natively, gh through ocluso's shim):

- ocluso's own reads: none. They are left out.
- Claude Code: none, and one log line a day. With Claude Code from npm: one alert per project folder it is
  used in, the first time.
- gh, without the shim: one alert, once.
- A shell file with `export X=$(security find-generic-password -s X -w)`: one alert per item, once; then a
  log line for each new shell. (`ocluso convert` would take those lines out.)
- `ocluso broker migrate` and the Vault's uninstall script (#127) read keys with `security ... -w` from a shell
  as root: one alert per key, when you run them.
- Scripts your company's MDM runs as root: unknown. Any that read with `security -w` give one alert each, once.

So after the first day: about none to three a week, all of them about something new. It never asks for
Touch ID or anything else: it only tells.

## Where the findings go

The daemon runs as root; your log and alerts are yours. Root writes each read, as one JSON line, to
`/var/db/ocluso-watch/keychain-reads.jsonl`: a folder only root can add to, like the broker's
`/var/db/ocluso-broker`. The file is root's, mode 644, moved to `.1` at 10 MB. It holds names and masked
commands, which `ps` shows anyone on the Mac as well. (On a Mac with several people, a file per person with an
ACL would keep each one's commands to themselves; not built.)

Your ocluso reads it with `_keychain-watch --collect`: it checks that the file and its folder are root's and
that nobody else can write them (otherwise any program running as you could write reads that never happened),
reads on from where it stopped last time (also the rest of `.1` after a move), keeps your own reads and root's,
and writes them to your log and alerts. `--spool FILE` reads another file, without that check: for tests and
for trying it.

Like the other alerts this is a clue, not a lock: a program running as you can edit `alerts.json`, the log
and `keychain-watch.json`. It can't change root's file, which keeps what happened.

## Full Disk Access

eslogger, like every Endpoint Security client, needs root and Full Disk Access for "the responsible process".
For a launch daemon, the man page says eslogger itself needs it when it is the daemon. That is a step only the
person can take, as an administrator: System Settings, Privacy & Security, Full Disk Access, +, then
Cmd-Shift-G to the program's path. A company can grant it with MDM: a Privacy Preferences Policy Control
payload (`com.apple.TCC.configuration-profile-policy`), service `SystemPolicyAllFiles`, for the program's code
requirement. ocluso can't and won't do it.

The grant is a large one: whatever has it can read every file. Hence a program of its own for it (below), which
only root can replace, and which does nothing else.

## How it is wired into the Vault

The broker's daemon runs as `_ocluso`, and eslogger needs root, so the watch is a LaunchDaemon of its own
that the Vault's install adds: `ocluso broker install --keychain-watch` (the app: `"keychain_watch": true` in
`ocluso broker setup`'s request). Without the flag the script is the same as before. The watch runs only
beside the Vault: its uninstall takes the watch away too, and the watch checks at each start that the broker's
LaunchDaemon (`--vault`) is there; if not, it says "off: the Vault isn't installed here".

1. A copy of ocluso only root can replace, for the watch alone:
   `install -o root -g wheel -m 755 "$SRC" /Library/PrivilegedHelperTools/com.ocluso.keychain-watch`.
   Not the broker's copy: the broker runs as `_ocluso`, and must not be the program with Full Disk Access.
   (A grant given in System Settings is for that path. An MDM grant by code requirement matches every copy
   of the same build.)
2. `install -d -o root -g wheel -m 755 /var/db/ocluso-watch`.
3. A second LaunchDaemon, `/Library/LaunchDaemons/com.ocluso.keychain-watch.plist`, run as root (no
   `UserName`), `KeepAlive` and `RunAtLoad`, standard error to `/var/db/ocluso-watch/watch.log`:

   ```
   /Library/PrivilegedHelperTools/com.ocluso.keychain-watch _keychain-watch
     --eslogger /usr/bin/eslogger
     --spool /var/db/ocluso-watch/keychain-reads.jsonl --status /var/db/ocluso-watch/status.json
     --vault /Library/LaunchDaemons/com.ocluso.broker.plist
     --ocluso-path /Library/PrivilegedHelperTools/com.ocluso.broker
     --ocluso-path "$SRC"          # yours: unproven unless only root can change it
     --service ocluso
   ```

   The watch starts `eslogger exec fork exit` itself and reads its output. Not `sh -c 'eslogger | ocluso'`:
   then the shell would be the program that needs Full Disk Access. eslogger leaves out the events of its own
   process group, which is the watch's: fine, it reads nothing.
4. The script ends by saying the Full Disk Access step, with the path to paste.
5. `ocluso broker update` replaces the watch's copy too, when its plist is there. A grant for a build that
   isn't Developer ID signed is tied to that exact build and must be given again after an update.
6. The uninstall boots it out and removes its copy, its plist and its status file. What it found
   (`keychain-reads.jsonl`) stays, like the broker's policy and log.

On your side, the sweep (`ocluso _sweep`, which the app runs every minute, and `ocluso alerts`) collects what
it found whenever the status file is there. The app already shows alerts of kind `keychain` in their own
words (#152); a "watch is off" alert is one of its warnings.

## When it is off

The watch never ends for a failing eslogger: launchd would start it again and again. It says why it is off,
in `/var/db/ocluso-watch/status.json` (root's, readable by all), tries again after 30 seconds, then after
longer waits up to 10 minutes, and `ocluso broker status` (and `--json`, `keychain_watch`) says it:

| What happened | `broker status` says |
|---|---|
| No `/usr/bin/eslogger` (macOS before 13) | Keychain watch off: there is no eslogger at /usr/bin/eslogger: it comes with macOS 13 and later |
| eslogger has no Full Disk Access | Keychain watch off: eslogger has no Full Disk Access. An administrator gives it in System Settings › ... |
| Not root | Keychain watch off: eslogger must run as root, and this watch isn't root |
| eslogger stopped for another reason | Keychain watch off: eslogger stopped (exit status N): its last words |
| A `schema_version` it doesn't know | Keychain watch off: eslogger's output is schema_version N, and this ocluso reads 1. The watch stopped rather than miss reads without saying so |
| The Vault isn't installed | Keychain watch off: the Vault isn't installed here (no ...plist) |
| Its status is over 3 minutes old while "on" | Keychain watch off: its daemon has said nothing since ...: it may have stopped |
| Running | Keychain watch: on since 22 Dec 10:00, 3 reads found |

A schema it doesn't know stops it for good, until it is restarted (an update of ocluso does that): trying again
would read the same. The others are tried again. Each reason goes once to the spool, and becomes one alert,
"The keychain watch may miss reads: it is off, because ...", whose repeats count up. A restart or shutdown
(launchd stopping it) is no alert. The messages eslogger prints for Full Disk Access and root are matched by
the names of Endpoint Security's errors (`ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`, `..._NOT_PRIVILEGED`):
**not seen from a real eslogger**. Anything else is shown as eslogger said it.

## Trying it (the owner's steps; never run by an agent)

Nothing here was run with root or a real eslogger. To try it on your Mac, as yourself, in Terminal:

```sh
# 1. the Vault's install, with the watch; read the script first
ocluso broker install --keychain-watch > vault.sh
less vault.sh
sudo sh vault.sh
# 2. Full Disk Access: System Settings > Privacy & Security > Full Disk Access, +,
#    Cmd-Shift-G, /Library/PrivilegedHelperTools/com.ocluso.keychain-watch, then
sudo launchctl kickstart -k system/com.ocluso.keychain-watch
ocluso broker status                      # "Keychain watch: on since ..."
# 3. a read outside ocluso, of an item that holds nothing secret
security add-generic-password -s ocluso-watch-try -a try -w not-a-secret
security find-generic-password -s ocluso-watch-try -a try -w
ocluso alerts                             # "zsh read a keychain item outside ocluso: service ocluso-watch-try ..."
security delete-generic-password -s ocluso-watch-try -a try
# 4. what eslogger really prints, to check the fields against esMessage (watch.go)
sudo eslogger exec fork exit | head -c 20000 > ~/eslogger-sample.jsonl   # Ctrl-C after a few seconds
```

If `broker status` says the schema or fields changed, or reads are missing, the sample from step 4 (with
nothing secret in it) is what to compare with `internal/eswatch/testdata`. To take it away:
`ocluso broker uninstall` (the whole Vault), or only the watch:
`sudo launchctl bootout system/com.ocluso.keychain-watch && sudo rm /Library/LaunchDaemons/com.ocluso.keychain-watch.plist /Library/PrivilegedHelperTools/com.ocluso.keychain-watch /var/db/ocluso-watch/status.json`.

## Not covered

- Programs using the Security framework directly (most of them; see the top).
- `security export` (keys and certificates), `find-certificate`, `find-key`: not passwords. The guard hooks
  refuse them in agent shells.
- What `OP_FORMAT=json op item get` prints: the watch doesn't ask eslogger for programs' variables.
- Reads while the daemon isn't running, events the system dropped (counted and told), and anything root does to
  the daemon or its file.
- Linux: there is no eslogger. The `secret-tool` part is ready for a feed from the audit system, which isn't
  built.

## The lasting way: ocluso's own Endpoint Security client

A system extension of ocluso's own, using the Endpoint Security framework directly, would read the stable C
API (`es_event_exec_t`: `es_exec_arg`, `target`, `cwd`) and not eslogger's text. It would get each event as
it happens, could mute its own, could even refuse the start of `security -w` by a program that isn't ocluso
(an `AUTH_EXEC` event; risky, and not proposed), and is protected by the system in ways a daemon running a
tool is not.

It needs the `com.apple.developer.endpoint-security.client` entitlement, which Apple grants on request, to a
Developer ID team. That request is the owner's step: a form on developer.apple.com, and Apple's answer can take
weeks. Then: the app with a system extension in it, the person approving it in System Settings, Full Disk
Access for the extension, and notarized releases. The plan: offer the eslogger watch as an opt-in preview, and
ask Apple for the entitlement in parallel; the matching and the root-to-person file stay the same either way.
