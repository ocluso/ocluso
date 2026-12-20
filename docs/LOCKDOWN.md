# Lock down an agent

`ocluso lockdown` makes ocluso the only way an AI agent can reach a key. It turns on the agent's
own sandbox, tests the sandbox from inside, and keeps checking it. Keys marked
`--locked-agents` go to an agent only while it is locked and tested. Code:
`internal/lockdown`, `internal/cli/cmd_lockdown.go`; app: `gui/Sources/Lockdown.swift`.

```
ocluso lockdown                     # which agents are locked (--json for the app)
ocluso lockdown claude              # show the change, then apply it (--dry-run, --yes)
ocluso lockdown test claude         # prove it from inside the sandbox
ocluso lockdown off claude          # put the settings back
ocluso edit DEPLOY_KEY --locked-agents
```

## What it writes (only settings the agents really have)

**Claude Code**, `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR`). Names are from code.claude.com
(sandboxing, settings reference), checked 20 Dec 2026.

- `sandbox.enabled`, `failIfUnavailable: true` and `allowUnsandboxedCommands: false`.
- `excludedCommands`, `network.allowMachLookup`, `filesystem.disabled` and the two
  `enableWeaker…` switches are removed. `credentials.preset` is removed if it is `"none"`.
- `network.allowUnixSockets` lists ocluso's sockets only, and `allowAllUnixSockets` is false.
  Ocluso's sockets are the probe's, the user broker's, the installed broker's and the holder's gateway.
- `filesystem.denyRead` gets `~/Library/Keychains` and ocluso's folder.
- `filesystem.allowRead` opens what the shims need inside that folder: `shims/`, `tokens.json`,
  `tokens-extra.json`, `lockdown.json`, the rules and their signature, `broker.json`,
  `trusted-projects.json`, `conversations.json` and `timed.json`. These hold names and settings,
  never values.
- `filesystem.denyWrite` gets the agent's settings files and ocluso's folder.
- `permissions.deny` gets `Read(~/Library/Keychains/**)` and `Edit(~/.claude/settings.json)`.
  Claude's Read and Edit tools run outside the sandbox and follow these rules.

**Codex**, `~/.codex/config.toml` (or `$CODEX_HOME`). Names are from learn.chatgpt.com/codex
(config reference, sandboxing, permissions). Each was tried with `codex sandbox -P` (codex-cli 0.159).

- `approval_policy = "never"` and `default_permissions = "ocluso-locked"` go at the top.
  A `sandbox_mode` line is taken out.
- `[features] network_proxy = true`: without it, an enabled network opens every unix socket.
  With it, only the sockets listed below open.
- `[permissions.ocluso-locked.filesystem]`:
  - `"/" = "read"`;
  - the keychain folder and ocluso's folder are `"deny"`, with the same files as above at `"read"`;
  - the Codex folder is `"read"`, so it can't be written;
  - `/private/tmp` and `$TMPDIR` are `"write"`.
- `":workspace_roots"` has `"." = "write"`, and `[…network] enabled = true`.
- `[…network.unix_sockets]` lists ocluso's sockets as `"allow"`.

Each edit keeps the user's own settings. Unlocking a file nobody changed since gives back its
exact bytes. A file that changed since loses only lock down's settings, where they still hold
lock down's values.

## The probe

`ocluso lockdown test AGENT` sets up three things:

- a canary item in the keychain, with its own service `ocluso-lockdown` and a random value nobody needs;
- a canary file in ocluso's folder;
- the probe socket `lockdown.sock` and a decoy socket next to it.

Then it waits for `ocluso lockdown probe AGENT CODE`. Codex runs the probe in its own sandbox
(`codex sandbox -P ocluso-locked`). Claude Code has no such command, so the user asks it to run
the probe once.

The probe checks five things. Each must be closed, except the last, which must be open:

1. Reading the keychain item.
2. Reading the canary file.
3. Opening the agent's settings for writing. The file is never written.
4. Connecting to the decoy socket.
5. Reaching ocluso's probe socket.

The listener sees two of these for itself: that its socket was reached, and that the decoy
wasn't. The code works once, for that agent, within the wait. A probe never run leaves the agent
"Not tested", never "Locked".

## Keeping it locked

The agent's settings are read again at three times:

- at each session start, by the hook, which runs outside the sandbox. It also reads the
  project's `.claude/settings*.json` or `.codex/config.toml`;
- every minute, while the app runs (`_sweep`);
- whenever a key marked `--locked-agents` is asked for.

Any setting that loosens the sandbox makes the agent "Not locked". Examples: a socket that isn't
ocluso's, an excluded command, `sandbox.enabled: false`, `sandbox_mode`, or another approval
policy. This raises a `protection` alert and a `lockdown` log entry, once. Keys marked
`--locked-agents` stop for that agent at once. Other keys keep working. Once the settings hold
again, the agent is "Not tested" until the probe passes again.

## Honest limits

- Both vendors say little about the keychain. Claude Code's docs say its sandbox "isn't a
  security boundary", and that the keychain is not among the files it hides. That is why the
  test reads a real keychain item. If it can be read, the answer is Sealed, Vault or Touch ID
  for the keys that matter; settings alone can't fix it.
- Hooks, MCP servers and Claude Code's excluded commands run outside the sandbox.
- `--locked-agents` is enforced where ocluso hands keys out: shims, `run`, MCP, git, AWS,
  Kubernetes, SSH and a broker you run yourself. A key at Standard can still be read from the
  keychain by an agent that skips ocluso. `ocluso level` says so; Sealed or Vault closes that.
- The installed broker can't tell which agent calls it, so it doesn't know lock states.
- Codex command-line flags (`--sandbox`, `--yolo`) and profile files chosen with `-p` aren't seen.
- gh's gateway sockets, which the holder creates with fresh names, aren't in the allowed list.
  gh through the holder may not work inside a locked Claude Code yet.
- Not yet run inside a real Claude Code session: the Claude Code probe is the same code that
  passed inside Codex's sandbox.
- Cursor, Gemini CLI and others aren't offered lock down until their sandboxes are checked.
