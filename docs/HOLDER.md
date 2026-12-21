# The key holder

A process inside the signed Ocluso.app that keeps keys where other programs running as you can't read them, and
uses them for you. It is the same idea as the [broker](BROKER.md), without a second macOS user or an
administrator password. It backs the **Sealed** level, one below Vault (the separate-user broker).

**Status: preview.** The holder, its keychain, its caller checks, moving keys in and back, SSH signing and the
gateway are built and tested with throwaway keychains. Shims and `ocluso run` reach a held key through the
holder's gateway ([key sources](BROKER.md)): gh, git and AI SDKs get gateways; a tool that needs the key itself
is refused, unless you [name it for that key](#tools-that-need-the-key-itself).

## Why it works

Today ocluso keeps keys in your login keychain, in items created by `/usr/bin/security`. Such an item trusts that
tool, and any program running as you can run it: `security find-generic-password -s ocluso -a NAME -w`.

The holder (`Ocluso.app/Contents/Resources/ocluso-holder`) creates its items itself, through the Security
framework, in **a keychain file of its own** (`~/Library/Application Support/ocluso-holder/holder.keychain-db`).
Each item's access list trusts the holder alone. Tried on macOS 26.2 (RULES.md, phase 0, section C, and the tests
in `internal/holder/mac` and `cmd/ocluso-holder`):

- The holder reads its items without a prompt.
- Another program is refused. With prompts off it gets an error; with prompts on, **macOS asks you**. That
  dialog is the protection, and it can be phished: **never allow an unknown program here.** Click Deny. The
  holder never needs you to allow anything in a keychain dialog.
- Another build of the holder is another program. With an ad hoc signature (built from source) the items are
  tied to that one build; a rebuild can't read them. With ocluso's Developer ID signature they are tied to the
  team and the bundle id (`dev.ocluso.holder`), so updates keep working.
- The keychain file's password is 32 random bytes, kept in an item of your login keychain that only the holder
  may read. With the password and a copy of the file, anyone could read every key offline; without it, the
  file is useless.
- The holder runs with hardened runtime and without `get-task-allow`: libraries can't be forced into it
  (`DYLD_INSERT_LIBRARIES` is ignored) and debuggers can't attach.
- It never keeps a key in its environment, which any program running as you can read (`ps -E`).

## What it offers

Two sockets in its folder, both mode 0600:

- `holder.sock` (`internal/holder`): `status`, `list`, `put` (a value goes in), `policy`, `back`, `remove`,
  `ssh-pub`, `ssh-sign`, `raw`. **Only `raw` gives a value out**, and only for a tool you named for that key, after
  Touch ID each time. No key allows it until you say so. `back` writes the key into your login keychain from
  inside the holder, exactly as ocluso stores keys, after Touch ID; the value never crosses the socket.
- `gateway.sock` speaks the broker's protocol (`broker.Open`): `http` and `git` open a loopback gateway that
  adds the key to requests for the key's allowed hosts only, the same rules as the broker's.

Each key's value and its policy (allowed hosts, how the key is sent, whether agents may use it, Touch ID for each
SSH signature) are one keychain item. A policy can't be changed by editing a file.

## Who may ask

Any program can start the holder binary, so the holder checks every caller:

- The same user (`LOCAL_PEERCRED`).
- When the holder is signed with a Team ID: the caller is ocluso's CLI (`dev.ocluso.cli`) or app
  (`dev.ocluso.app`), Developer ID signed by the same team. The check goes by the connection's audit token, so a
  process that exits and has its pid reused can't stand in for it. This is the Touch ID helper's rule since #54.
  An ad hoc holder has no team to compare with and checks the user only, and `status` says so.
- The gateway socket checks callers the same way (`broker.Daemon.Check`), and finds each key's policy in the
  holder's keychain per request (`Daemon.Lookup`).
- The other way round, ocluso checks the holder before it sends anything: the program on the socket runs as you
  and, when ocluso is Developer ID signed, is `dev.ocluso.holder` signed by the same team (`/usr/bin/codesign`
  on the connection's pid). A program that listens in the holder's place gets no request.

Moving a key in, back, or out, and changing what it may do, are **for people only**: the holder refuses a caller
that looks like an AI agent. That check can be fooled (an agent can unset its markers), so the real gate is
**Touch ID** for every change that could widen or reveal: replacing a held key, changing its policy, moving it
back, removing it, giving it to a tool. Moving a new key in asks nothing: it can only add.

## Which keys can start Sealed

The first-run plan (`ocluso start --dry-run --json`) says for each key in a shell file that can move, on a Mac,
whether it can be Sealed from the start without breaking anything: `seal.can` is true when every tool the key is for
goes through the holder, and no MCP server or `.env` in this folder uses it. `seal.hosts` and `seal.header` are what
`holder move` takes as `--host` and `--header`; `seal.raw` names the tools that need the key itself, and `seal.why`
says why not. It goes by the same rules as when a command runs. For an AI provider's key that means any program: one
that doesn't read the provider's base-URL variable is refused by the provider, not by ocluso. The holder being off is
no reason against: the app can turn it on.

## What it does not stop

- **Deleting.** The keychain lets another program of yours delete an item while the keychain is unlocked (tried:
  even with delete in the item's access list), and the file itself is yours to delete. A key can be lost this
  way, never read. A planted item carries only its planter's own value, because value and policy are one item.
- **An allowed host is still a destination**, and the caller still chooses which allowed call to make: the same
  limits as the broker's.
- **The keychain dialog.** If you allow an unknown program when macOS asks, it reads the key.
- **Root**, and anything that can sign code as ocluso's team.
- **A fake holder, with an unsigned ocluso.** A program of yours can stop the holder and listen in its place. A
  Developer ID signed ocluso refuses it; one built from source can't tell. Even then it gets nothing it couldn't
  read already (a key you move in is in your login keychain until the move finishes), but it could see the
  requests a command sends through the gateway.

- **A tool you let have the key itself.** See below.

## Tools that need the key itself

terraform and tofu providers read a key from the environment and make their own requests, so no gateway can serve
them. By default a held key is refused to them. `ocluso holder policy NAME --raw terraform,tofu` (Touch ID) allows it
for that key and those tools, `--no-raw` ends it, and `ocluso holder move NAME --raw …` sets it from the start. Each
refusal is in the log as `denied`, "tofu needs the key itself". In the app, a key's page has Allow and Refuse on each
command.

- The holder asks for Touch ID **each time**; no approval lasts. The window says that the tool gets the key itself, and
  shows the AI agent, if one asks, the full path of the program, the command and the folder. A command too long to
  show is marked as cut; a path too long to show is refused.
- ocluso starts exactly the program whose path was shown, also if another one comes first in `PATH` by then.
- After a "no", the holder refuses agents for two minutes, for any key. It keeps that in its own memory, so deleting
  ocluso's note of it changes nothing. Only one such request can wait for your answer at a time.
- A tool the gateway can serve (gh, git, an AI SDK) keeps going through it, whatever `--raw` says. gh and git can't be
  named.
- Known programs that run whatever they are given can't be named either: shells, `env`, `sudo`, interpreters (python,
  node, osascript), package and test runners (npx, uvx, npm, pip, pytest), ansible, make, docker, debuggers, wrappers
  such as `time`, `op` and `aws-vault`, and `printenv` and `cat`, which print what they get. **That list can't be
  complete**, and a tool you do name may start others: a terraform provider or `local-exec` does. The prompt shows the
  command, so read that, not only the tool's name.
- An agent gets it only if the key allows agents, and an SSH key is never handed out. An agent that is
  [locked down](LOCKDOWN.md) can't reach `holder.sock`, so it can't get the key itself at all.

This is **weaker than Sealed** for those tools: the key is in the tool's environment while it runs, where the tool,
what it starts, and any program running as you can read it. Allowed hosts, methods and paths don't bind it there. The
holder knows the tool by the name and path ocluso gives and can't verify them, so it can't tell your terraform from
another program of that name: read the path, the command and the folder before you approve. A holder without a
Developer ID signature can't check that ocluso is asking, only that you approve. `ocluso level` says "weaker" for such
a key, and `ocluso holder list --json` lists its tools as `raw`.

An older holder can't read a key that has `raw` set, and says so. Update the app, or use a new enough one, before you
set it.

## The log

The holder writes to ocluso's log (`ocluso log`), with `holder` as the way it came: keys moved and policies changed,
refusals, callers it turned away, SSH signatures (`sign`), its gateway's sessions (`gateway`, `end`), and each time a
tool got a key itself (`unlock`: which key, which tool, at which path). None of these is an `access`: that is ocluso's
own entry for the command, so one use counts once. The holder's entries are not sent to a log receiver; the command's
own entry is, and says that the key itself came from the holder. Programs running as you can write to the log file.

## Compared with the separate-user broker

| | Holder (this) | Broker as `_ocluso` |
|---|---|---|
| Install | Turn it on in the app | Administrator password, again after updates |
| Reading the key | Refused, unless you allow a program in macOS's dialog | Another user's keychain: no dialog to phish |
| Debugger, injected library | Stopped by hardened runtime | Stopped by the user boundary |
| Replacing the program | The signature changes, the keychain refuses it | Root-owned files |
| Log | Written as you | Written as `_ocluso` |

Sealed (the holder) needs no admin rights; Vault (the broker as its own user) is the stronger level.

## Moving keys

`ocluso holder move NAME --host api.github.com` moves a key from your login keychain into the holder, and
`ocluso holder back NAME` returns it (Touch ID). Both refuse agents. A held key's store is `holder`; `ocluso level` shows it at Sealed.

A key can be limited further, when it moves in or later with `ocluso holder policy NAME` (Touch ID):

- `--method GET,HEAD`: only these HTTP methods. A git fetch counts as GET, a push as POST. `--any-method` lifts it.
- `--path '/repos/OWNER/*'`: only under these paths, where `*` is any one part. `--any-path` lifts it.

They are the [broker](BROKER.md)'s `methods` and `paths`, checked the same way on every request. They hold for the
key, at every host it is allowed: a key for `api.github.com` and for git at `github.com` needs a path for each, such as
`--path '/repos/OWNER/*' --path '/OWNER/*'`. Each option replaces the list it names and leaves the rest of the policy.
`ocluso holder list --json` shows them as `policy.methods` and `policy.paths`; without a limit they are left out.

**A test first.** `ocluso holder move NAME --host api.github.com --test https://api.github.com/user` has the holder
send one GET with the key before it keeps it, through the same kind of gateway commands get, under the policy the key
is about to have. Only a 2xx answer counts. Otherwise (the host refuses the key, redirects, doesn't answer, or the
policy doesn't allow the request) the holder keeps nothing and the key stays in your login keychain. Test an address
that needs the key: a public page answers 200 to anyone. With `--json`, `test` says what was sent and the HTTP status.
The log has the host, path and status, never the query.
