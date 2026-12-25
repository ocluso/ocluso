# Ocluso for Raycast

See which of your API keys need attention, check them, and add or replace a key, from Raycast.
It is a small front end for the `ocluso` program, which has to be installed first
(`brew install ocluso/tap/ocluso`, or the Mac app).

## Commands

- **Keys**: your keys, with the ones that need attention first (expired, rejected, overdue, expiring), then the rest. Search by
  name, provider, command or status. Actions: check a key with its provider, replace it, open the provider's page where a new
  key is made, open the Ocluso app.
- **Add a Key**: a name, the value, and optionally the commands that may use it and how often it should be replaced.
- **Replace a Key**: pick a key and give it a new value.

There is no action that shows or copies a value, and there are no Raycast AI tools: an AI must not be able to add or replace
your keys. Keys that another secret manager, an AWS login, a key file or a Kubernetes login holds cannot be replaced here; use
the app or the terminal for those.

## What passes through Raycast

A value you type or paste in **Add a Key** or **Replace a Key** passes through Raycast (its window and this extension's
process) on its way to Ocluso. The extension hands it to `ocluso` on standard input only: never in an argument, a file, the
clipboard, Raycast's local storage, a draft or a log, and the field is cleared once it is stored. Raycast itself is software
from another company, and a program running as you can watch what you type. If that is not acceptable for a key, add it in the
Ocluso app or with `ocluso add NAME` in a terminal.

Ocluso treats this extension as a person, not an AI agent: the extension removes the variables that mark an agent from the
environment of the `ocluso` program. If you start Raycast from a terminal that an AI agent is using, Ocluso may still refuse
to answer ("an AI agent is running this"); start Raycast again from the Dock or Spotlight.

## Development

```bash
cd raycast
npm ci
npm run typecheck
npm test            # node's test runner, against a fake ocluso script in a temporary HOME
npm run lint        # ray lint: the store checks need a network connection and a Raycast account name in "author"
npm run build
```

The logic is in `src/lib/` as plain modules; `src/*.tsx` is only the screens. Dependencies are pinned to exact versions.

## Licence

This extension is MIT licensed, as the Raycast Store requires. Ocluso itself (the program, the app, and the rest of this
repository) is Apache License 2.0.
