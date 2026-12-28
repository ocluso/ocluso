# Ocluso 0.16.1

What to do next is easier to see on a new Mac, and Clean up shows how to fix each thing it finds.

- **First steps on Home.** On a Mac with no keys yet, Home shows four steps instead of tiles of zeros: connect your
  agents, store a key, see it work, and look at what else is in the open. Each ticks itself, and Hide puts them away. "See it work" suits the key:
  if it is off-limits to your agents, it gives you the command to run yourself.
- **Clean up: Fix… on every place that needs you.** It opens in place with what to do and a button that does it: move
  the logins in your kubeconfig into Ocluso, put a stray copy of a key file in the Trash (with Undo), or delete a command
  from the shell history.
- **`ocluso cleanup --typed`** shows the commands in your shell history that hold a key, as dots, also a key Ocluso
  doesn't store, and deletes them after a yes. That can't be undone. AI agents can't run it.
- **Uninstalling keeps what is yours.** `ocluso teardown` could delete a whole file that setup had made, such as
  `~/.claude/CLAUDE.md`, with what you had added to it. Now it takes out only Ocluso's part, and deletes the file only if
  nothing else is in it.
- **Fixed:** an agent that can't have a guard, such as VS Code, no longer counts as one that needs a look, and a password
  file you deleted leaves Clean up.
- **Releases:** the Mac app is now built, signed, notarized and published by the release workflow, with a signed
  statement you can check: `gh attestation verify Ocluso.zip --repo ocluso/ocluso`.
