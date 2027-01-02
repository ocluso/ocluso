# Ocluso 0.17.0

A linked command stops when its key can't be read, the copies setup keeps of your files hold no key Ocluso recognises,
and Ocluso says when a newer version is out.

**One change may stop commands that ran before.** A command linked to a key (`gh`, `tofu`, `npm`…) used to run without
the key when Ocluso couldn't read it: a warning, an empty variable, exit code 0. It could then go on with another login
it found, such as another cloud account in an old file. Now it isn't started, exits with 1, and says which key, why, and
how to go on.

- **It stops** when the keychain gives an error or no value, at a no to Touch ID, when a secret manager or AWS profile
  has signed you out, and when a key that ends by itself can't be made. The same goes for keys in an approved
  `.ocluso.toml` or `.env`. Look at scripts and scheduled jobs that go on after such a warning today.
- **It doesn't stop** for commands with no use for a key (`--help`, signing in, `git status`), for keys you keep from AI
  agents, for projects you haven't approved, or for a key that was never stored.
- **To run it anyway:** `OCLUSO_NO_INJECT=1 tofu plan` this once, or `ocluso shims optional tofu` from now on
  (`--all` for every command). `ocluso shims required tofu` undoes that. AI agents can't change it.

## New

- **Ocluso says when a newer version is out,** in your terminal and in the Mac app, with the command that updates your
  copy. Only the latest release gets security fixes.
  - It asks GitHub at most once a day for the number of the latest release. It sends nothing about you, your keys or
    your version, and never downloads or installs anything. GitHub sees the address it comes from, as with any web page.
  - This is on by default, and is the first request the command makes without being asked. Turn it off with
    `ocluso updates off`, in the app's Settings › General, or with `OCLUSO_NO_UPDATE_CHECK=1` on managed computers.
  - 0.16.1 and older can't tell you about this release: update those by hand.

## Safer

- **Setup's backups hold no key Ocluso recognises.** Before it edits a file, setup keeps a copy. Those copies were plain,
  with every key the file held. Now keys in a known format are blanked in the copy, and `ocluso teardown` deletes the
  copies of the files it has put right.
  - **Do this once if you have used an older version:** `ocluso cleanup`. Among other things it blanks the copies already
    on your disk. It shows what it found and asks first, and asks apart about a key that may be nowhere else.
  - Passwords and keys in other formats can stay in a copy until teardown deletes it.
  - A file that setup replaces whole, such as a skill of yours under Ocluso's own name, is still copied as it is.
- **Releases:** the workflows that build Ocluso and publish the website name every action by its commit, so a version tag
  that somebody moves can't put other code next to the signing certificate.

## If malware such as PolinRider ran on your computer

Ocluso keeps keys out of the files that such programs search. It doesn't find or remove malware, and a program that runs
as you can still ask for a key or read what a running command has ([threat model](THREAT_MODEL.md)). So treat every key
that was on that computer as stolen: replace them at their providers, from a computer you trust. `ocluso list` shows the
names of the keys you have stored, and `ocluso log --since 30d` what used them.
